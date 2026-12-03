//! NFSv4.1 session, object, and server-side state management.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use embednfs_proto::{ServerOwner4, Verifier4};
use std::collections::HashMap;
use tokio::sync::{RwLock, Semaphore};

use crate::identity::NfsServerIdentity;
use crate::internal::ServerObject;

mod clients;
mod delegations;
mod filehandles;
mod invalidate;
mod locks;
mod metadata;
mod model;
mod opens;
mod owner_sequence;
mod sequence;
mod stateids;
#[cfg(test)]
mod tests;

const MAX_FORE_CHAN_SLOTS: u32 = 64;
pub(crate) const MAX_COMPOUND_OPERATIONS: u32 = 64;
const MAX_REQUEST_SIZE: u32 = 1_049_620;
const MAX_CACHED_RESPONSE: u32 = 6144;
const SYNTH_FILEID_BASE: u64 = 1u64 << 63;
pub(crate) const DEFAULT_LEASE_TIME_SECS: u32 = 90;

/// Memory limits for NFS state retained between requests.
#[derive(Debug, Clone, Copy)]
pub struct StateLimits {
    /// Maximum open states, including opens being created.
    pub max_open_states: usize,
    /// Maximum lock-owner states.
    pub max_lock_states: usize,
    /// Maximum disjoint ranges tracked by one lock state.
    pub max_lock_ranges_per_state: usize,
    /// Maximum backend objects registered for the lifetime of the export.
    /// The root always has a slot. `usize::MAX` disables this limit.
    pub max_backend_objects: usize,
    /// Maximum synthetic named-attribute files and directories registered for
    /// the lifetime of the export. `usize::MAX` disables this limit.
    pub max_named_attribute_objects: usize,
}

impl Default for StateLimits {
    fn default() -> Self {
        Self {
            max_open_states: 16_384,
            max_lock_states: 8_192,
            max_lock_ranges_per_state: 256,
            max_backend_objects: usize::MAX,
            max_named_attribute_objects: usize::MAX,
        }
    }
}

pub(crate) fn registry_capacity(max: usize, min: usize) -> Option<Arc<Semaphore>> {
    (max != usize::MAX).then(|| Arc::new(Semaphore::new(max.clamp(min, Semaphore::MAX_PERMITS))))
}

type NowFn = Arc<dyn Fn() -> Instant + Send + Sync>;

#[derive(Clone)]
struct StateConfig {
    lease_duration: Duration,
    revoked_retention: Duration,
    now: NowFn,
    identity: NfsServerIdentity,
    limits: StateLimits,
}

impl StateConfig {
    fn new(identity: NfsServerIdentity, limits: StateLimits) -> Self {
        let lease_duration = Duration::from_secs(u64::from(DEFAULT_LEASE_TIME_SECS));
        Self {
            lease_duration,
            revoked_retention: lease_duration,
            now: Arc::new(Self::default_now),
            identity,
            limits,
        }
    }

    fn default_now() -> Instant {
        Instant::now()
    }

    fn now(&self) -> Instant {
        (self.now)()
    }
}

impl Default for StateConfig {
    fn default() -> Self {
        Self::new(NfsServerIdentity::default(), StateLimits::default())
    }
}

pub use invalidate::InvalidationCounts;
use model::StateInner;
pub(crate) use model::{
    CallbackTarget, DirectoryDelegationGrant, DirectoryDelegationRecall, ReplyLimits,
    ResolvedStateid, SequenceReplay, SequenceReply, SynthMeta,
};
pub(crate) use owner_sequence::PendingOwnerSequence;
pub(crate) use stateids::{CurrentStateidMode, NormalizedStateid};

/// Length of the random per-boot filehandle prefix.
pub(crate) const FH_NONCE_LEN: usize = 8;
/// Total opaque filehandle length: boot nonce plus a big-endian counter.
pub(crate) const FH_LEN: usize = FH_NONCE_LEN + 8;
/// First byte of a persistent filehandle: `[tag | backend encoding]`.
///
/// A boot nonce never starts with it (see `new_fh_boot_nonce`), so the two
/// layouts cannot be confused whatever their lengths.
pub(crate) const PERSISTENT_FH_TAG: u8 = 0xA5;

/// A fresh random filehandle prefix for this server boot.
///
/// Falls back to the boot clock only if the OS RNG is unavailable, which keeps
/// the server startable; the fallback is strictly weaker and is the one case
/// where a repeated boot time could repeat a nonce.
fn new_fh_boot_nonce() -> [u8; FH_NONCE_LEN] {
    let mut nonce = [0u8; FH_NONCE_LEN];
    if getrandom::fill(&mut nonce).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        nonce.copy_from_slice(
            &(t.as_secs().rotate_left(32) ^ u64::from(t.subsec_nanos())).to_be_bytes(),
        );
        tracing::warn!("OS RNG unavailable; filehandle boot nonce fell back to the clock");
    }
    // Keep the boot-scoped layout disjoint from the persistent one.
    if nonce[0] == PERSISTENT_FH_TAG {
        nonce[0] ^= 1;
    }
    nonce
}

/// Manages all server-side state.
pub(crate) struct StateManager {
    inner: Arc<RwLock<StateInner>>,
    open_capacity: Arc<Semaphore>,
    named_attribute_capacity: Option<Arc<Semaphore>>,
    /// Lock-free file handle mappings (hot path).
    fh_to_object: DashMap<Vec<u8>, ServerObject>,
    object_to_fh: DashMap<ServerObject, Vec<u8>>,
    /// Backend-supplied durable encodings, recorded when an object is first
    /// registered. Minting prefers these over a boot-scoped handle.
    persistent_fh: DashMap<crate::internal::ObjectId, Vec<u8>>,
    /// Objects the backend has retired. Permanent.
    ///
    /// Dropping the state for a retired object is a one-time sweep, and a
    /// sweep cannot stop the *next* piece of state from being created: an
    /// `ObjectId` resolved before the retirement can still mint a filehandle,
    /// an OPEN, a lock or a delegation afterwards. This set is what makes the
    /// retirement outlive the sweep — every creation path consults it, so a
    /// retired object can never acquire new server state.
    retired_objects: Arc<DashSet<crate::internal::ObjectId>>,
    /// Test-only probe fired at the points where a retirement could interleave.
    ///
    /// The races these fixes close are check-then-act windows a few
    /// instructions wide. A stress test does not reliably land in one, and this
    /// module's history says so plainly: two earlier lost-wakeup injections
    /// survived a 2000-iteration timing loop. The probe lets a test complete a
    /// retirement *at* the window instead of racing to hit it.
    #[cfg(test)]
    retire_probe: std::sync::Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    next_fh: AtomicU64,
    /// Random per-boot prefix embedded in every opaque filehandle.
    ///
    /// Filehandle bytes must never mean two different objects across server
    /// restarts. The counter alone cannot promise that: it restarts at 1 and
    /// the maps are in-memory, so after a restart the same bytes are handed to
    /// an unrelated object. Prefixing a random per-boot value makes a
    /// previous boot's handle unrepresentable in this one — it is rejected on
    /// decode before any lookup, and the client sees `NFS4ERR_STALE`.
    ///
    /// Deliberately not derived from the boot clock (as `write_verifier` is):
    /// a stepped clock or a VM restored from a snapshot can repeat a boot time,
    /// which would silently reintroduce the reuse it exists to prevent.
    fh_boot_nonce: [u8; FH_NONCE_LEN],
    next_clientid: AtomicU64,
    next_stateid: AtomicU32,
    next_changeid: AtomicU64,
    next_synth_fileid: AtomicU64,
    next_connectionid: AtomicU64,
    config: StateConfig,
    /// Server boot verifier (changes each restart).
    pub(crate) write_verifier: Verifier4,
    pub(crate) server_owner: ServerOwner4,
    pub(crate) server_scope: Bytes,
}

impl StateManager {
    pub(crate) fn new() -> Self {
        Self::with_config(StateConfig::default())
    }

    pub(crate) fn with_server_config(identity: NfsServerIdentity, limits: StateLimits) -> Self {
        Self::with_config(StateConfig::new(identity, limits))
    }

    fn with_config(config: StateConfig) -> Self {
        let boot_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let verifier_value =
            boot_time.as_secs().rotate_left(32) ^ u64::from(boot_time.subsec_nanos());
        let mut write_verifier = [0u8; 8];
        write_verifier.copy_from_slice(&verifier_value.to_be_bytes());

        let server_owner = ServerOwner4 {
            minor_id: config.identity.owner_minor_id(),
            major_id: config.identity.owner_major_id().clone(),
        };
        let server_scope = config.identity.scope().clone();

        Self {
            inner: Arc::new(RwLock::new(StateInner {
                clients: HashMap::new(),
                sessions: HashMap::new(),
                open_files: HashMap::new(),
                lock_files: HashMap::new(),
                delegations: HashMap::new(),
                dir_delegations: HashMap::new(),
                client_delegations: HashMap::new(),
                metadata: HashMap::new(),
                owner_sequences: HashMap::new(),
            })),
            open_capacity: Arc::new(Semaphore::new(
                config.limits.max_open_states.min(Semaphore::MAX_PERMITS),
            )),
            named_attribute_capacity: registry_capacity(
                config.limits.max_named_attribute_objects,
                0,
            ),
            fh_to_object: DashMap::new(),
            object_to_fh: DashMap::new(),
            persistent_fh: DashMap::new(),
            retired_objects: Arc::new(DashSet::new()),
            #[cfg(test)]
            retire_probe: std::sync::Mutex::new(None),
            next_fh: AtomicU64::new(1),
            fh_boot_nonce: new_fh_boot_nonce(),
            next_clientid: AtomicU64::new(1),
            next_stateid: AtomicU32::new(1),
            next_changeid: AtomicU64::new(2),
            next_synth_fileid: AtomicU64::new(SYNTH_FILEID_BASE),
            next_connectionid: AtomicU64::new(1),
            config,
            write_verifier,
            server_owner,
            server_scope,
        }
    }
}

impl Default for StateManager {
    fn default() -> Self {
        Self::new()
    }
}

/// An open-owner for unit tests that drive [`StateManager`] directly.
#[cfg(test)]
pub(crate) fn test_open_owner(clientid: embednfs_proto::Clientid4) -> embednfs_proto::StateOwner4 {
    embednfs_proto::StateOwner4 {
        clientid,
        owner: bytes::Bytes::from_static(b"test-open-owner"),
    }
}
