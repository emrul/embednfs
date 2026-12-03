//! NFSv4.0 state-owner sequencing and replay (RFC 7530 §9.1.7–9.1.9).

use std::collections::{HashMap, HashSet};
use std::mem::{Discriminant, discriminant};
use std::sync::Arc;

use bytes::Bytes;
use embednfs_proto::{
    Clientid4, Locker4, NfsArgop4, NfsFh4, NfsResop4, NfsStat4, StateOwner4, Stateid4,
};
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::fs::RequestContext;

use super::{StateInner, StateManager};

const MAX_OWNER_SEQUENCES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum OwnerKind {
    Open,
    Lock,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct OwnerKey {
    pub(super) clientid: Clientid4,
    name: Bytes,
    kind: OwnerKind,
}

impl OwnerKey {
    fn new(owner: &StateOwner4, kind: OwnerKind) -> Self {
        Self {
            clientid: owner.clientid,
            name: owner.owner.clone(),
            kind,
        }
    }
}

pub(super) type OwnerSequences = HashMap<OwnerKey, Arc<Mutex<Option<OwnerReplayEntry>>>>;

pub(super) struct OwnerReplayEntry {
    seqid: u32,
    reply: Arc<OwnerReplay>,
}

struct OwnerReplay {
    op: Discriminant<NfsArgop4>,
    caller: RequestContext,
    input_fh: NfsFh4,
    output_fh: Option<NfsFh4>,
    result: ReplayResult,
}

#[derive(Clone)]
enum ReplayResult {
    Open(NfsStat4, Option<embednfs_proto::OpenRes4>),
    Close(NfsStat4, Stateid4),
    Confirm(NfsStat4, Option<Stateid4>),
    Downgrade(NfsStat4, Option<Stateid4>),
    Lock(
        NfsStat4,
        Option<Stateid4>,
        Option<embednfs_proto::LockDenied4>,
    ),
    Unlock(NfsStat4, Option<Stateid4>),
}

impl ReplayResult {
    fn from_result(res: &NfsResop4) -> Option<Self> {
        Some(match res {
            NfsResop4::Open(status, result) => Self::Open(*status, result.clone()),
            NfsResop4::Close(status, stateid) => Self::Close(*status, *stateid),
            NfsResop4::OpenConfirm(status, stateid) => Self::Confirm(*status, *stateid),
            NfsResop4::OpenDowngrade(status, stateid) => Self::Downgrade(*status, *stateid),
            NfsResop4::Lock(status, stateid, denied) => {
                Self::Lock(*status, *stateid, denied.clone())
            }
            NfsResop4::Locku(status, stateid) => Self::Unlock(*status, *stateid),
            _ => return None,
        })
    }

    fn into_result(self) -> NfsResop4 {
        match self {
            Self::Open(status, result) => NfsResop4::Open(status, result),
            Self::Close(status, stateid) => NfsResop4::Close(status, stateid),
            Self::Confirm(status, stateid) => NfsResop4::OpenConfirm(status, stateid),
            Self::Downgrade(status, stateid) => NfsResop4::OpenDowngrade(status, stateid),
            Self::Lock(status, stateid, denied) => NfsResop4::Lock(status, stateid, denied),
            Self::Unlock(status, stateid) => NfsResop4::Locku(status, stateid),
        }
    }
}

struct SequenceStep {
    seqid: u32,
    entry: OwnedMutexGuard<Option<OwnerReplayEntry>>,
}

pub(crate) struct PendingOwnerSequence {
    steps: Vec<SequenceStep>,
    op: Discriminant<NfsArgop4>,
    caller: RequestContext,
    input_fh: NfsFh4,
}

impl PendingOwnerSequence {
    pub(crate) fn replay(&self) -> Result<Option<(NfsResop4, Option<NfsFh4>)>, NfsStat4> {
        let mut replay = None;
        for step in &self.steps {
            let Some(entry) = step.entry.as_ref() else {
                continue;
            };
            if entry.seqid.wrapping_add(1) == step.seqid {
                continue;
            }
            if entry.seqid != step.seqid
                || entry.reply.op != self.op
                || entry.reply.caller != self.caller
                || entry.reply.input_fh != self.input_fh
                || replay.is_some_and(|prior| !Arc::ptr_eq(prior, &entry.reply))
            {
                return Err(NfsStat4::BadSeqid);
            }
            replay = Some(&entry.reply);
        }
        Ok(replay.map(|reply| (reply.result.clone().into_result(), reply.output_fh.clone())))
    }

    pub(crate) fn finish(self, result: &NfsResop4, status: NfsStat4, output_fh: Option<NfsFh4>) {
        if matches!(
            status,
            NfsStat4::StaleClientid
                | NfsStat4::StaleStateid
                | NfsStat4::BadStateid
                | NfsStat4::BadSeqid
                | NfsStat4::BadXdr
                | NfsStat4::Resource
                | NfsStat4::Nofilehandle
                | NfsStat4::Moved
        ) {
            return;
        }
        let Some(result) = ReplayResult::from_result(result) else {
            return;
        };
        let output_fh = output_fh.map(|fh| NfsFh4(Bytes::copy_from_slice(&fh.0)));
        let reply = Arc::new(OwnerReplay {
            op: self.op,
            caller: self.caller,
            input_fh: self.input_fh,
            output_fh,
            result,
        });
        for mut step in self.steps {
            *step.entry = Some(OwnerReplayEntry {
                seqid: step.seqid,
                reply: reply.clone(),
            });
        }
    }
}

impl StateManager {
    pub(crate) async fn release_lock_owner(&self, owner: &StateOwner4) -> Result<(), NfsStat4> {
        self.renew(owner.clientid).await?;
        let key = OwnerKey::new(owner, OwnerKind::Lock);
        let sequence = self.inner.read().await.owner_sequences.get(&key).cloned();
        let Some(sequence) = sequence else {
            return Ok(());
        };
        let mut history = sequence.lock().await;
        let mut inner = self.inner.write().await;
        let matches_owner = |lock: &super::model::LockFileState| {
            lock.owner.clientid == owner.clientid && lock.owner.owner == owner.owner
        };
        if inner
            .lock_files
            .values()
            .any(|lock| matches_owner(lock) && !lock.ranges.is_empty())
        {
            return Err(NfsStat4::LocksHeld);
        }
        inner.lock_files.retain(|_, lock| !matches_owner(lock));
        *history = None;
        Ok(())
    }

    pub(crate) async fn begin_owner_sequence(
        &self,
        op: &NfsArgop4,
        caller: &RequestContext,
        input_fh: &NfsFh4,
    ) -> Result<Option<PendingOwnerSequence>, NfsStat4> {
        if !matches!(
            op,
            NfsArgop4::Open(_)
                | NfsArgop4::Close(_)
                | NfsArgop4::OpenConfirm(_)
                | NfsArgop4::OpenDowngrade(_)
                | NfsArgop4::Lock(_)
                | NfsArgop4::Locku(_)
        ) {
            return Ok(None);
        }

        let (clientid, entries) = {
            let mut inner = self.inner.write().await;
            self.reap_expired_clients_locked(&mut inner, self.config.now());
            let keys = owner_steps(&inner, op)?;
            let Some((key, _)) = keys.first() else {
                return Ok(None);
            };
            let clientid = key.clientid;
            if !inner
                .clients
                .get(&clientid)
                .is_some_and(|client| client.confirmed)
            {
                return Err(NfsStat4::StaleClientid);
            }
            if inner.owner_sequences.len() + keys.len() > MAX_OWNER_SEQUENCES {
                prune_idle_owners(&mut inner);
            }
            let missing = keys
                .iter()
                .filter(|(key, _)| !inner.owner_sequences.contains_key(key))
                .count();
            if inner.owner_sequences.len() + missing > MAX_OWNER_SEQUENCES {
                return Err(NfsStat4::Resource);
            }
            let entries: Vec<_> = keys
                .into_iter()
                .map(|(mut key, seqid)| {
                    key.name = Bytes::copy_from_slice(&key.name);
                    let entry = inner.owner_sequences.entry(key).or_default().clone();
                    (seqid, entry)
                })
                .collect();
            (clientid, entries)
        };

        // New LOCK takes the open owner first, then the lock owner. The
        // sequence guard spans the operation and reply so retries cannot run it twice.
        let mut steps = Vec::with_capacity(entries.len());
        for (seqid, entry) in entries {
            steps.push(SequenceStep {
                seqid,
                entry: entry.lock_owned().await,
            });
        }
        self.renew(clientid).await?;
        Ok(Some(PendingOwnerSequence {
            steps,
            op: discriminant(op),
            caller: caller.clone(),
            input_fh: NfsFh4(Bytes::copy_from_slice(&input_fh.0)),
        }))
    }
}

fn owner_steps(inner: &StateInner, op: &NfsArgop4) -> Result<Vec<(OwnerKey, u32)>, NfsStat4> {
    let open_key = |stateid: &Stateid4| {
        inner
            .open_files
            .get(&stateid.other)
            .map(|state| OwnerKey {
                clientid: state.clientid,
                name: state.owner.clone(),
                kind: OwnerKind::Open,
            })
            .ok_or(NfsStat4::BadStateid)
    };
    let lock_key = |stateid: &Stateid4| {
        inner
            .lock_files
            .get(&stateid.other)
            .map(|state| OwnerKey::new(&state.owner, OwnerKind::Lock))
            .ok_or(NfsStat4::BadStateid)
    };
    Ok(match op {
        NfsArgop4::Open(args) => vec![(OwnerKey::new(&args.owner, OwnerKind::Open), args.seqid)],
        NfsArgop4::Close(args) => vec![(open_key(&args.open_stateid)?, args.seqid)],
        NfsArgop4::OpenConfirm(args) => vec![(open_key(&args.open_stateid)?, args.seqid)],
        NfsArgop4::OpenDowngrade(args) => vec![(open_key(&args.open_stateid)?, args.seqid)],
        NfsArgop4::Locku(args) => vec![(lock_key(&args.lock_stateid)?, args.seqid)],
        NfsArgop4::Lock(args) => match &args.locker {
            Locker4::ExistingLockOwner(locker) => {
                vec![(lock_key(&locker.lock_stateid)?, locker.lock_seqid)]
            }
            Locker4::NewLockOwner(locker) => {
                let open = open_key(&locker.open_stateid)?;
                if open.clientid != locker.lock_owner.clientid {
                    return Err(NfsStat4::BadStateid);
                }
                vec![
                    (open, locker.open_seqid),
                    (
                        OwnerKey::new(&locker.lock_owner, OwnerKind::Lock),
                        locker.lock_seqid,
                    ),
                ]
            }
        },
        _ => vec![],
    })
}

fn prune_idle_owners(inner: &mut StateInner) {
    let mut live: HashSet<_> = inner
        .open_files
        .values()
        .filter(|state| state.active)
        .map(|state| OwnerKey {
            clientid: state.clientid,
            name: state.owner.clone(),
            kind: OwnerKind::Open,
        })
        .collect();
    live.extend(
        inner
            .lock_files
            .values()
            .filter(|state| {
                inner
                    .open_files
                    .get(&state.open_state_other)
                    .is_some_and(|open| open.active)
            })
            .map(|state| OwnerKey::new(&state.owner, OwnerKind::Lock)),
    );
    inner
        .owner_sequences
        .retain(|key, sequence| Arc::strong_count(sequence) > 1 || live.contains(key));
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pending_after(last: u32, next: u32) -> PendingOwnerSequence {
        let op = discriminant(&NfsArgop4::Close(embednfs_proto::CloseArgs4 {
            seqid: next,
            open_stateid: Stateid4::default(),
        }));
        let reply = Arc::new(OwnerReplay {
            op,
            caller: RequestContext::anonymous(),
            input_fh: NfsFh4(Bytes::new()),
            output_fh: None,
            result: ReplayResult::Close(NfsStat4::Ok, Stateid4::default()),
        });
        let entry = Arc::new(Mutex::new(Some(OwnerReplayEntry { seqid: last, reply })));
        PendingOwnerSequence {
            steps: vec![SequenceStep {
                seqid: next,
                entry: entry.lock_owned().await,
            }],
            op,
            caller: RequestContext::anonymous(),
            input_fh: NfsFh4(Bytes::new()),
        }
    }

    #[tokio::test]
    async fn owner_seqid_wraps_to_zero() {
        assert!(matches!(
            pending_after(u32::MAX, 0).await.replay(),
            Ok(None)
        ));
        assert!(matches!(
            pending_after(u32::MAX, 1).await.replay(),
            Err(NfsStat4::BadSeqid)
        ));
        assert!(matches!(
            pending_after(u32::MAX, u32::MAX).await.replay(),
            Ok(Some(_))
        ));
    }
}
