use std::collections::HashSet;
use std::sync::atomic::Ordering;

use bytes::{Bytes, BytesMut};
use embednfs_proto::xdr::XdrEncode;
use embednfs_proto::{
    AuthFlavor, BindConnToSessionArgs4, BindConnToSessionRes4, CDFC4_BACK, CDFC4_BACK_OR_BOTH,
    CDFC4_FORE, CDFC4_FORE_OR_BOTH, CDFS4_BACK, CDFS4_BOTH, CDFS4_FORE,
    CREATE_SESSION4_FLAG_CONN_BACK_CHAN, CallbackSecParms4, ChannelAttrs4, ClientOwner4, Clientid4,
    CreateSessionArgs4, CreateSessionRes4, EXCHGID4_FLAG_CONFIRMED_R, EXCHGID4_FLAG_USE_NON_PNFS,
    ExchangeIdArgs4, ExchangeIdRes4, NfsImplId4, NfsStat4, NfsTime4, OpaqueAuth, OpenClaim4,
    SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED, Sessionid4, SetClientIdArgs4, SetClientIdConfirmArgs4,
    SetClientIdRes4, StateProtect4R, Verifier4,
};
use tracing::info;

use super::model::{
    BackchannelState, CallbackTarget, ClientLeaseState, ClientState, SessionState, SlotState,
    StateInner,
};
use super::{MAX_CACHED_RESPONSE, MAX_FORE_CHAN_SLOTS, MAX_REQUEST_SIZE, StateManager};

const MAX_CLIENTS: usize = 1024;
const MAX_SESSIONS: usize = 512;
const MAX_SESSIONS_PER_CLIENT: usize = 8;

impl StateManager {
    /// Handle EXCHANGE_ID.
    pub(crate) async fn exchange_id(
        &self,
        args: &ExchangeIdArgs4,
    ) -> Result<ExchangeIdRes4, NfsStat4> {
        if !matches!(args.state_protect, embednfs_proto::StateProtect4A::None) {
            return Err(NfsStat4::Inval);
        }

        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);

        let (clientid, seq, confirmed) = if let Some(existing) =
            inner.clients.values().find(|client| {
                client.owner.ownerid == args.clientowner.ownerid
                    && client.owner.verifier == args.clientowner.verifier
                    && matches!(client.lease_state, ClientLeaseState::Active { .. })
            }) {
            (existing.clientid, existing.sequence_id, existing.confirmed)
        } else {
            let old_clientid = inner
                .clients
                .values()
                .find(|client| {
                    client.owner.ownerid == args.clientowner.ownerid
                        && client.owner.verifier != args.clientowner.verifier
                        && (client.confirmed
                            || matches!(client.lease_state, ClientLeaseState::Revoked { .. }))
                })
                .map(|client| client.clientid)
                .or_else(|| {
                    inner
                        .clients
                        .values()
                        .find(|client| {
                            client.owner.ownerid == args.clientowner.ownerid
                                && client.owner.verifier == args.clientowner.verifier
                                && matches!(client.lease_state, ClientLeaseState::Revoked { .. })
                        })
                        .map(|client| client.clientid)
                });

            let stale_unconfirmed: Vec<_> = inner
                .clients
                .values()
                .filter(|client| {
                    client.owner.ownerid == args.clientowner.ownerid
                        && client.owner.verifier != args.clientowner.verifier
                        && !client.confirmed
                        && matches!(client.lease_state, ClientLeaseState::Active { .. })
                })
                .map(|client| client.clientid)
                .collect();
            for stale_clientid in stale_unconfirmed {
                let _ = Self::drop_client_state(&mut inner, stale_clientid);
            }

            if inner.clients.len() >= MAX_CLIENTS {
                return Err(NfsStat4::Delay);
            }
            let id = self.next_clientid.fetch_add(1, Ordering::Relaxed);
            let _ = inner.clients.insert(
                id,
                ClientState {
                    clientid: id,
                    owner: copy_client_owner(&args.clientowner),
                    confirmed: false,
                    reclaim_complete_global: false,
                    sequence_id: 1,
                    status_flags: 0,
                    replaced_clientid: old_clientid,
                    lease_state: ClientLeaseState::Active {
                        deadline: self.lease_deadline(now),
                    },
                    v40_confirm: None,
                },
            );
            (id, 1, false)
        };
        let confirmed_flag = if confirmed {
            EXCHGID4_FLAG_CONFIRMED_R
        } else {
            0
        };

        Ok(ExchangeIdRes4 {
            clientid,
            sequenceid: seq,
            flags: EXCHGID4_FLAG_USE_NON_PNFS | confirmed_flag,
            state_protect: StateProtect4R::None,
            server_owner: self.server_owner.clone(),
            server_scope: self.server_scope.clone(),
            server_impl_id: vec![NfsImplId4 {
                domain: "embednfs.local".into(),
                name: "embednfs".into(),
                date: NfsTime4 {
                    seconds: 0,
                    nseconds: 0,
                },
            }],
        })
    }

    /// Handle CREATE_SESSION.
    pub(crate) async fn create_session(
        &self,
        args: &CreateSessionArgs4,
        connection_id: u64,
    ) -> Result<CreateSessionRes4, NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);

        let sessions = inner.sessions.values();
        if sessions.len() >= MAX_SESSIONS
            || sessions
                .filter(|session| session.clientid == args.clientid)
                .count()
                >= MAX_SESSIONS_PER_CLIENT
        {
            return Err(NfsStat4::Nospc);
        }

        let (replaced_clientid, client_sequence_id) = {
            let client = inner
                .clients
                .get_mut(&args.clientid)
                .ok_or(NfsStat4::StaleClientid)?;
            if matches!(client.lease_state, ClientLeaseState::Revoked { .. }) {
                return Err(NfsStat4::StaleClientid);
            }

            if args.sequence != client.sequence_id {
                return Err(NfsStat4::SeqMisordered);
            }
            client.sequence_id += 1;
            client.confirmed = true;
            client.status_flags = 0;
            client.lease_state = ClientLeaseState::Active {
                deadline: self.lease_deadline(now),
            };
            (client.replaced_clientid.take(), client.sequence_id)
        };

        if let Some(old_clientid) = replaced_clientid {
            let _ = Self::drop_client_state(&mut inner, old_clientid);
        }

        let mut sessionid = [0u8; 16];
        sessionid[..8].copy_from_slice(&args.clientid.to_be_bytes());
        sessionid[8..16].copy_from_slice(&(client_sequence_id as u64).to_be_bytes());

        let max_slots = args.fore_chan_attrs.maxrequests.min(MAX_FORE_CHAN_SLOTS) as usize;
        let slots = vec![
            SlotState {
                sequence_id: 1,
                in_progress: None,
                cached_reply: None,
            };
            max_slots.max(1)
        ];

        let fore_chan = ChannelAttrs4 {
            headerpadsize: 0,
            maxrequestsize: args.fore_chan_attrs.maxrequestsize.min(MAX_REQUEST_SIZE),
            maxresponsesize: args.fore_chan_attrs.maxresponsesize.min(MAX_REQUEST_SIZE),
            maxresponsesize_cached: args
                .fore_chan_attrs
                .maxresponsesize_cached
                .min(args.fore_chan_attrs.maxresponsesize)
                .min(MAX_CACHED_RESPONSE),
            maxoperations: args
                .fore_chan_attrs
                .maxoperations
                .min(super::MAX_COMPOUND_OPERATIONS),
            maxrequests: max_slots as u32,
            rdma_ird: vec![],
        };

        let back_chan = ChannelAttrs4 {
            headerpadsize: 0,
            maxrequestsize: 4096,
            maxresponsesize: 4096,
            maxresponsesize_cached: 0,
            maxoperations: 2,
            maxrequests: 1,
            rdma_ird: vec![],
        };

        let backchannel = callback_backchannel(args, &back_chan);
        let accept_current_backchannel =
            backchannel.is_some() && args.flags & CREATE_SESSION4_FLAG_CONN_BACK_CHAN != 0;
        let accepted_flags = if accept_current_backchannel {
            CREATE_SESSION4_FLAG_CONN_BACK_CHAN
        } else {
            0
        };
        let back_connections = if accept_current_backchannel {
            HashSet::from([connection_id])
        } else {
            HashSet::new()
        };
        if accept_current_backchannel {
            info!(
                "metric=create_session_backchannel_ok clientid={} connection_id={} cb_program={}",
                args.clientid, connection_id, args.cb_program
            );
        }

        let _ = inner.sessions.insert(
            sessionid,
            SessionState {
                clientid: args.clientid,
                fore_channel: fore_chan.clone(),
                slots,
                fore_connections: HashSet::from([connection_id]),
                back_connections,
                backchannel,
            },
        );

        Ok(CreateSessionRes4 {
            sessionid,
            sequenceid: args.sequence,
            flags: accepted_flags,
            fore_chan_attrs: fore_chan,
            back_chan_attrs: back_chan,
        })
    }

    /// Handle DESTROY_SESSION.
    pub(crate) async fn destroy_session(
        &self,
        sessionid: &Sessionid4,
        connection_id: u64,
    ) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);
        let Some(session) = inner.sessions.get(sessionid) else {
            return Err(NfsStat4::BadSession);
        };
        if !session.fore_connections.contains(&connection_id)
            && !session.back_connections.contains(&connection_id)
        {
            return Err(NfsStat4::ConnNotBoundToSession);
        }
        let _ = inner.sessions.remove(sessionid);
        Ok(())
    }

    /// Handle DESTROY_CLIENTID.
    pub(crate) async fn destroy_clientid(&self, clientid: Clientid4) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);
        if Self::client_has_active_state(&inner, clientid) {
            return Err(NfsStat4::ClientidBusy);
        }
        if Self::drop_client_state(&mut inner, clientid) {
            Ok(())
        } else {
            Err(NfsStat4::StaleClientid)
        }
    }

    /// Handle BIND_CONN_TO_SESSION.
    pub(crate) async fn bind_conn_to_session(
        &self,
        args: &BindConnToSessionArgs4,
        connection_id: u64,
    ) -> Result<BindConnToSessionRes4, NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);
        let Some(session) = inner.sessions.get_mut(&args.sessionid) else {
            return Err(NfsStat4::BadSession);
        };
        let response_dir = bind_connection_direction(session, args.dir, connection_id)?;
        if response_dir & CDFS4_BACK != 0 {
            info!(
                "metric=bind_conn_to_session_backchannel_ok connection_id={} client_dir={} server_dir={}",
                connection_id, args.dir, response_dir
            );
        }
        Ok(BindConnToSessionRes4 {
            sessionid: args.sessionid,
            dir: response_dir,
            use_conn_in_rdma_mode: false,
        })
    }

    /// Look up the client ID associated with a session.
    pub(crate) async fn session_clientid(&self, sessionid: &Sessionid4) -> Option<Clientid4> {
        let inner = self.inner.read().await;
        inner
            .sessions
            .get(sessionid)
            .map(|session| session.clientid)
    }

    pub(crate) async fn callback_connection_ids(&self, clientid: Clientid4) -> Vec<u64> {
        let inner = self.inner.read().await;
        inner
            .sessions
            .values()
            .filter(|session| session.clientid == clientid && session.backchannel.is_some())
            .flat_map(|session| session.back_connections.iter().copied())
            .collect()
    }

    pub(crate) async fn next_callback_target_on(
        &self,
        clientid: Clientid4,
        connection_id: u64,
    ) -> Option<CallbackTarget> {
        let mut inner = self.inner.write().await;
        let (sessionid, session) = inner.sessions.iter_mut().find(|(_, session)| {
            session.clientid == clientid
                && session.backchannel.is_some()
                && session.back_connections.contains(&connection_id)
        })?;
        let backchannel = session.backchannel.as_mut()?;
        let sequenceid = backchannel.next_sequenceid;
        backchannel.next_sequenceid = backchannel.next_sequenceid.wrapping_add(1).max(1);
        Some(CallbackTarget {
            sessionid: *sessionid,
            connection_id,
            cb_program: backchannel.cb_program,
            auth: backchannel.auth.clone(),
            sequenceid,
            highest_slotid: backchannel.highest_slotid,
        })
    }

    pub(crate) async fn remove_connection(&self, connection_id: u64) {
        let mut inner = self.inner.write().await;
        for session in inner.sessions.values_mut() {
            let _ = session.fore_connections.remove(&connection_id);
            let _ = session.back_connections.remove(&connection_id);
        }
    }

    pub(crate) async fn reclaim_complete(
        &self,
        clientid: Clientid4,
        one_fs: bool,
    ) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);
        let client = inner
            .clients
            .get_mut(&clientid)
            .ok_or(NfsStat4::StaleClientid)?;
        if one_fs {
            return Ok(());
        }
        if client.reclaim_complete_global {
            return Err(NfsStat4::CompleteAlready);
        }
        client.reclaim_complete_global = true;
        Ok(())
    }

    pub(crate) async fn validate_open_reclaim(
        &self,
        clientid: Clientid4,
        claim: &OpenClaim4,
    ) -> Result<(), NfsStat4> {
        self.reap_expired_clients().await;
        let inner = self.inner.read().await;
        let client = inner
            .clients
            .get(&clientid)
            .ok_or(NfsStat4::StaleClientid)?;
        if matches!(client.lease_state, ClientLeaseState::Revoked { .. }) {
            return Err(NfsStat4::StaleClientid);
        }
        match claim {
            OpenClaim4::Previous(_) if client.reclaim_complete_global => Err(NfsStat4::NoGrace),
            _ => Ok(()),
        }
    }

    pub(super) async fn reap_expired_clients(&self) {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);
    }

    pub(super) fn lease_deadline(&self, now: std::time::Instant) -> std::time::Instant {
        now + self.config.lease_duration
    }

    pub(super) fn reap_expired_clients_locked(
        &self,
        inner: &mut StateInner,
        now: std::time::Instant,
    ) {
        let expired_active: Vec<_> = inner
            .clients
            .iter()
            .filter_map(|(clientid, client)| match client.lease_state {
                ClientLeaseState::Active { deadline } if now >= deadline => Some(*clientid),
                _ => None,
            })
            .collect();

        for clientid in expired_active {
            Self::revoke_client_state(inner, clientid);
            if let Some(client) = inner.clients.get_mut(&clientid) {
                client.lease_state = ClientLeaseState::Revoked {
                    since: now,
                    status_flags: SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED,
                };
            }
        }

        let drop_revoked: Vec<_> = inner
            .clients
            .iter()
            .filter_map(|(clientid, client)| match client.lease_state {
                ClientLeaseState::Revoked { since, .. }
                    if now.duration_since(since) >= self.config.revoked_retention
                        || !inner
                            .sessions
                            .values()
                            .any(|session| session.clientid == *clientid) =>
                {
                    Some(*clientid)
                }
                _ => None,
            })
            .collect();
        for clientid in drop_revoked {
            let _ = Self::drop_client_state(inner, clientid);
        }
    }

    fn revoke_client_state(inner: &mut StateInner, clientid: Clientid4) {
        inner
            .owner_sequences
            .retain(|owner, _| owner.clientid != clientid);
        inner
            .open_files
            .retain(|_, state| state.clientid != clientid);
        inner
            .lock_files
            .retain(|_, state| state.owner.clientid != clientid);
        Self::remove_client_delegations_locked(inner, clientid);
    }

    pub(super) fn drop_client_state(inner: &mut StateInner, clientid: Clientid4) -> bool {
        inner
            .sessions
            .retain(|_, session| session.clientid != clientid);
        Self::revoke_client_state(inner, clientid);
        inner.clients.remove(&clientid).is_some()
    }

    /// Handle NFSv4.0 SETCLIENTID (RFC 7530 §16.33). Inserts an unconfirmed
    /// client lease and returns the clientid plus a server-chosen confirm
    /// verifier the client must echo back in SETCLIENTID_CONFIRM.
    pub(crate) async fn set_client_id(
        &self,
        args: &SetClientIdArgs4,
    ) -> Result<SetClientIdRes4, NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);

        // Drop any prior unconfirmed entries for the same owner so a retried
        // SETCLIENTID always issues a fresh record. A confirmed client whose
        // verifier still matches keeps its lease — re-issuing a new clientid
        // would needlessly revoke its state (§16.33.5).
        let existing = inner
            .clients
            .values()
            .find(|c| {
                c.owner.ownerid == args.client.ownerid
                    && c.owner.verifier == args.client.verifier
                    && c.confirmed
            })
            .map(|c| c.clientid);
        let stale: Vec<Clientid4> = inner
            .clients
            .values()
            .filter(|c| c.owner.ownerid == args.client.ownerid && !c.confirmed)
            .map(|c| c.clientid)
            .collect();
        for id in stale {
            let _ = Self::drop_client_state(&mut inner, id);
        }
        if existing.is_none() && inner.clients.len() >= MAX_CLIENTS {
            return Err(NfsStat4::Delay);
        }

        let clientid =
            existing.unwrap_or_else(|| self.next_clientid.fetch_add(1, Ordering::Relaxed));
        let confirm_verifier = self.next_v40_confirm_verifier(clientid);

        if let Some(existing_id) = existing {
            if let Some(client) = inner.clients.get_mut(&existing_id) {
                client.v40_confirm = Some(confirm_verifier);
                client.lease_state = ClientLeaseState::Active {
                    deadline: self.lease_deadline(now),
                };
            }
        } else {
            let _ = inner.clients.insert(
                clientid,
                ClientState {
                    clientid,
                    owner: copy_client_owner(&args.client),
                    confirmed: false,
                    reclaim_complete_global: false,
                    sequence_id: 1,
                    status_flags: 0,
                    replaced_clientid: None,
                    lease_state: ClientLeaseState::Active {
                        deadline: self.lease_deadline(now),
                    },
                    v40_confirm: Some(confirm_verifier),
                },
            );
        }

        Ok(SetClientIdRes4 {
            clientid,
            setclientid_confirm: confirm_verifier,
        })
    }

    /// Handle NFSv4.0 SETCLIENTID_CONFIRM (RFC 7530 §16.34). Validates the
    /// verifier the server returned earlier and promotes the client to
    /// confirmed.
    pub(crate) async fn set_client_id_confirm(
        &self,
        args: &SetClientIdConfirmArgs4,
    ) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);

        let client = inner
            .clients
            .get_mut(&args.clientid)
            .ok_or(NfsStat4::StaleClientid)?;

        match client.v40_confirm {
            Some(expected) if expected == args.verifier => {
                client.v40_confirm = None;
                client.confirmed = true;
                client.status_flags = 0;
                client.lease_state = ClientLeaseState::Active {
                    deadline: self.lease_deadline(now),
                };
                Ok(())
            }
            _ => Err(NfsStat4::StaleClientid),
        }
    }

    /// Handle NFSv4.0 RENEW (RFC 7530 §16.35). Extends the lease deadline
    /// for the named clientid or reports lease expiry.
    pub(crate) async fn renew(&self, clientid: Clientid4) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        let client = inner
            .clients
            .get_mut(&clientid)
            .ok_or(NfsStat4::StaleClientid)?;
        if !client.confirmed {
            return Err(NfsStat4::StaleClientid);
        }
        match client.lease_state {
            ClientLeaseState::Active { deadline } if now < deadline => {
                client.lease_state = ClientLeaseState::Active {
                    deadline: self.lease_deadline(now),
                };
                Ok(())
            }
            ClientLeaseState::Active { .. } | ClientLeaseState::Revoked { .. } => {
                Err(NfsStat4::Expired)
            }
        }
    }

    fn next_v40_confirm_verifier(&self, clientid: Clientid4) -> Verifier4 {
        // Mix the boot verifier with the issued clientid so two SETCLIENTID
        // calls from the same owner always get distinct confirm tokens, and
        // confirm tokens never collide across server restarts.
        let mut buf = [0u8; 8];
        let boot = u64::from_be_bytes(self.write_verifier);
        buf.copy_from_slice(&(boot ^ clientid).to_be_bytes());
        buf
    }

    pub(super) fn client_has_active_state(inner: &StateInner, clientid: Clientid4) -> bool {
        inner
            .sessions
            .values()
            .any(|session| session.clientid == clientid)
            || inner
                .open_files
                .values()
                .any(|state| state.clientid == clientid)
            || inner
                .lock_files
                .values()
                .any(|state| state.owner.clientid == clientid)
            || Self::has_live_client_delegations(inner, clientid)
    }
}

fn bind_connection_direction(
    session: &mut SessionState,
    client_dir: u32,
    connection_id: u64,
) -> Result<u32, NfsStat4> {
    match client_dir {
        CDFC4_FORE => {
            let _ = session.fore_connections.insert(connection_id);
            Ok(CDFS4_FORE)
        }
        CDFC4_BACK => {
            ensure_backchannel_configured(session)?;
            let _ = session.back_connections.insert(connection_id);
            Ok(CDFS4_BACK)
        }
        CDFC4_FORE_OR_BOTH => {
            let _ = session.fore_connections.insert(connection_id);
            if session.backchannel.is_some() {
                let _ = session.back_connections.insert(connection_id);
                Ok(CDFS4_BOTH)
            } else {
                Ok(CDFS4_FORE)
            }
        }
        CDFC4_BACK_OR_BOTH => {
            ensure_backchannel_configured(session)?;
            let _ = session.back_connections.insert(connection_id);
            let _ = session.fore_connections.insert(connection_id);
            Ok(CDFS4_BOTH)
        }
        _ => Err(NfsStat4::Inval),
    }
}

fn copy_client_owner(owner: &ClientOwner4) -> ClientOwner4 {
    // A decoded owner ID can share backing storage with the whole RPC record.
    ClientOwner4 {
        verifier: owner.verifier,
        ownerid: Bytes::copy_from_slice(&owner.ownerid),
    }
}

fn ensure_backchannel_configured(session: &SessionState) -> Result<(), NfsStat4> {
    if session.backchannel.is_some() {
        Ok(())
    } else {
        Err(NfsStat4::Inval)
    }
}

fn callback_backchannel(
    args: &CreateSessionArgs4,
    response_back_chan: &ChannelAttrs4,
) -> Option<BackchannelState> {
    let auth = callback_auth(&args.sec_parms)?;
    if args.cb_program == 0 {
        return None;
    }
    Some(BackchannelState {
        cb_program: args.cb_program,
        auth,
        next_sequenceid: 1,
        highest_slotid: response_back_chan.maxrequests.saturating_sub(1),
    })
}

fn callback_auth(sec_parms: &[CallbackSecParms4]) -> Option<OpaqueAuth> {
    for sec_parm in sec_parms {
        match sec_parm {
            CallbackSecParms4::None => return Some(OpaqueAuth::null()),
            CallbackSecParms4::Sys(params) => {
                let mut body = BytesMut::new();
                params.encode(&mut body);
                return Some(OpaqueAuth {
                    flavor: AuthFlavor::Sys as u32,
                    body: body.freeze(),
                });
            }
            CallbackSecParms4::RpcSecGss(_) => {}
        }
    }
    None
}
