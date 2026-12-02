use embednfs_proto::{NfsStat4, SequenceArgs4, SequenceRes4};

use super::StateManager;
use super::model::{
    CachedReplay, ClientLeaseState, ReplyLimits, SequenceCacheToken, SequenceReplay, SequenceReply,
    SessionState,
};

impl StateManager {
    fn sequence_res(
        session: &SessionState,
        args: &SequenceArgs4,
        status_flags: u32,
    ) -> SequenceRes4 {
        let highest_slot = (session.slots.len() - 1) as u32;
        SequenceRes4 {
            sessionid: args.sessionid,
            sequenceid: args.sequenceid,
            slotid: args.slotid,
            highest_slotid: highest_slot,
            target_highest_slotid: highest_slot,
            status_flags,
        }
    }

    /// Prepare forechannel SEQUENCE handling and classify the request as
    /// a new execution, a retry that should replay a cached reply, or an error.
    #[expect(
        clippy::indexing_slicing,
        reason = "BadSlot is returned locally before indexing the session slot table"
    )]
    pub(crate) async fn prepare_sequence(
        &self,
        args: &SequenceArgs4,
        fingerprint: [u8; 32],
        connection_id: u64,
        operation_count: usize,
        request_size: usize,
        minimum_reply_size: usize,
    ) -> SequenceReplay {
        let mut inner = self.inner.write().await;
        let now = self.config.now();
        self.reap_expired_clients_locked(&mut inner, now);

        let Some(session) = inner.sessions.get(&args.sessionid) else {
            return SequenceReplay::Error(NfsStat4::BadSession);
        };
        let clientid = session.clientid;

        let slot_idx = args.slotid as usize;
        if slot_idx >= session.slots.len() {
            return SequenceReplay::Error(NfsStat4::BadSlot);
        }
        if operation_count > session.fore_channel.maxoperations as usize {
            return SequenceReplay::Error(NfsStat4::TooManyOps);
        }
        if request_size > session.fore_channel.maxrequestsize as usize {
            return SequenceReplay::Error(NfsStat4::ReqTooBig);
        }
        let max_cached = session.fore_channel.maxresponsesize_cached as usize;
        let reply_limits = ReplyLimits {
            max_response: session.fore_channel.maxresponsesize as usize,
            max_cached: args.cachethis.then_some(max_cached),
        };
        if let Err(status) = reply_limits.check(minimum_reply_size) {
            return SequenceReplay::Error(status);
        }
        let Some(client) = inner.clients.get(&clientid) else {
            return SequenceReplay::Error(NfsStat4::BadSession);
        };
        if let ClientLeaseState::Revoked { status_flags, .. } = client.lease_state {
            let Some(session) = inner.sessions.get_mut(&args.sessionid) else {
                return SequenceReplay::Error(NfsStat4::BadSession);
            };
            if let Err(status) = bind_forechannel_for_sequence(session, connection_id) {
                return SequenceReplay::Error(status);
            }
            return SequenceReplay::StatusOnly(Self::sequence_res(session, args, status_flags));
        }
        let status_flags = client.status_flags;

        let replay = {
            let Some(session) = inner.sessions.get_mut(&args.sessionid) else {
                return SequenceReplay::Error(NfsStat4::BadSession);
            };
            if let Err(status) = bind_forechannel_for_sequence(session, connection_id) {
                return SequenceReplay::Error(status);
            }
            let slot = &mut session.slots[slot_idx];
            let retry_seq = slot.sequence_id.wrapping_sub(1);

            if args.sequenceid == slot.sequence_id {
                if slot.in_progress.is_some() {
                    return SequenceReplay::Error(NfsStat4::SeqMisordered);
                }
                slot.sequence_id = slot.sequence_id.wrapping_add(1);
                slot.in_progress = Some(fingerprint);
                slot.cached_reply = None;
                let res = Self::sequence_res(session, args, status_flags);
                SequenceReplay::Execute(
                    res,
                    SequenceCacheToken {
                        sessionid: args.sessionid,
                        slotid: args.slotid,
                        fingerprint,
                        reply_limits,
                        max_cached,
                    },
                )
            } else if args.sequenceid != retry_seq {
                SequenceReplay::Error(NfsStat4::SeqMisordered)
            } else if let Some(in_progress) = &slot.in_progress {
                if *in_progress == fingerprint {
                    SequenceReplay::Error(NfsStat4::Delay)
                } else {
                    SequenceReplay::Error(NfsStat4::SeqFalseRetry)
                }
            } else if let Some(cached) = &slot.cached_reply {
                if cached.fingerprint == fingerprint {
                    SequenceReplay::Replay(cached.reply.clone())
                } else {
                    SequenceReplay::Error(NfsStat4::SeqFalseRetry)
                }
            } else {
                SequenceReplay::Error(NfsStat4::Serverfault)
            }
        };

        if matches!(
            replay,
            SequenceReplay::Execute(_, _) | SequenceReplay::Replay(_)
        ) && let Some(client) = inner.clients.get_mut(&clientid)
        {
            client.lease_state = ClientLeaseState::Active {
                deadline: self.lease_deadline(now),
            };
        }

        replay
    }

    /// Complete a forechannel request and store the encoded Compound4Res body
    /// for future retries on the same slot/sequence.
    pub(crate) async fn finish_sequence(
        &self,
        token: SequenceCacheToken,
        reply: SequenceReply,
    ) -> Result<(), NfsStat4> {
        let mut inner = self.inner.write().await;

        let session = inner
            .sessions
            .get_mut(&token.sessionid)
            .ok_or(NfsStat4::BadSession)?;
        let slot_idx = token.slotid as usize;
        let slot = session.slots.get_mut(slot_idx).ok_or(NfsStat4::BadSlot)?;
        if slot.in_progress != Some(token.fingerprint) {
            return Err(NfsStat4::SeqMisordered);
        }

        slot.in_progress = None;
        slot.cached_reply = Some(CachedReplay {
            fingerprint: token.fingerprint,
            reply,
        });
        Ok(())
    }
}

fn bind_forechannel_for_sequence(
    session: &mut SessionState,
    connection_id: u64,
) -> Result<(), NfsStat4> {
    if session.back_connections.contains(&connection_id)
        && !session.fore_connections.contains(&connection_id)
    {
        return Err(NfsStat4::ConnNotBoundToSession);
    }
    let _ = session.fore_connections.insert(connection_id);
    Ok(())
}
