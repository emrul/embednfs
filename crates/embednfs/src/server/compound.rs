use tracing::{debug, info, trace};

use embednfs_proto::*;

use crate::fs::{FileSystem, RequestContext};
use crate::session::{CurrentStateidMode, NormalizedStateid};

use super::NfsServer;
use super::compound_limits::{CompoundReply, error_result_size};

#[derive(Default)]
pub(super) struct CompoundExecutionState {
    grant_call: Option<ReferringCall>,
    pub(super) current_fh: Option<NfsFh4>,
    current_stateid: Option<Stateid4>,
    saved_fh: Option<NfsFh4>,
    saved_stateid: Option<Stateid4>,
    /// COMPOUND minor version (0 = NFSv4.0, 1 = NFSv4.1, 2 = NFSv4.2).
    pub(super) minorversion: u32,
}

impl<F: FileSystem> NfsServer<F> {
    pub(super) async fn handle_compound(
        &self,
        args: Compound4Args,
        total_ops: usize,
        mut prepared_sequence: Option<NfsResop4>,
        request_ctx: &RequestContext,
        connection_id: u64,
        reply: &mut CompoundReply<'_>,
    ) -> Compound4Res {
        let op_names: Vec<&'static str> = args.argarray.iter().map(argop_name).collect();
        debug!(
            "COMPOUND: tag={:?}, minorversion={}, ops={}, sequence={:?}",
            args.tag, args.minorversion, total_ops, op_names
        );

        if !matches!(args.minorversion, 0..=2) {
            return Compound4Res {
                status: NfsStat4::MinorVersMismatch,
                tag: args.tag,
                resarray: vec![],
            };
        }

        let first_op = args.argarray.first();
        let starts_with_sequence = matches!(first_op, Some(NfsArgop4::Sequence(_)));
        let leading_sequence_sessionid = match first_op {
            Some(NfsArgop4::Sequence(sequence)) => Some(sequence.sessionid),
            _ => None,
        };
        let leading_sequence_clientid = match leading_sequence_sessionid {
            Some(sessionid) => self.state.session_clientid(&sessionid).await,
            None => None,
        };

        // NFSv4.0 has no SEQUENCE op; the v4.1 first-op gating only applies
        // to minor versions that carry session state.
        if args.minorversion != 0
            && let Some(first_op) = first_op
            && !starts_with_sequence
        {
            if allows_compound_without_sequence(first_op) {
                if total_ops != 1 {
                    let res = error_res_for_op(first_op, NfsStat4::NotOnlyOp);
                    reply.append_error(&res);
                    return Compound4Res {
                        status: NfsStat4::NotOnlyOp,
                        tag: args.tag,
                        resarray: vec![res],
                    };
                }
            } else {
                let status = if matches!(first_op, NfsArgop4::Illegal) {
                    NfsStat4::OpIllegal
                } else {
                    NfsStat4::OpNotInSession
                };
                let res = error_res_for_op(first_op, status);
                reply.append_error(&res);
                return Compound4Res {
                    status,
                    tag: args.tag,
                    resarray: vec![res],
                };
            }
        }

        let mut compound_state = CompoundExecutionState {
            grant_call: match first_op {
                Some(NfsArgop4::Sequence(seq)) => Some(ReferringCall {
                    sessionid: seq.sessionid,
                    slotid: seq.slotid,
                    sequenceid: seq.sequenceid,
                }),
                _ => None,
            },
            minorversion: args.minorversion,
            ..Default::default()
        };
        let mut resarray = Vec::with_capacity(total_ops);
        let mut overall_status = NfsStat4::Ok;

        let mut operations = args.argarray.into_iter().enumerate().peekable();
        while let Some((idx, op)) = operations.next() {
            if idx > 0 {
                if matches!(&op, NfsArgop4::Sequence(_)) {
                    let res = NfsResop4::Sequence(NfsStat4::SequencePos, None);
                    reply.append_error(&res);
                    resarray.push(res);
                    overall_status = NfsStat4::SequencePos;
                    break;
                }

                if let NfsArgop4::BindConnToSession(_) = &op {
                    let res = NfsResop4::BindConnToSession(NfsStat4::NotOnlyOp, None);
                    reply.append_error(&res);
                    resarray.push(res);
                    overall_status = NfsStat4::NotOnlyOp;
                    break;
                }

                if let NfsArgop4::DestroySession(args) = &op
                    && leading_sequence_sessionid == Some(args.sessionid)
                    && idx + 1 != total_ops
                {
                    let res = NfsResop4::DestroySession(NfsStat4::NotOnlyOp);
                    reply.append_error(&res);
                    resarray.push(res);
                    overall_status = NfsStat4::NotOnlyOp;
                    break;
                }

                if let (Some(clientid), NfsArgop4::DestroyClientid(args)) =
                    (leading_sequence_clientid, &op)
                    && args.clientid == clientid
                {
                    let res = NfsResop4::DestroyClientid(NfsStat4::ClientidBusy);
                    reply.append_error(&res);
                    resarray.push(res);
                    overall_status = NfsStat4::ClientidBusy;
                    break;
                }
            }

            let next_error = operations
                .peek()
                .map_or(0, |(_, next)| error_result_size(next));
            if let Err(status) = reply.check_operation(&op, next_error) {
                let res = error_res_for_op(&op, status);
                reply.append_error(&res);
                resarray.push(res);
                overall_status = status;
                break;
            }
            let (res, owner_sequence) = match (&op, prepared_sequence.take()) {
                (NfsArgop4::Sequence(_), Some(res)) if idx == 0 => (res, None),
                _ => {
                    let operation = self.handle_sequenced_op(
                        &op,
                        &mut compound_state,
                        request_ctx,
                        connection_id,
                        leading_sequence_clientid,
                    );
                    if self.cache_observer.is_some() {
                        super::NFS_ORIGIN
                            .scope(
                                super::NfsMutationOrigin {
                                    state: std::sync::Arc::downgrade(&self.state),
                                    client: leading_sequence_clientid,
                                    directories: Default::default(),
                                },
                                operation,
                            )
                            .await
                    } else {
                        operation.await
                    }
                }
            };
            let status = res_status(&res);
            if let Err(status) = reply.accept_result(
                &res,
                if status == NfsStat4::Ok {
                    next_error
                } else {
                    0
                },
            ) {
                let res = error_res_for_op(&op, status);
                reply.append_error(&res);
                resarray.push(res);
                overall_status = status;
                break;
            }
            if let Some(sequence) = owner_sequence {
                sequence.finish(&res, status, compound_state.current_fh.clone());
            }
            trace!("  result: op={}, status={:?}", resop_name(&res), status);
            if status != NfsStat4::Ok {
                debug!("  op failed: status={:?}", status);
            }
            apply_compound_state_transition(&op, &res, &mut compound_state);
            resarray.push(res);

            if status != NfsStat4::Ok {
                overall_status = status;
                break;
            }
        }

        Compound4Res {
            status: overall_status,
            tag: args.tag,
            resarray,
        }
    }

    pub(super) async fn handle_op(
        &self,
        op: &NfsArgop4,
        state: &mut CompoundExecutionState,
        request_ctx: &RequestContext,
        connection_id: u64,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        match op {
            NfsArgop4::Access(args) => self.op_access(request_ctx, args, &state.current_fh).await,
            NfsArgop4::Close(args) => {
                self.op_close(
                    request_ctx,
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Commit(args) => self.op_commit(request_ctx, args, &state.current_fh).await,
            NfsArgop4::Create(args) => {
                self.op_create(request_ctx, args, &mut state.current_fh, sequence_clientid)
                    .await
            }
            NfsArgop4::Getattr(args) => {
                self.op_getattr(request_ctx, args, &state.current_fh, state.minorversion)
                    .await
            }
            NfsArgop4::Getfh => self.op_getfh(&state.current_fh),
            NfsArgop4::Link(args) => {
                self.op_link(
                    request_ctx,
                    args,
                    &state.current_fh,
                    &state.saved_fh,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Lookup(args) => {
                self.op_lookup(request_ctx, args, &mut state.current_fh)
                    .await
            }
            NfsArgop4::Lookupp => self.op_lookupp(request_ctx, &mut state.current_fh).await,
            NfsArgop4::Open(args) => {
                if let Some(clientid) = sequence_clientid
                    && let Err(status) = self
                        .state
                        .validate_open_reclaim(clientid, &args.claim)
                        .await
                {
                    return NfsResop4::Open(status, None);
                }
                self.op_open(
                    request_ctx,
                    args,
                    &mut state.current_fh,
                    state.minorversion,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Putfh(args) => {
                if !Self::fh_has_valid_format(&args.object) {
                    return NfsResop4::Putfh(NfsStat4::Badhandle);
                }
                state.current_fh = Some(args.object.clone());
                NfsResop4::Putfh(NfsStat4::Ok)
            }
            NfsArgop4::Putpubfh => match self.root_object().await {
                Ok(root) => match self.state.object_to_fh(&root) {
                    Some(fh) => {
                        state.current_fh = Some(fh);
                        NfsResop4::Putpubfh(NfsStat4::Ok)
                    }
                    None => NfsResop4::Putpubfh(NfsStat4::Stale),
                },
                Err(e) => NfsResop4::Putpubfh(e.to_nfsstat4()),
            },
            NfsArgop4::Putrootfh => match self.root_object().await {
                Ok(root) => match self.state.object_to_fh(&root) {
                    Some(fh) => {
                        state.current_fh = Some(fh);
                        NfsResop4::Putrootfh(NfsStat4::Ok)
                    }
                    None => NfsResop4::Putrootfh(NfsStat4::Stale),
                },
                Err(e) => NfsResop4::Putrootfh(e.to_nfsstat4()),
            },
            NfsArgop4::Read(args) => {
                self.op_read(
                    request_ctx,
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Readdir(args) => {
                self.op_readdir(request_ctx, args, &state.current_fh, state.minorversion)
                    .await
            }
            NfsArgop4::Readlink => self.op_readlink(request_ctx, &state.current_fh).await,
            NfsArgop4::Remove(args) => {
                self.op_remove(request_ctx, args, &state.current_fh, sequence_clientid)
                    .await
            }
            NfsArgop4::Rename(args) => {
                self.op_rename(
                    request_ctx,
                    args,
                    &state.current_fh,
                    &state.saved_fh,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Restorefh => {
                if let Some(fh) = state.saved_fh.clone() {
                    state.current_fh = Some(fh);
                    NfsResop4::Restorefh(NfsStat4::Ok)
                } else {
                    NfsResop4::Restorefh(NfsStat4::Nofilehandle)
                }
            }
            NfsArgop4::Savefh => {
                if let Some(fh) = state.current_fh.clone() {
                    state.saved_fh = Some(fh);
                    NfsResop4::Savefh(NfsStat4::Ok)
                } else {
                    NfsResop4::Savefh(NfsStat4::Nofilehandle)
                }
            }
            NfsArgop4::Secinfo(_) => NfsResop4::Secinfo(NfsStat4::Ok, self.secinfo_flavors()),
            NfsArgop4::Setattr(args) => {
                self.op_setattr(
                    request_ctx,
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Write(args) => {
                self.op_write(
                    request_ctx,
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::ExchangeId(args) => match self.state.exchange_id(args).await {
                Ok(res) => NfsResop4::ExchangeId(NfsStat4::Ok, Some(res)),
                Err(status) => NfsResop4::ExchangeId(status, None),
            },
            NfsArgop4::CreateSession(args) => {
                match self.state.create_session(args, connection_id).await {
                    Ok(res) => NfsResop4::CreateSession(NfsStat4::Ok, Some(res)),
                    Err(status) => NfsResop4::CreateSession(status, None),
                }
            }
            NfsArgop4::DestroySession(args) => {
                match self
                    .state
                    .destroy_session(&args.sessionid, connection_id)
                    .await
                {
                    Ok(()) => NfsResop4::DestroySession(NfsStat4::Ok),
                    Err(status) => NfsResop4::DestroySession(status),
                }
            }
            NfsArgop4::Sequence(_) => NfsResop4::Sequence(NfsStat4::Serverfault, None),
            NfsArgop4::ReclaimComplete(args) => {
                self.op_reclaim_complete(args, &state.current_fh, sequence_clientid)
                    .await
            }
            NfsArgop4::DestroyClientid(args) => {
                match self.state.destroy_clientid(args.clientid).await {
                    Ok(()) => NfsResop4::DestroyClientid(NfsStat4::Ok),
                    Err(status) => NfsResop4::DestroyClientid(status),
                }
            }
            NfsArgop4::BindConnToSession(args) => {
                match self.state.bind_conn_to_session(args, connection_id).await {
                    Ok(res) => NfsResop4::BindConnToSession(NfsStat4::Ok, Some(res)),
                    Err(status) => NfsResop4::BindConnToSession(status, None),
                }
            }
            NfsArgop4::SecInfoNoName(style) => {
                self.op_secinfo_no_name(request_ctx, *style, &mut state.current_fh)
                    .await
            }
            NfsArgop4::FreeStateid(args) => {
                let stateid = match self.state.normalize_stateid(
                    &args.stateid,
                    state.current_stateid,
                    CurrentStateidMode::ZeroSeqid,
                ) {
                    Ok(NormalizedStateid::Concrete(stateid)) => stateid,
                    Ok(NormalizedStateid::Anonymous | NormalizedStateid::Bypass) => {
                        return NfsResop4::FreeStateid(NfsStat4::BadStateid);
                    }
                    Err(status) => return NfsResop4::FreeStateid(status),
                };
                match self.state.free_stateid(&stateid).await {
                    Ok(()) => NfsResop4::FreeStateid(NfsStat4::Ok),
                    Err(status) => NfsResop4::FreeStateid(status),
                }
            }
            NfsArgop4::TestStateid(args) => {
                let results = self
                    .state
                    .test_stateids(&args.stateids, state.current_stateid)
                    .await;
                NfsResop4::TestStateid(NfsStat4::Ok, results)
            }
            NfsArgop4::DelegReturn(args) => {
                if self.delegation_state_ops_enabled(state.minorversion) {
                    let stateid = match self.state.normalize_stateid(
                        &args.stateid,
                        state.current_stateid,
                        CurrentStateidMode::ZeroSeqid,
                    ) {
                        Ok(NormalizedStateid::Concrete(stateid)) => stateid,
                        Ok(NormalizedStateid::Anonymous | NormalizedStateid::Bypass) => {
                            return NfsResop4::DelegReturn(NfsStat4::BadStateid);
                        }
                        Err(status) => return NfsResop4::DelegReturn(status),
                    };
                    match self
                        .state
                        .return_delegation_state(&stateid, sequence_clientid)
                        .await
                    {
                        Ok(()) => {
                            info!("metric=delegreturn_seen clientid={:?}", sequence_clientid);
                            NfsResop4::DelegReturn(NfsStat4::Ok)
                        }
                        Err(status) => NfsResop4::DelegReturn(status),
                    }
                } else {
                    NfsResop4::DelegReturn(NfsStat4::Ok)
                }
            }
            NfsArgop4::OpenConfirm(args) => {
                if state.minorversion != 0 {
                    NfsResop4::OpenConfirm(NfsStat4::Notsupp, None)
                } else {
                    // RFC 7530 §16.18: validate the stateid we returned in
                    // OPEN, bump the server-side seqid, return the new
                    // stateid. Subsequent ops (WRITE etc.) must use the
                    // bumped seqid — previously we only bumped the response
                    // and left server state stale, which produced
                    // NFS4ERR_BAD_STATEID on the next WRITE.
                    match self.state.confirm_open_state(&args.open_stateid).await {
                        Ok(stateid) => NfsResop4::OpenConfirm(NfsStat4::Ok, Some(stateid)),
                        Err(status) => NfsResop4::OpenConfirm(status, None),
                    }
                }
            }
            NfsArgop4::Renew(clientid) => {
                if state.minorversion != 0 {
                    NfsResop4::Renew(NfsStat4::Notsupp)
                } else {
                    match self.state.renew(*clientid).await {
                        Ok(()) => NfsResop4::Renew(NfsStat4::Ok),
                        Err(status) => NfsResop4::Renew(status),
                    }
                }
            }
            NfsArgop4::SetClientId(args) => {
                if state.minorversion != 0 {
                    NfsResop4::SetClientId(NfsStat4::Notsupp, None)
                } else {
                    match self.state.set_client_id(args).await {
                        Ok(res) => NfsResop4::SetClientId(NfsStat4::Ok, Some(res)),
                        Err(status) => NfsResop4::SetClientId(status, None),
                    }
                }
            }
            NfsArgop4::SetClientIdConfirm(args) => {
                if state.minorversion != 0 {
                    NfsResop4::SetClientIdConfirm(NfsStat4::Notsupp)
                } else {
                    match self.state.set_client_id_confirm(args).await {
                        Ok(()) => NfsResop4::SetClientIdConfirm(NfsStat4::Ok),
                        Err(status) => NfsResop4::SetClientIdConfirm(status),
                    }
                }
            }
            NfsArgop4::ReleaseLockowner(args) => {
                if state.minorversion != 0 {
                    NfsResop4::ReleaseLockowner(NfsStat4::Notsupp)
                } else {
                    let result = self.state.release_lock_owner(&args.lock_owner).await;
                    NfsResop4::ReleaseLockowner(result.err().unwrap_or(NfsStat4::Ok))
                }
            }
            NfsArgop4::Lock(_) | NfsArgop4::Lockt(_) | NfsArgop4::Locku(_)
                if state.minorversion != 0 && sequence_clientid.is_none() =>
            {
                error_res_for_op(op, NfsStat4::BadStateid)
            }
            NfsArgop4::Lock(args) => {
                self.op_lock(
                    request_ctx,
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::Lockt(args) => {
                self.op_lockt(request_ctx, args, &state.current_fh, sequence_clientid)
                    .await
            }
            NfsArgop4::Locku(args) => {
                self.op_locku(
                    args,
                    &state.current_fh,
                    state.current_stateid,
                    sequence_clientid,
                )
                .await
            }
            NfsArgop4::OpenAttr(args) => {
                self.op_openattr(request_ctx, args, &mut state.current_fh)
                    .await
            }
            NfsArgop4::DelegPurge => {
                if self.delegation_state_ops_enabled(state.minorversion)
                    && let Some(clientid) = sequence_clientid
                {
                    self.state.purge_client_delegations(clientid).await;
                }
                NfsResop4::DelegPurge(NfsStat4::Ok)
            }
            NfsArgop4::Verify(vattr) => {
                self.op_verify(
                    request_ctx,
                    vattr,
                    &state.current_fh,
                    false,
                    state.minorversion,
                )
                .await
            }
            NfsArgop4::Nverify(vattr) => {
                self.op_verify(
                    request_ctx,
                    vattr,
                    &state.current_fh,
                    true,
                    state.minorversion,
                )
                .await
            }
            NfsArgop4::OpenDowngrade(args) => {
                self.op_open_downgrade(args, state.current_stateid, sequence_clientid)
                    .await
            }
            NfsArgop4::LayoutGet => NfsResop4::LayoutGet(NfsStat4::Notsupp, None),
            NfsArgop4::LayoutReturn => NfsResop4::LayoutReturn(NfsStat4::Notsupp, None),
            NfsArgop4::LayoutCommit => NfsResop4::LayoutCommit(NfsStat4::Notsupp, None),
            NfsArgop4::GetDirDelegation => {
                self.op_get_dir_delegation(
                    request_ctx,
                    &state.current_fh,
                    state.minorversion,
                    sequence_clientid,
                    state.grant_call,
                )
                .await
            }
            NfsArgop4::WantDelegation => NfsResop4::WantDelegation(NfsStat4::Notsupp, None),
            NfsArgop4::BackchannelCtl => NfsResop4::BackchannelCtl(NfsStat4::Notsupp),
            NfsArgop4::GetDeviceInfo => NfsResop4::GetDeviceInfo(NfsStat4::Notsupp, None),
            NfsArgop4::GetDeviceList => NfsResop4::GetDeviceList(NfsStat4::Notsupp, None),
            NfsArgop4::SetSsv => NfsResop4::SetSsv(NfsStat4::Notsupp, None),
            NfsArgop4::Getxattr(args) => {
                self.op_getxattr(request_ctx, args, &state.current_fh).await
            }
            NfsArgop4::Setxattr(args) => {
                self.op_setxattr(request_ctx, args, &state.current_fh).await
            }
            NfsArgop4::Listxattrs(args) => {
                self.op_listxattrs(request_ctx, args, &state.current_fh)
                    .await
            }
            NfsArgop4::Removexattr(args) => {
                self.op_removexattr(request_ctx, args, &state.current_fh)
                    .await
            }
            NfsArgop4::Unsupported(opnum) => NfsResop4::Unsupported(*opnum, NfsStat4::Notsupp),
            NfsArgop4::Illegal => NfsResop4::Illegal(NfsStat4::OpIllegal),
        }
    }
}

impl<F: FileSystem> NfsServer<F> {
    fn delegation_state_ops_enabled(&self, minorversion: u32) -> bool {
        minorversion != 0 && self.delegation_config.directory_delegations
    }
}

fn returned_stateid(res: &NfsResop4) -> Option<Stateid4> {
    match res {
        NfsResop4::Open(NfsStat4::Ok, Some(open)) => Some(open.stateid),
        NfsResop4::Close(NfsStat4::Ok, stateid) => Some(*stateid),
        NfsResop4::Lock(NfsStat4::Ok, Some(stateid), _) => Some(*stateid),
        NfsResop4::Locku(NfsStat4::Ok, Some(stateid)) => Some(*stateid),
        NfsResop4::OpenDowngrade(NfsStat4::Ok, Some(stateid)) => Some(*stateid),
        NfsResop4::GetDirDelegation(NfsStat4::Ok, Some(GetDirDelegationRes4::Ok(ok))) => {
            Some(ok.stateid)
        }
        _ => None,
    }
}

fn apply_compound_state_transition(
    op: &NfsArgop4,
    res: &NfsResop4,
    state: &mut CompoundExecutionState,
) {
    if res_status(res) != NfsStat4::Ok {
        return;
    }

    if let Some(stateid) = returned_stateid(res) {
        state.current_stateid = Some(stateid);
    }

    match op {
        NfsArgop4::Savefh => {
            state.saved_fh = state.current_fh.clone();
            state.saved_stateid = state.current_stateid;
        }
        NfsArgop4::Restorefh => {
            state.current_stateid = state.saved_stateid;
        }
        NfsArgop4::Putfh(_)
        | NfsArgop4::Putpubfh
        | NfsArgop4::Putrootfh
        | NfsArgop4::Lookup(_)
        | NfsArgop4::Lookupp
        | NfsArgop4::Create(_)
        | NfsArgop4::OpenAttr(_) => {
            state.current_stateid = state.current_fh.as_ref().map(|_| Stateid4::ANONYMOUS);
        }
        NfsArgop4::SecInfoNoName(_) => {
            state.current_stateid = state.current_fh.as_ref().map(|_| Stateid4::ANONYMOUS);
        }
        _ => {}
    }
}

pub(super) fn sequence_error_compound(tag: &str, status: NfsStat4) -> Compound4Res {
    Compound4Res {
        status,
        tag: tag.to_string(),
        resarray: vec![NfsResop4::Sequence(status, None)],
    }
}

pub(super) fn sequence_only_compound(tag: &str, res: SequenceRes4) -> Compound4Res {
    Compound4Res {
        status: NfsStat4::Ok,
        tag: tag.to_string(),
        resarray: vec![NfsResop4::Sequence(NfsStat4::Ok, Some(res))],
    }
}

fn allows_compound_without_sequence(op: &NfsArgop4) -> bool {
    matches!(
        op,
        NfsArgop4::ExchangeId(_)
            | NfsArgop4::CreateSession(_)
            | NfsArgop4::DestroySession(_)
            | NfsArgop4::DestroyClientid(_)
            | NfsArgop4::BindConnToSession(_)
    )
}

pub(super) fn error_res_for_op(op: &NfsArgop4, status: NfsStat4) -> NfsResop4 {
    match op {
        NfsArgop4::Access(_) => NfsResop4::Access(status, 0, 0),
        NfsArgop4::Close(_) => NfsResop4::Close(status, Stateid4::default()),
        NfsArgop4::Commit(_) => NfsResop4::Commit(status, [0u8; 8]),
        NfsArgop4::Create(_) => NfsResop4::Create(status, None, Bitmap4::new()),
        NfsArgop4::Getattr(_) => NfsResop4::Getattr(status, None),
        NfsArgop4::Getfh => NfsResop4::Getfh(status, None),
        NfsArgop4::Link(_) => NfsResop4::Link(status, None),
        NfsArgop4::Lookup(_) => NfsResop4::Lookup(status),
        NfsArgop4::Lookupp => NfsResop4::Lookupp(status),
        NfsArgop4::Open(_) => NfsResop4::Open(status, None),
        NfsArgop4::Putfh(_) => NfsResop4::Putfh(status),
        NfsArgop4::Putpubfh => NfsResop4::Putpubfh(status),
        NfsArgop4::Putrootfh => NfsResop4::Putrootfh(status),
        NfsArgop4::Read(_) => NfsResop4::Read(status, None),
        NfsArgop4::Readdir(_) => NfsResop4::Readdir(status, None),
        NfsArgop4::Readlink => NfsResop4::Readlink(status, None),
        NfsArgop4::Remove(_) => NfsResop4::Remove(status, None),
        NfsArgop4::Rename(_) => NfsResop4::Rename(status, None, None),
        NfsArgop4::Restorefh => NfsResop4::Restorefh(status),
        NfsArgop4::Savefh => NfsResop4::Savefh(status),
        NfsArgop4::Secinfo(_) => NfsResop4::Secinfo(status, vec![]),
        NfsArgop4::Setattr(_) => NfsResop4::Setattr(status, Bitmap4::new()),
        NfsArgop4::Write(_) => NfsResop4::Write(status, None),
        NfsArgop4::ExchangeId(_) => NfsResop4::ExchangeId(status, None),
        NfsArgop4::CreateSession(_) => NfsResop4::CreateSession(status, None),
        NfsArgop4::DestroySession(_) => NfsResop4::DestroySession(status),
        NfsArgop4::Sequence(_) => NfsResop4::Sequence(status, None),
        NfsArgop4::ReclaimComplete(_) => NfsResop4::ReclaimComplete(status),
        NfsArgop4::DestroyClientid(_) => NfsResop4::DestroyClientid(status),
        NfsArgop4::BindConnToSession(_) => NfsResop4::BindConnToSession(status, None),
        NfsArgop4::SecInfoNoName(_) => NfsResop4::SecInfoNoName(status, vec![]),
        NfsArgop4::FreeStateid(_) => NfsResop4::FreeStateid(status),
        NfsArgop4::TestStateid(_) => NfsResop4::TestStateid(status, vec![]),
        NfsArgop4::DelegReturn(_) => NfsResop4::DelegReturn(status),
        NfsArgop4::OpenConfirm(_) => NfsResop4::OpenConfirm(status, None),
        NfsArgop4::Renew(_) => NfsResop4::Renew(status),
        NfsArgop4::SetClientId(_) => NfsResop4::SetClientId(status, None),
        NfsArgop4::SetClientIdConfirm(_) => NfsResop4::SetClientIdConfirm(status),
        NfsArgop4::ReleaseLockowner(_) => NfsResop4::ReleaseLockowner(status),
        NfsArgop4::Lock(_) => NfsResop4::Lock(status, None, None),
        NfsArgop4::Lockt(_) => NfsResop4::Lockt(status, None),
        NfsArgop4::Locku(_) => NfsResop4::Locku(status, None),
        NfsArgop4::OpenAttr(_) => NfsResop4::OpenAttr(status),
        NfsArgop4::DelegPurge => NfsResop4::DelegPurge(status),
        NfsArgop4::Verify(_) => NfsResop4::Verify(status),
        NfsArgop4::Nverify(_) => NfsResop4::Nverify(status),
        NfsArgop4::OpenDowngrade(_) => NfsResop4::OpenDowngrade(status, None),
        NfsArgop4::LayoutGet => NfsResop4::LayoutGet(status, None),
        NfsArgop4::LayoutReturn => NfsResop4::LayoutReturn(status, None),
        NfsArgop4::LayoutCommit => NfsResop4::LayoutCommit(status, None),
        NfsArgop4::GetDirDelegation => NfsResop4::GetDirDelegation(status, None),
        NfsArgop4::WantDelegation => NfsResop4::WantDelegation(status, None),
        NfsArgop4::BackchannelCtl => NfsResop4::BackchannelCtl(status),
        NfsArgop4::GetDeviceInfo => NfsResop4::GetDeviceInfo(status, None),
        NfsArgop4::GetDeviceList => NfsResop4::GetDeviceList(status, None),
        NfsArgop4::SetSsv => NfsResop4::SetSsv(status, None),
        NfsArgop4::Getxattr(_) => NfsResop4::Getxattr(status, None),
        NfsArgop4::Setxattr(_) => NfsResop4::Setxattr(status, None),
        NfsArgop4::Listxattrs(_) => NfsResop4::Listxattrs(status, None),
        NfsArgop4::Removexattr(_) => NfsResop4::Removexattr(status, None),
        NfsArgop4::Unsupported(opnum) => NfsResop4::Unsupported(*opnum, status),
        NfsArgop4::Illegal => NfsResop4::Illegal(status),
    }
}

fn argop_name(op: &NfsArgop4) -> &'static str {
    match op {
        NfsArgop4::Access(_) => "ACCESS",
        NfsArgop4::Close(_) => "CLOSE",
        NfsArgop4::Commit(_) => "COMMIT",
        NfsArgop4::Create(_) => "CREATE",
        NfsArgop4::Getattr(_) => "GETATTR",
        NfsArgop4::Getfh => "GETFH",
        NfsArgop4::Link(_) => "LINK",
        NfsArgop4::Lookup(_) => "LOOKUP",
        NfsArgop4::Lookupp => "LOOKUPP",
        NfsArgop4::Open(_) => "OPEN",
        NfsArgop4::Putfh(_) => "PUTFH",
        NfsArgop4::Putpubfh => "PUTPUBFH",
        NfsArgop4::Putrootfh => "PUTROOTFH",
        NfsArgop4::Read(_) => "READ",
        NfsArgop4::Readdir(_) => "READDIR",
        NfsArgop4::Readlink => "READLINK",
        NfsArgop4::Remove(_) => "REMOVE",
        NfsArgop4::Rename(_) => "RENAME",
        NfsArgop4::Restorefh => "RESTOREFH",
        NfsArgop4::Savefh => "SAVEFH",
        NfsArgop4::Secinfo(_) => "SECINFO",
        NfsArgop4::Setattr(_) => "SETATTR",
        NfsArgop4::Write(_) => "WRITE",
        NfsArgop4::ExchangeId(_) => "EXCHANGE_ID",
        NfsArgop4::CreateSession(_) => "CREATE_SESSION",
        NfsArgop4::DestroySession(_) => "DESTROY_SESSION",
        NfsArgop4::Sequence(_) => "SEQUENCE",
        NfsArgop4::ReclaimComplete(_) => "RECLAIM_COMPLETE",
        NfsArgop4::DestroyClientid(_) => "DESTROY_CLIENTID",
        NfsArgop4::BindConnToSession(_) => "BIND_CONN_TO_SESSION",
        NfsArgop4::SecInfoNoName(_) => "SECINFO_NO_NAME",
        NfsArgop4::FreeStateid(_) => "FREE_STATEID",
        NfsArgop4::TestStateid(_) => "TEST_STATEID",
        NfsArgop4::DelegReturn(_) => "DELEGRETURN",
        NfsArgop4::OpenConfirm(_) => "OPEN_CONFIRM",
        NfsArgop4::Renew(_) => "RENEW",
        NfsArgop4::SetClientId(_) => "SETCLIENTID",
        NfsArgop4::SetClientIdConfirm(_) => "SETCLIENTID_CONFIRM",
        NfsArgop4::ReleaseLockowner(_) => "RELEASE_LOCKOWNER",
        NfsArgop4::Lock(_) => "LOCK",
        NfsArgop4::Lockt(_) => "LOCKT",
        NfsArgop4::Locku(_) => "LOCKU",
        NfsArgop4::OpenAttr(_) => "OPENATTR",
        NfsArgop4::DelegPurge => "DELEGPURGE",
        NfsArgop4::Verify(_) => "VERIFY",
        NfsArgop4::Nverify(_) => "NVERIFY",
        NfsArgop4::OpenDowngrade(_) => "OPEN_DOWNGRADE",
        NfsArgop4::LayoutGet => "LAYOUTGET",
        NfsArgop4::LayoutReturn => "LAYOUTRETURN",
        NfsArgop4::LayoutCommit => "LAYOUTCOMMIT",
        NfsArgop4::GetDirDelegation => "GET_DIR_DELEGATION",
        NfsArgop4::WantDelegation => "WANT_DELEGATION",
        NfsArgop4::BackchannelCtl => "BACKCHANNEL_CTL",
        NfsArgop4::GetDeviceInfo => "GETDEVICEINFO",
        NfsArgop4::GetDeviceList => "GETDEVICELIST",
        NfsArgop4::SetSsv => "SET_SSV",
        NfsArgop4::Getxattr(_) => "GETXATTR",
        NfsArgop4::Setxattr(_) => "SETXATTR",
        NfsArgop4::Listxattrs(_) => "LISTXATTRS",
        NfsArgop4::Removexattr(_) => "REMOVEXATTR",
        NfsArgop4::Unsupported(_) => "UNSUPPORTED",
        NfsArgop4::Illegal => "ILLEGAL",
    }
}

pub(super) fn res_status(res: &NfsResop4) -> NfsStat4 {
    match res {
        NfsResop4::Access(s, _, _) => *s,
        NfsResop4::Close(s, _) => *s,
        NfsResop4::Commit(s, _) => *s,
        NfsResop4::Create(s, _, _) => *s,
        NfsResop4::Getattr(s, _) => *s,
        NfsResop4::Getfh(s, _) => *s,
        NfsResop4::Link(s, _) => *s,
        NfsResop4::Lookup(s) => *s,
        NfsResop4::Lookupp(s) => *s,
        NfsResop4::Open(s, _) => *s,
        NfsResop4::Putfh(s) => *s,
        NfsResop4::Putpubfh(s) => *s,
        NfsResop4::Putrootfh(s) => *s,
        NfsResop4::Read(s, _) => *s,
        NfsResop4::Readdir(s, _) => *s,
        NfsResop4::Readlink(s, _) => *s,
        NfsResop4::Remove(s, _) => *s,
        NfsResop4::Rename(s, _, _) => *s,
        NfsResop4::Restorefh(s) => *s,
        NfsResop4::Savefh(s) => *s,
        NfsResop4::Secinfo(s, _) => *s,
        NfsResop4::Setattr(s, _) => *s,
        NfsResop4::Write(s, _) => *s,
        NfsResop4::ExchangeId(s, _) => *s,
        NfsResop4::CreateSession(s, _) => *s,
        NfsResop4::DestroySession(s) => *s,
        NfsResop4::Sequence(s, _) => *s,
        NfsResop4::ReclaimComplete(s) => *s,
        NfsResop4::DestroyClientid(s) => *s,
        NfsResop4::BindConnToSession(s, _) => *s,
        NfsResop4::SecInfoNoName(s, _) => *s,
        NfsResop4::FreeStateid(s) => *s,
        NfsResop4::TestStateid(s, _) => *s,
        NfsResop4::DelegReturn(s) => *s,
        NfsResop4::OpenConfirm(s, _) => *s,
        NfsResop4::Renew(s) => *s,
        NfsResop4::SetClientId(s, _) => *s,
        NfsResop4::SetClientIdConfirm(s) => *s,
        NfsResop4::ReleaseLockowner(s) => *s,
        NfsResop4::Lock(s, _, _) => *s,
        NfsResop4::Lockt(s, _) => *s,
        NfsResop4::Locku(s, _) => *s,
        NfsResop4::OpenAttr(s) => *s,
        NfsResop4::DelegPurge(s) => *s,
        NfsResop4::Verify(s) => *s,
        NfsResop4::Nverify(s) => *s,
        NfsResop4::OpenDowngrade(s, _) => *s,
        NfsResop4::LayoutGet(s, _) => *s,
        NfsResop4::LayoutReturn(s, _) => *s,
        NfsResop4::LayoutCommit(s, _) => *s,
        NfsResop4::GetDirDelegation(s, _) => *s,
        NfsResop4::WantDelegation(s, _) => *s,
        NfsResop4::BackchannelCtl(s) => *s,
        NfsResop4::GetDeviceInfo(s, _) => *s,
        NfsResop4::GetDeviceList(s, _) => *s,
        NfsResop4::SetSsv(s, _) => *s,
        NfsResop4::Getxattr(s, _) => *s,
        NfsResop4::Setxattr(s, _) => *s,
        NfsResop4::Listxattrs(s, _) => *s,
        NfsResop4::Removexattr(s, _) => *s,
        NfsResop4::Unsupported(_, s) => *s,
        NfsResop4::Illegal(s) => *s,
    }
}

fn resop_name(res: &NfsResop4) -> &'static str {
    match res {
        NfsResop4::Access(_, _, _) => "ACCESS",
        NfsResop4::Close(_, _) => "CLOSE",
        NfsResop4::Commit(_, _) => "COMMIT",
        NfsResop4::Create(_, _, _) => "CREATE",
        NfsResop4::Getattr(_, _) => "GETATTR",
        NfsResop4::Getfh(_, _) => "GETFH",
        NfsResop4::Link(_, _) => "LINK",
        NfsResop4::Lookup(_) => "LOOKUP",
        NfsResop4::Lookupp(_) => "LOOKUPP",
        NfsResop4::Open(_, _) => "OPEN",
        NfsResop4::Putfh(_) => "PUTFH",
        NfsResop4::Putpubfh(_) => "PUTPUBFH",
        NfsResop4::Putrootfh(_) => "PUTROOTFH",
        NfsResop4::Read(_, _) => "READ",
        NfsResop4::Readdir(_, _) => "READDIR",
        NfsResop4::Readlink(_, _) => "READLINK",
        NfsResop4::Remove(_, _) => "REMOVE",
        NfsResop4::Rename(_, _, _) => "RENAME",
        NfsResop4::Restorefh(_) => "RESTOREFH",
        NfsResop4::Savefh(_) => "SAVEFH",
        NfsResop4::Secinfo(_, _) => "SECINFO",
        NfsResop4::Setattr(_, _) => "SETATTR",
        NfsResop4::Write(_, _) => "WRITE",
        NfsResop4::ExchangeId(_, _) => "EXCHANGE_ID",
        NfsResop4::CreateSession(_, _) => "CREATE_SESSION",
        NfsResop4::DestroySession(_) => "DESTROY_SESSION",
        NfsResop4::Sequence(_, _) => "SEQUENCE",
        NfsResop4::ReclaimComplete(_) => "RECLAIM_COMPLETE",
        NfsResop4::DestroyClientid(_) => "DESTROY_CLIENTID",
        NfsResop4::BindConnToSession(_, _) => "BIND_CONN_TO_SESSION",
        NfsResop4::SecInfoNoName(_, _) => "SECINFO_NO_NAME",
        NfsResop4::FreeStateid(_) => "FREE_STATEID",
        NfsResop4::TestStateid(_, _) => "TEST_STATEID",
        NfsResop4::DelegReturn(_) => "DELEGRETURN",
        NfsResop4::OpenConfirm(_, _) => "OPEN_CONFIRM",
        NfsResop4::Renew(_) => "RENEW",
        NfsResop4::SetClientId(_, _) => "SETCLIENTID",
        NfsResop4::SetClientIdConfirm(_) => "SETCLIENTID_CONFIRM",
        NfsResop4::ReleaseLockowner(_) => "RELEASE_LOCKOWNER",
        NfsResop4::Lock(_, _, _) => "LOCK",
        NfsResop4::Lockt(_, _) => "LOCKT",
        NfsResop4::Locku(_, _) => "LOCKU",
        NfsResop4::OpenAttr(_) => "OPENATTR",
        NfsResop4::DelegPurge(_) => "DELEGPURGE",
        NfsResop4::Verify(_) => "VERIFY",
        NfsResop4::Nverify(_) => "NVERIFY",
        NfsResop4::OpenDowngrade(_, _) => "OPEN_DOWNGRADE",
        NfsResop4::LayoutGet(_, _) => "LAYOUTGET",
        NfsResop4::LayoutReturn(_, _) => "LAYOUTRETURN",
        NfsResop4::LayoutCommit(_, _) => "LAYOUTCOMMIT",
        NfsResop4::GetDirDelegation(_, _) => "GET_DIR_DELEGATION",
        NfsResop4::WantDelegation(_, _) => "WANT_DELEGATION",
        NfsResop4::BackchannelCtl(_) => "BACKCHANNEL_CTL",
        NfsResop4::GetDeviceInfo(_, _) => "GETDEVICEINFO",
        NfsResop4::GetDeviceList(_, _) => "GETDEVICELIST",
        NfsResop4::SetSsv(_, _) => "SET_SSV",
        NfsResop4::Getxattr(_, _) => "GETXATTR",
        NfsResop4::Setxattr(_, _) => "SETXATTR",
        NfsResop4::Listxattrs(_, _) => "LISTXATTRS",
        NfsResop4::Removexattr(_, _) => "REMOVEXATTR",
        NfsResop4::Unsupported(_, _) => "UNSUPPORTED",
        NfsResop4::Illegal(_) => "ILLEGAL",
    }
}
