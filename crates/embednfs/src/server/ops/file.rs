use bytes::Bytes;
use tracing::warn;

use embednfs_proto::*;

use crate::attrs;
use crate::fs::{
    AccessMask, FileSystem, FsError, ObjectType, RequestContext, WriteResult, WriteStability,
};
use crate::internal::{ServerFileType, ServerObject};
use crate::session::{CurrentStateidMode, ResolvedStateid};

use super::super::NfsServer;

#[derive(Clone, Copy)]
pub(super) struct IoStateContext {
    pub current_stateid: Option<Stateid4>,
    pub sequence_clientid: Option<Clientid4>,
    pub is_write: bool,
    pub offset: u64,
    pub length: u64,
}

impl<F: FileSystem> NfsServer<F> {
    async fn resolve_io_stateid(
        &self,
        object: &ServerObject,
        stateid: &Stateid4,
        current_stateid: Option<Stateid4>,
        sequence_clientid: Option<Clientid4>,
    ) -> Result<ResolvedStateid, NfsStat4> {
        let resolved = self
            .state
            .resolve_stateid(
                sequence_clientid,
                stateid,
                current_stateid,
                CurrentStateidMode::ZeroSeqid,
            )
            .await?;
        match &resolved {
            ResolvedStateid::Open(open) if open.object != *object => Err(NfsStat4::BadStateid),
            ResolvedStateid::Lock(lock) if lock.object != *object => Err(NfsStat4::BadStateid),
            _ => Ok(resolved),
        }
    }

    pub(super) async fn validate_io_stateid(
        &self,
        object: &ServerObject,
        stateid: &Stateid4,
        io: IoStateContext,
    ) -> Result<(), NfsStat4> {
        let resolved = self
            .resolve_io_stateid(object, stateid, io.current_stateid, io.sequence_clientid)
            .await?;
        let access = if io.is_write {
            OPEN4_SHARE_ACCESS_WRITE
        } else {
            OPEN4_SHARE_ACCESS_READ
        };

        let (ignore_open, lock_owner, ignore_lock) = match &resolved {
            ResolvedStateid::Anonymous | ResolvedStateid::Bypass => (None, None, None),
            ResolvedStateid::Open(open) => {
                let share_access = self.state.share_access_mode(open.share_access);
                if io.is_write && (share_access & OPEN4_SHARE_ACCESS_WRITE) == 0 {
                    return Err(NfsStat4::Openmode);
                }
                (Some(open.other), None, None)
            }
            ResolvedStateid::Lock(lock) => {
                let share_access = self.state.share_access_mode(lock.open_state.share_access);
                if io.is_write && (share_access & OPEN4_SHARE_ACCESS_WRITE) == 0 {
                    return Err(NfsStat4::Openmode);
                }
                (
                    Some(lock.open_state.other),
                    Some(&lock.owner),
                    Some(lock.other),
                )
            }
        };

        if self
            .state
            .has_conflicting_share_deny(object, access, ignore_open)
            .await
        {
            return Err(NfsStat4::Locked);
        }
        if self
            .state
            .has_conflicting_io_lock(
                object,
                lock_owner,
                io.is_write,
                io.offset,
                io.length,
                ignore_lock,
            )
            .await
        {
            return Err(NfsStat4::Locked);
        }

        Ok(())
    }

    /// Validates an OPEN's `share_access`/`share_deny` before any backend access.
    ///
    /// The access mode (low two bits) must be exactly READ, WRITE, or BOTH — a
    /// zero or malformed mode would otherwise slip past the fail-closed gate,
    /// which derives its required permission from those bits, and leave later
    /// READ/WRITE unchecked. `share_deny` must be NONE/READ/WRITE/BOTH. Any other
    /// bits are rejected, except the recognized want-delegation hints, which are
    /// only legal from minor version 1 onward (RFC 8881 §18.16.3, §10.4.1).
    fn validate_open_share(
        share_access: u32,
        share_deny: u32,
        minorversion: u32,
    ) -> Result<(), NfsStat4> {
        if share_access & OPEN4_SHARE_ACCESS_BOTH == 0 {
            return Err(NfsStat4::Inval);
        }
        if share_deny & !OPEN4_SHARE_DENY_BOTH != 0 {
            return Err(NfsStat4::Inval);
        }
        let extra = share_access & !OPEN4_SHARE_ACCESS_BOTH;
        if extra == 0 {
            return Ok(());
        }
        if minorversion == 0 {
            return Err(NfsStat4::Inval);
        }
        let signal_flags = OPEN4_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL
            | OPEN4_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED;
        if extra & !(OPEN4_SHARE_ACCESS_WANT_DELEG_MASK | signal_flags) != 0 {
            return Err(NfsStat4::Inval);
        }
        match extra & OPEN4_SHARE_ACCESS_WANT_DELEG_MASK {
            OPEN4_SHARE_ACCESS_WANT_NO_PREFERENCE
            | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
            | OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG
            | OPEN4_SHARE_ACCESS_WANT_ANY_DELEG
            | OPEN4_SHARE_ACCESS_WANT_NO_DELEG
            | OPEN4_SHARE_ACCESS_WANT_CANCEL => Ok(()),
            _ => Err(NfsStat4::Inval),
        }
    }

    fn requested_write_stability(stable: u32) -> Result<WriteStability, NfsStat4> {
        match stable {
            UNSTABLE4 => Ok(WriteStability::Unstable),
            DATA_SYNC4 => Ok(WriteStability::DataSync),
            FILE_SYNC4 => Ok(WriteStability::FileSync),
            _ => Err(NfsStat4::Inval),
        }
    }

    fn stability_at_least(actual: WriteStability, requested: WriteStability) -> bool {
        let rank = |stability| match stability {
            WriteStability::Unstable => 0,
            WriteStability::DataSync => 1,
            WriteStability::FileSync => 2,
        };
        rank(actual) >= rank(requested)
    }

    pub(crate) async fn op_close(
        &self,
        request_ctx: &RequestContext,
        args: &CloseArgs4,
        current_fh: &Option<NfsFh4>,
        current_stateid: Option<Stateid4>,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        let (_, object) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Close(status, Stateid4::default()),
        };

        let stateid = match self.state.normalize_stateid(
            &args.open_stateid,
            current_stateid,
            CurrentStateidMode::PreserveSeqid,
        ) {
            Ok(crate::session::NormalizedStateid::Concrete(stateid)) => stateid,
            Ok(
                crate::session::NormalizedStateid::Anonymous
                | crate::session::NormalizedStateid::Bypass,
            ) => {
                return NfsResop4::Close(NfsStat4::BadStateid, Stateid4::default());
            }
            Err(status) => return NfsResop4::Close(status, Stateid4::default()),
        };

        match self
            .state
            .resolve_stateid(
                sequence_clientid,
                &stateid,
                None,
                CurrentStateidMode::PreserveSeqid,
            )
            .await
        {
            Ok(ResolvedStateid::Open(open)) if open.object == object => {}
            Ok(_) => return NfsResop4::Close(NfsStat4::BadStateid, Stateid4::default()),
            Err(status) => return NfsResop4::Close(status, Stateid4::default()),
        }

        match self.state.close_state(&stateid).await {
            Ok(outcome) => {
                // Notify a publish/CoW backend when the last writer closes
                // (the §7.1 publish-on-CLOSE trigger). The close itself has
                // already succeeded; a hook failure is logged, not surfaced.
                if outcome.last_writer
                    && let Some(lifecycle) = self.lifecycle()
                    && let ServerObject::Fs(id) = object
                {
                    match self.resolve_backend_handle(id).await {
                        Ok(handle) => {
                            if let Err(e) = lifecycle.on_close(request_ctx, &handle, true).await {
                                warn!("OpenLifecycle::on_close failed: {e:?}");
                            }
                        }
                        Err(e) => warn!("on_close handle resolution failed: {e:?}"),
                    }
                }
                NfsResop4::Close(NfsStat4::Ok, outcome.stateid)
            }
            Err(status) => NfsResop4::Close(status, Stateid4::default()),
        }
    }

    pub(crate) async fn op_commit(
        &self,
        request_ctx: &RequestContext,
        args: &CommitArgs4,
        current_fh: &Option<NfsFh4>,
    ) -> NfsResop4 {
        let (_, object) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Commit(status, [0u8; 8]),
        };

        let status = match object {
            ServerObject::Fs(id) => {
                // RFC 8881's COMMIT error table allows NFS4ERR_ISDIR for directories.
                match self.getattr(request_ctx, id).await {
                    Ok(attrs) if attrs.object_type == ObjectType::Directory => {
                        return NfsResop4::Commit(NfsStat4::Isdir, [0u8; 8]);
                    }
                    Err(e) => return NfsResop4::Commit(e.to_nfsstat4(), [0u8; 8]),
                    _ => {}
                }
                if let Some(syncer) = self.syncer() {
                    let handle = match self.resolve_backend_handle(id).await {
                        Ok(handle) => handle,
                        Err(e) => return NfsResop4::Commit(e.to_nfsstat4(), [0u8; 8]),
                    };
                    syncer
                        .commit(request_ctx, &handle, args.offset, args.count)
                        .await
                        .map_err(|e| e.to_nfsstat4())
                } else {
                    Ok(())
                }
            }
            ServerObject::NamedAttrFile { .. } => Ok(()),
            ServerObject::NamedAttrDir(_) => Err(NfsStat4::Isdir),
        };

        match status {
            Ok(()) => NfsResop4::Commit(NfsStat4::Ok, self.state.write_verifier),
            Err(status) => NfsResop4::Commit(status, [0u8; 8]),
        }
    }

    pub(crate) async fn op_open(
        &self,
        request_ctx: &RequestContext,
        args: &OpenArgs4,
        current_fh: &mut Option<NfsFh4>,
        minorversion: u32,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        // Reject a malformed share before touching any state or backend: a zero
        // or invalid access mode would otherwise pass the fail-closed gate with
        // an empty required-permission set and create a stateid that later
        // READ/WRITE would honor unchecked.
        if let Err(status) =
            Self::validate_open_share(args.share_access, args.share_deny, minorversion)
        {
            return NfsResop4::Open(status, None);
        }

        let (_, container) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Open(status, None),
        };

        // Gate the synthetic named-attribute namespace up front, before any
        // backend access. Both `build_attr` below and the attribute existence
        // probe inside the NamedAttrDir branch reach the parent's xattr
        // namespace, so a missing attribute (NOENT) or a duplicate one (EXIST)
        // must not leak through OPEN to a caller lacking the parent's xattr
        // rights — the same XATTR_LIST/READ/WRITE policy the LOOKUP/READDIR and
        // RFC 8276 ops enforce. Regular files are gated after resolution, where
        // the post-create exemption applies.
        let xattr_parent = match (&container, &args.claim) {
            (ServerObject::NamedAttrDir(parent), OpenClaim4::Null(_)) => Some(*parent),
            (ServerObject::NamedAttrFile { parent, .. }, _) => Some(*parent),
            _ => None,
        };
        if let Some(parent) = xattr_parent {
            let share_access = self.state.share_access_mode(args.share_access);
            let mut need = AccessMask::NONE;
            if share_access & OPEN4_SHARE_ACCESS_READ != 0 {
                need |= AccessMask::XATTR_READ;
            }
            if share_access & OPEN4_SHARE_ACCESS_WRITE != 0 {
                need |= AccessMask::XATTR_WRITE;
            }
            // Creating an attribute writes the parent's xattr namespace.
            if matches!(args.openhow, Openflag4::Create(_)) {
                need |= AccessMask::XATTR_WRITE;
            }
            if need != AccessMask::NONE
                && let Err(status) = self.require_access(request_ctx, parent, need).await
            {
                return NfsResop4::Open(status, None);
            }
        }

        let before_attr = self.build_attr(request_ctx, &container).await;

        let mut created = false;
        let mut created_before_change = None;
        let mut reserved_open = None;
        let object = match (&container, &args.claim) {
            (ServerObject::Fs(dir_id), OpenClaim4::Null(name)) => {
                if let Err(status) = self.validate_component_name(name) {
                    return NfsResop4::Open(status, None);
                }
                match self.kind_of(request_ctx, *dir_id).await {
                    Ok(ObjectType::Directory) => {}
                    Ok(_) => return NfsResop4::Open(NfsStat4::Notdir, None),
                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                }

                match self.lookup(request_ctx, *dir_id, name).await {
                    Ok(id) => {
                        if let Openflag4::Create(how) = &args.openhow
                            && Self::create_mode_requires_nonexistence(how)
                        {
                            return NfsResop4::Open(NfsStat4::Exist, None);
                        }
                        ServerObject::Fs(id)
                    }
                    Err(FsError::NotFound) => match &args.openhow {
                        Openflag4::Create(how) => {
                            let before_change = match &before_attr {
                                Ok(attr) => attr.change_id,
                                Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                            };
                            let set_attrs = match how {
                                Createhow4::Unchecked(fa) | Createhow4::Guarded(fa) => {
                                    match attrs::decode_setattr(fa) {
                                        Ok(attrs) => attrs,
                                        Err(status) => return NfsResop4::Open(status, None),
                                    }
                                }
                                Createhow4::Exclusive4_1 { attrs: fa, .. } => {
                                    match attrs::decode_setattr(fa) {
                                        Ok(attrs) => attrs,
                                        Err(status) => return NfsResop4::Open(status, None),
                                    }
                                }
                                Createhow4::Exclusive(_) => Default::default(),
                            };
                            reserved_open = match self.state.reserve_open_state().await {
                                Ok(permit) => Some(permit),
                                Err(status) => return NfsResop4::Open(status, None),
                            };
                            let _reservation = match self
                                .reserve_directory_excluding(&container, sequence_clientid)
                                .await
                            {
                                Ok(guard) => guard,
                                Err(status) => return NfsResop4::Open(status, None),
                            };
                            match self
                                .create_object(
                                    request_ctx,
                                    *dir_id,
                                    name,
                                    crate::fs::CreateKind::File,
                                    set_attrs,
                                )
                                .await
                            {
                                Ok(created_file) => {
                                    created = true;
                                    created_before_change = Some(before_change);
                                    ServerObject::Fs(created_file.handle)
                                }
                                Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                            }
                        }
                        Openflag4::NoCreate => return NfsResop4::Open(NfsStat4::Noent, None),
                    },
                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                }
            }
            (ServerObject::NamedAttrDir(parent), OpenClaim4::Null(name)) => {
                if let Err(status) = self.validate_component_name(name) {
                    return NfsResop4::Open(status, None);
                }
                let named = match self.named_attrs() {
                    Some(named) => named,
                    None => return NfsResop4::Open(NfsStat4::Notsupp, None),
                };
                let parent_handle = match self.resolve_backend_handle(*parent).await {
                    Ok(handle) => handle,
                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                };
                match named.get_xattr(request_ctx, &parent_handle, name).await {
                    Ok(_) => {
                        if let Openflag4::Create(how) = &args.openhow
                            && Self::create_mode_requires_nonexistence(how)
                        {
                            return NfsResop4::Open(NfsStat4::Exist, None);
                        }
                        ServerObject::NamedAttrFile {
                            parent: *parent,
                            name: name.clone(),
                        }
                    }
                    Err(FsError::NotFound) => match &args.openhow {
                        Openflag4::Create(how) => {
                            // XATTR_WRITE was already required up front for this
                            // create before any backend access.
                            let before_change = match &before_attr {
                                Ok(attr) => attr.change_id,
                                Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                            };
                            created = true;
                            created_before_change = Some(before_change);
                            let object = ServerObject::NamedAttrFile {
                                parent: *parent,
                                name: name.clone(),
                            };
                            let set_attrs = match how {
                                Createhow4::Unchecked(fa) | Createhow4::Guarded(fa) => {
                                    match attrs::decode_setattr(fa) {
                                        Ok(attrs) => attrs,
                                        Err(status) => return NfsResop4::Open(status, None),
                                    }
                                }
                                Createhow4::Exclusive4_1 { attrs: fa, .. } => {
                                    match attrs::decode_setattr(fa) {
                                        Ok(attrs) => attrs,
                                        Err(status) => return NfsResop4::Open(status, None),
                                    }
                                }
                                Createhow4::Exclusive(_) => Default::default(),
                            };
                            let initial_size =
                                match super::super::file_attrs::checked_named_attr_len(
                                    set_attrs.size.unwrap_or_default(),
                                ) {
                                    Ok(size) => size,
                                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                                };
                            reserved_open = match self.state.reserve_open_state().await {
                                Ok(permit) => Some(permit),
                                Err(status) => return NfsResop4::Open(status, None),
                            };
                            let _reservation = match self
                                .reserve_directory_excluding(&container, sequence_clientid)
                                .await
                            {
                                Ok(guard) => guard,
                                Err(status) => return NfsResop4::Open(status, None),
                            };
                            let attr_permit =
                                match self.state.reserve_named_attribute(&object).await {
                                    Ok(permit) => permit,
                                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                                };
                            if let Err(e) = named
                                .set_xattr(
                                    request_ctx,
                                    &parent_handle,
                                    name,
                                    Bytes::from(vec![0; initial_size]),
                                    Self::open_set_mode(how),
                                )
                                .await
                            {
                                return NfsResop4::Open(e.to_nfsstat4(), None);
                            }
                            if let Err(e) = self
                                .state
                                .ensure_meta(&object, ServerFileType::NamedAttr, attr_permit)
                                .await
                            {
                                return NfsResop4::Open(e.to_nfsstat4(), None);
                            }
                            if let Err(e) = self.refresh_xattr_summary(request_ctx, *parent).await {
                                warn!("xattr summary refresh failed: {e:?}");
                            }
                            self.state.apply_setattr(&object, &set_attrs).await;
                            self.state.touch_data(&container).await;
                            self.parent_change_after_xattr_mutation(request_ctx, *parent)
                                .await;
                            object
                        }
                        Openflag4::NoCreate => return NfsResop4::Open(NfsStat4::Noent, None),
                    },
                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                }
            }
            (_, OpenClaim4::Fh)
            | (_, OpenClaim4::Previous(_))
            | (_, OpenClaim4::DelegCurFh(_))
            | (_, OpenClaim4::DelegPrevFh) => container.clone(),
            _ => return NfsResop4::Open(NfsStat4::Notsupp, None),
        };

        let opened_attr = match self.build_attr(request_ctx, &object).await {
            Ok(attr) => attr,
            Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
        };
        if matches!(
            opened_attr.file_type,
            ServerFileType::Directory | ServerFileType::NamedAttrDir
        ) {
            return NfsResop4::Open(NfsStat4::Isdir, None);
        }

        if !created && let Err(e) = &before_attr {
            return NfsResop4::Open(e.to_nfsstat4(), None);
        }

        // Fail-closed OPEN for regular files: an OPEN against a file that
        // already exists must carry the permission its share_access implies, so
        // that ACCESS, OPEN, and the later READ/WRITE data path all agree —
        // those data-path ops trust the OPEN gate and do not re-check
        // FileSystem::access themselves. A file the server just created is
        // exempt: successful creation grants the returned stateid regardless of
        // the new file's mode (POSIX open-after-create). Named-attribute opens
        // were already gated up front against the parent's xattr rights.
        if !created && let ServerObject::Fs(id) = &object {
            let share_access = self.state.share_access_mode(args.share_access);
            let mut need = AccessMask::NONE;
            if share_access & OPEN4_SHARE_ACCESS_READ != 0 {
                need |= AccessMask::READ;
            }
            if share_access & OPEN4_SHARE_ACCESS_WRITE != 0 {
                need |= AccessMask::MODIFY | AccessMask::EXTEND;
            }
            if need != AccessMask::NONE {
                match self.access_for(request_ctx, *id, need).await {
                    Ok(granted) if granted.contains(need) => {}
                    Ok(_) => return NfsResop4::Open(NfsStat4::Access, None),
                    Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
                }
            }
        }

        let Some(open_fh) = self.state.object_to_fh(&object) else {
            return NfsResop4::Open(NfsStat4::Stale, None);
        };
        let stateid = match self
            .state
            .open_state(
                object.clone(),
                &args.owner,
                args.share_access,
                args.share_deny,
                reserved_open,
            )
            .await
        {
            Ok(stateid) => stateid,
            Err(status) => return NfsResop4::Open(status, None),
        };

        *current_fh = Some(open_fh);

        let cinfo = if created {
            let before_change = match created_before_change {
                Some(before_change) => before_change,
                None => return NfsResop4::Open(NfsStat4::Serverfault, None),
            };
            self.mutation_change_info(request_ctx, &container, before_change)
                .await
        } else {
            let change = match &before_attr {
                Ok(attr) => attr.change_id,
                Err(e) => return NfsResop4::Open(e.to_nfsstat4(), None),
            };
            ChangeInfo4 {
                atomic: true,
                before: change,
                after: change,
            }
        };

        // Notify a publish/CoW backend of a write-OPEN so it can capture the
        // file's pre-edit causal base before any (client-buffered) WRITE lands
        // — the §9.1 mid-edit guard. The open already succeeded; a hook failure
        // is logged, not surfaced.
        let write_access =
            (self.state.share_access_mode(args.share_access) & OPEN4_SHARE_ACCESS_WRITE) != 0;
        if write_access
            && let Some(lifecycle) = self.lifecycle()
            && let ServerObject::Fs(id) = &object
        {
            match self.resolve_backend_handle(*id).await {
                Ok(handle) => {
                    if let Err(e) = lifecycle.on_open(request_ctx, &handle, true).await {
                        warn!("OpenLifecycle::on_open failed: {e:?}");
                    }
                }
                Err(e) => warn!("on_open handle resolution failed: {e:?}"),
            }
        }

        // NFSv4.0 clients require OPEN_CONFIRM after an initial OPEN; tell
        // them to do that by setting OPEN4_RESULT_CONFIRM. NFSv4.1+ clients
        // never see this bit because sessions subsume the confirm step.
        let mut rflags = OPEN4_RESULT_LOCKTYPE_POSIX;
        if minorversion == 0 {
            rflags |= OPEN4_RESULT_CONFIRM;
        }

        NfsResop4::Open(
            NfsStat4::Ok,
            Some(OpenRes4 {
                stateid,
                cinfo,
                rflags,
                attrset: Bitmap4::new(),
                delegation: Self::open_no_delegation(args.share_access),
            }),
        )
    }

    /// Builds the `delegation` field for a successful OPEN that grants none.
    ///
    /// The server never hands out file delegations. A v4.0 client (which has no
    /// want bits) and a v4.1 client that expressed no delegation preference get
    /// the plain `OPEN_DELEGATE_NONE`. A v4.1 client that asked via the want bits
    /// must instead be told *why* none was granted, via `OPEN_DELEGATE_NONE_EXT`
    /// (RFC 8881 §18.16.3): `WND4_NOT_WANTED` when it asked for none,
    /// `WND4_CANCELED` for a want-cancel, otherwise `WND4_NOT_SUPP_FTYPE` since
    /// this server supports no delegations.
    fn open_no_delegation(share_access: u32) -> OpenDelegation4 {
        if share_access & !OPEN4_SHARE_ACCESS_BOTH == 0 {
            return OpenDelegation4::None;
        }
        let why = match share_access & OPEN4_SHARE_ACCESS_WANT_DELEG_MASK {
            OPEN4_SHARE_ACCESS_WANT_NO_DELEG => WhyNoDelegation4::NotWanted,
            OPEN4_SHARE_ACCESS_WANT_CANCEL => WhyNoDelegation4::Cancelled,
            _ => WhyNoDelegation4::NotSuppFtype,
        };
        OpenDelegation4::NoneExt(OpenNoneDelegation4::Other(why))
    }

    pub(crate) async fn op_read(
        &self,
        request_ctx: &RequestContext,
        args: &ReadArgs4,
        current_fh: &Option<NfsFh4>,
        current_stateid: Option<Stateid4>,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        let count = args.count.min(super::super::MAX_READ_SIZE);
        let (_, object) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Read(status, None),
        };

        if let Err(status) = self
            .validate_io_stateid(
                &object,
                &args.stateid,
                IoStateContext {
                    current_stateid,
                    sequence_clientid,
                    is_write: false,
                    offset: args.offset,
                    length: count as u64,
                },
            )
            .await
        {
            return NfsResop4::Read(status, None);
        }

        // A named-attribute READ reaches the backend xattr value whether the
        // file was OPENed or only LOOKed up with an anonymous stateid, so gate
        // it here on the parent's XATTR_READ right rather than at OPEN alone.
        if let ServerObject::NamedAttrFile { parent, .. } = &object
            && let Err(status) = self
                .require_access(request_ctx, *parent, AccessMask::XATTR_READ)
                .await
        {
            return NfsResop4::Read(status, None);
        }

        let result = match object {
            ServerObject::Fs(id) => {
                // RFC 8881 §18.22.3: READ on a directory must return NFS4ERR_ISDIR.
                match self.getattr(request_ctx, id).await {
                    Ok(attrs) if attrs.object_type == ObjectType::Directory => {
                        return NfsResop4::Read(NfsStat4::Isdir, None);
                    }
                    Err(e) => return NfsResop4::Read(e.to_nfsstat4(), None),
                    _ => {}
                }
                // Gate the data read on FileSystem::access. A READ via an
                // anonymous/bypass special stateid never passed through OPEN, and
                // this server does not bind a principal to stateids
                // (no EXCHGID4_FLAG_BIND_PRINC_STATEID), so RFC 8881 requires the
                // access check on the READ itself.
                if let Err(status) = self.require_access(request_ctx, id, AccessMask::READ).await {
                    return NfsResop4::Read(status, None);
                }
                self.read(request_ctx, id, args.offset, count).await
            }
            ServerObject::NamedAttrFile { parent, name } => {
                self.xattr_read_slice(request_ctx, parent, &name, args.offset, count)
                    .await
            }
            ServerObject::NamedAttrDir(_) => Err(FsError::IsDirectory),
        };

        match result {
            Ok((data, eof)) => NfsResop4::Read(NfsStat4::Ok, Some(ReadRes4 { eof, data })),
            Err(e) => NfsResop4::Read(e.to_nfsstat4(), None),
        }
    }

    pub(crate) async fn op_readlink(
        &self,
        request_ctx: &RequestContext,
        current_fh: &Option<NfsFh4>,
    ) -> NfsResop4 {
        let (_, object) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Readlink(status, None),
        };

        let result = match object {
            ServerObject::Fs(id) => match self.symlinks() {
                Some(symlinks) => {
                    let handle = match self.resolve_backend_handle(id).await {
                        Ok(handle) => handle,
                        Err(e) => return NfsResop4::Readlink(e.to_nfsstat4(), None),
                    };
                    symlinks.readlink(request_ctx, &handle).await
                }
                None => Err(FsError::Unsupported),
            },
            _ => Err(FsError::InvalidInput),
        };

        match result {
            Ok(target) => NfsResop4::Readlink(NfsStat4::Ok, Some(target)),
            Err(e) => NfsResop4::Readlink(e.to_nfsstat4(), None),
        }
    }

    pub(crate) async fn op_write(
        &self,
        request_ctx: &RequestContext,
        args: &WriteArgs4,
        current_fh: &Option<NfsFh4>,
        current_stateid: Option<Stateid4>,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        let (_, object) = match self.resolve_object(current_fh).await {
            Ok(resolved) => resolved,
            Err(status) => return NfsResop4::Write(status, None),
        };

        if let Err(status) = self
            .validate_io_stateid(
                &object,
                &args.stateid,
                IoStateContext {
                    current_stateid,
                    sequence_clientid,
                    is_write: true,
                    offset: args.offset,
                    length: args.data.len() as u64,
                },
            )
            .await
        {
            return NfsResop4::Write(status, None);
        }

        // A named-attribute WRITE mutates the backend xattr value regardless of
        // how the stateid was obtained, so gate it on the parent's XATTR_WRITE
        // right rather than at OPEN alone.
        if let ServerObject::NamedAttrFile { parent, .. } = &object
            && let Err(status) = self
                .require_access(request_ctx, *parent, AccessMask::XATTR_WRITE)
                .await
        {
            return NfsResop4::Write(status, None);
        }

        let requested_stability = match Self::requested_write_stability(args.stable) {
            Ok(stability) => stability,
            Err(status) => return NfsResop4::Write(status, None),
        };

        match &object {
            ServerObject::Fs(id) => match self.getattr(request_ctx, *id).await {
                Ok(attrs) => {
                    if ServerFileType::from_attrs(&attrs) == ServerFileType::Directory {
                        return NfsResop4::Write(NfsStat4::Isdir, None);
                    }
                }
                Err(e) => return NfsResop4::Write(e.to_nfsstat4(), None),
            },
            ServerObject::NamedAttrFile { .. } => {}
            ServerObject::NamedAttrDir(_) => return NfsResop4::Write(NfsStat4::Isdir, None),
        }

        // Gate the data write on FileSystem::access for the same reason as READ:
        // a WRITE via an anonymous/bypass special stateid bypasses the OPEN gate,
        // and stateids are not principal-bound, so the access check belongs on
        // the WRITE itself (RFC 8881 §18.32.3).
        if let ServerObject::Fs(id) = &object
            && let Err(status) = self
                .require_access(request_ctx, *id, AccessMask::MODIFY | AccessMask::EXTEND)
                .await
        {
            return NfsResop4::Write(status, None);
        }

        let result = match object.clone() {
            ServerObject::Fs(id) => {
                self.write(
                    request_ctx,
                    id,
                    args.offset,
                    args.data.clone(),
                    requested_stability,
                )
                .await
            }
            ServerObject::NamedAttrFile { parent, name } => self
                .xattr_write(request_ctx, parent, &name, args.offset, &args.data)
                .await
                .map(|written| WriteResult {
                    written,
                    stability: WriteStability::FileSync,
                }),
            ServerObject::NamedAttrDir(_) => Err(FsError::IsDirectory),
        };

        match result {
            Ok(result) => {
                if !Self::stability_at_least(result.stability, requested_stability) {
                    return NfsResop4::Write(NfsStat4::Serverfault, None);
                }
                if !matches!(object, ServerObject::Fs(_)) {
                    self.state.touch_data(&object).await;
                }
                NfsResop4::Write(
                    NfsStat4::Ok,
                    Some(WriteRes4 {
                        count: result.written,
                        committed: Self::committed_how(result.stability),
                        writeverf: self.state.write_verifier,
                    }),
                )
            }
            Err(e) => NfsResop4::Write(e.to_nfsstat4(), None),
        }
    }

    pub(crate) async fn op_open_downgrade(
        &self,
        args: &OpenDowngradeArgs4,
        current_stateid: Option<Stateid4>,
        sequence_clientid: Option<Clientid4>,
    ) -> NfsResop4 {
        let stateid = match self.state.normalize_stateid(
            &args.open_stateid,
            current_stateid,
            CurrentStateidMode::PreserveSeqid,
        ) {
            Ok(crate::session::NormalizedStateid::Concrete(stateid)) => stateid,
            Ok(
                crate::session::NormalizedStateid::Anonymous
                | crate::session::NormalizedStateid::Bypass,
            ) => {
                return NfsResop4::OpenDowngrade(NfsStat4::BadStateid, None);
            }
            Err(status) => return NfsResop4::OpenDowngrade(status, None),
        };

        match self
            .state
            .resolve_stateid(
                sequence_clientid,
                &stateid,
                None,
                CurrentStateidMode::PreserveSeqid,
            )
            .await
        {
            Ok(ResolvedStateid::Open(_)) => {}
            Ok(_) => return NfsResop4::OpenDowngrade(NfsStat4::BadStateid, None),
            Err(status) => return NfsResop4::OpenDowngrade(status, None),
        }

        match self
            .state
            .open_downgrade(&stateid, args.share_access, args.share_deny)
            .await
        {
            Ok(stateid) => NfsResop4::OpenDowngrade(NfsStat4::Ok, Some(stateid)),
            Err(status) => NfsResop4::OpenDowngrade(status, None),
        }
    }
}
