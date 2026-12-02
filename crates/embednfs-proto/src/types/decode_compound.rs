use bytes::Bytes;

use crate::xdr::*;

use super::*;

impl Compound4Args {
    /// Decodes one NFS COMPOUND request from the source bytes.
    pub fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Self::decode_with_max_operations(src, usize::MAX).map(|(args, _)| args)
    }

    /// Decodes a COMPOUND and returns the declared operation count.
    ///
    /// If the count exceeds `limit`, only the first operation is decoded so
    /// the server can return an operation-specific error. The caller must
    /// reject the oversized request before executing any operation.
    pub fn decode_with_max_operations(src: &mut Bytes, limit: usize) -> XdrResult<(Self, usize)> {
        let tag = String::decode(src)?;
        let minorversion = u32::decode(src)?;
        let count = u32::decode(src)? as usize;
        let decoded_count = if count > limit { 1 } else { count };
        let mut argarray = Vec::with_capacity(decoded_count.min(64));
        for _ in 0..decoded_count {
            argarray.push(decode_nfs_argop4(src)?);
        }
        Ok((
            Compound4Args {
                tag,
                minorversion,
                argarray,
            },
            count,
        ))
    }
}

fn decode_nfs_argop4(src: &mut Bytes) -> XdrResult<NfsArgop4> {
    let opnum = u32::decode(src)?;
    match opnum {
        OP_ACCESS => Ok(NfsArgop4::Access(AccessArgs4 {
            access: u32::decode(src)?,
        })),
        OP_CLOSE => Ok(NfsArgop4::Close(CloseArgs4 {
            seqid: u32::decode(src)?,
            open_stateid: Stateid4::decode(src)?,
        })),
        OP_COMMIT => Ok(NfsArgop4::Commit(CommitArgs4 {
            offset: u64::decode(src)?,
            count: u32::decode(src)?,
        })),
        OP_CREATE => {
            let type_val = u32::decode(src)?;
            let objtype = match type_val {
                1 => Createtype4::Reg,
                5 => Createtype4::Link(String::decode(src)?),
                3 => Createtype4::Blk(Specdata4 {
                    specdata1: u32::decode(src)?,
                    specdata2: u32::decode(src)?,
                }),
                4 => Createtype4::Chr(Specdata4 {
                    specdata1: u32::decode(src)?,
                    specdata2: u32::decode(src)?,
                }),
                6 => Createtype4::Sock,
                7 => Createtype4::Fifo,
                2 => Createtype4::Dir,
                _ => Createtype4::Unsupported(type_val),
            };
            Ok(NfsArgop4::Create(CreateArgs4 {
                objtype,
                objname: String::decode(src)?,
                createattrs: Fattr4::decode(src)?,
            }))
        }
        OP_GETATTR => Ok(NfsArgop4::Getattr(GetattrArgs4 {
            attr_request: Bitmap4::decode(src)?,
        })),
        OP_GETFH => Ok(NfsArgop4::Getfh),
        OP_LINK => Ok(NfsArgop4::Link(LinkArgs4 {
            newname: String::decode(src)?,
        })),
        OP_LOOKUP => Ok(NfsArgop4::Lookup(LookupArgs4 {
            objname: String::decode(src)?,
        })),
        OP_LOOKUPP => Ok(NfsArgop4::Lookupp),
        OP_OPEN => {
            let seqid = u32::decode(src)?;
            let share_access = u32::decode(src)?;
            let share_deny = u32::decode(src)?;
            let owner = StateOwner4::decode(src)?;
            let opentype = u32::decode(src)?;
            let openhow = if opentype == 1 {
                let createmode = u32::decode(src)?;
                let how = match createmode {
                    0 => Createhow4::Unchecked(Fattr4::decode(src)?),
                    1 => Createhow4::Guarded(Fattr4::decode(src)?),
                    2 => {
                        let vdata = decode_fixed_opaque(src, 8)?;
                        let mut v = [0u8; 8];
                        v.copy_from_slice(&vdata);
                        Createhow4::Exclusive(v)
                    }
                    3 => {
                        let vdata = decode_fixed_opaque(src, 8)?;
                        let mut v = [0u8; 8];
                        v.copy_from_slice(&vdata);
                        Createhow4::Exclusive4_1 {
                            verifier: v,
                            attrs: Fattr4::decode(src)?,
                        }
                    }
                    _ => return Err(XdrError::InvalidEnum(createmode)),
                };
                Openflag4::Create(how)
            } else {
                Openflag4::NoCreate
            };
            let claim_type = u32::decode(src)?;
            let claim = match claim_type {
                0 => OpenClaim4::Null(String::decode(src)?),
                1 => OpenClaim4::Previous(u32::decode(src)?),
                2 => OpenClaim4::DelegateCur {
                    delegate_stateid: Stateid4::decode(src)?,
                    file: String::decode(src)?,
                },
                3 => OpenClaim4::DelegatePrev(String::decode(src)?),
                4 => OpenClaim4::Fh,
                5 => OpenClaim4::DelegCurFh(Stateid4::decode(src)?),
                6 => OpenClaim4::DelegPrevFh,
                _ => return Err(XdrError::InvalidEnum(claim_type)),
            };
            Ok(NfsArgop4::Open(OpenArgs4 {
                seqid,
                share_access,
                share_deny,
                owner,
                openhow,
                claim,
            }))
        }
        OP_OPEN_CONFIRM => Ok(NfsArgop4::OpenConfirm(OpenConfirmArgs4 {
            open_stateid: Stateid4::decode(src)?,
            seqid: u32::decode(src)?,
        })),
        OP_OPEN_DOWNGRADE => Ok(NfsArgop4::OpenDowngrade(OpenDowngradeArgs4 {
            open_stateid: Stateid4::decode(src)?,
            seqid: u32::decode(src)?,
            share_access: u32::decode(src)?,
            share_deny: u32::decode(src)?,
        })),
        OP_PUTFH => Ok(NfsArgop4::Putfh(PutfhArgs4 {
            object: NfsFh4::decode(src)?,
        })),
        OP_PUTPUBFH => Ok(NfsArgop4::Putpubfh),
        OP_PUTROOTFH => Ok(NfsArgop4::Putrootfh),
        OP_READ => Ok(NfsArgop4::Read(ReadArgs4 {
            stateid: Stateid4::decode(src)?,
            offset: u64::decode(src)?,
            count: u32::decode(src)?,
        })),
        OP_READDIR => {
            let cookie = u64::decode(src)?;
            let cvdata = decode_fixed_opaque(src, 8)?;
            let mut cookieverf = [0u8; 8];
            cookieverf.copy_from_slice(&cvdata);
            Ok(NfsArgop4::Readdir(ReaddirArgs4 {
                cookie,
                cookieverf,
                dircount: u32::decode(src)?,
                maxcount: u32::decode(src)?,
                attr_request: Bitmap4::decode(src)?,
            }))
        }
        OP_READLINK => Ok(NfsArgop4::Readlink),
        OP_REMOVE => Ok(NfsArgop4::Remove(RemoveArgs4 {
            target: String::decode(src)?,
        })),
        OP_RENAME => Ok(NfsArgop4::Rename(RenameArgs4 {
            oldname: String::decode(src)?,
            newname: String::decode(src)?,
        })),
        OP_RESTOREFH => Ok(NfsArgop4::Restorefh),
        OP_SAVEFH => Ok(NfsArgop4::Savefh),
        OP_SECINFO => Ok(NfsArgop4::Secinfo(SecinfoArgs4 {
            name: String::decode(src)?,
        })),
        OP_SETATTR => Ok(NfsArgop4::Setattr(SetattrArgs4 {
            stateid: Stateid4::decode(src)?,
            obj_attributes: Fattr4::decode(src)?,
        })),
        OP_WRITE => Ok(NfsArgop4::Write(WriteArgs4 {
            stateid: Stateid4::decode(src)?,
            offset: u64::decode(src)?,
            stable: u32::decode(src)?,
            data: decode_opaque(src)?,
        })),
        OP_EXCHANGE_ID => {
            let clientowner = ClientOwner4::decode(src)?;
            let flags = u32::decode(src)?;
            let sp_type = u32::decode(src)?;
            let state_protect = match sp_type {
                0 => StateProtect4A::None,
                1 => StateProtect4A::MachCred {
                    ops: StateProtectOps4 {
                        enforce: Bitmap4::decode(src)?,
                        allow: Bitmap4::decode(src)?,
                    },
                },
                2 => StateProtect4A::Ssv {
                    parms: SsvSpParms4 {
                        ops: StateProtectOps4 {
                            enforce: Bitmap4::decode(src)?,
                            allow: Bitmap4::decode(src)?,
                        },
                        hash_algs: decode_list(src)?,
                        encr_algs: decode_list(src)?,
                        window: u32::decode(src)?,
                        num_gss_handles: u32::decode(src)?,
                    },
                },
                _ => return Err(XdrError::InvalidEnum(sp_type)),
            };
            Ok(NfsArgop4::ExchangeId(ExchangeIdArgs4 {
                clientowner,
                flags,
                state_protect,
                client_impl_id: decode_list(src)?,
            }))
        }
        OP_CREATE_SESSION => Ok(NfsArgop4::CreateSession(CreateSessionArgs4 {
            clientid: u64::decode(src)?,
            sequence: u32::decode(src)?,
            flags: u32::decode(src)?,
            fore_chan_attrs: ChannelAttrs4::decode(src)?,
            back_chan_attrs: ChannelAttrs4::decode(src)?,
            cb_program: u32::decode(src)?,
            sec_parms: decode_list(src)?,
        })),
        OP_DESTROY_SESSION => {
            let sid = decode_fixed_opaque(src, 16)?;
            let mut sessionid = [0u8; 16];
            sessionid.copy_from_slice(&sid);
            Ok(NfsArgop4::DestroySession(DestroySessionArgs4 { sessionid }))
        }
        OP_SEQUENCE => {
            let sid = decode_fixed_opaque(src, 16)?;
            let mut sessionid = [0u8; 16];
            sessionid.copy_from_slice(&sid);
            Ok(NfsArgop4::Sequence(SequenceArgs4 {
                sessionid,
                sequenceid: u32::decode(src)?,
                slotid: u32::decode(src)?,
                highest_slotid: u32::decode(src)?,
                cachethis: bool::decode(src)?,
            }))
        }
        OP_RECLAIM_COMPLETE => Ok(NfsArgop4::ReclaimComplete(ReclaimCompleteArgs4 {
            one_fs: bool::decode(src)?,
        })),
        OP_DESTROY_CLIENTID => Ok(NfsArgop4::DestroyClientid(DestroyClientidArgs4 {
            clientid: u64::decode(src)?,
        })),
        OP_BIND_CONN_TO_SESSION => {
            let sid = decode_fixed_opaque(src, 16)?;
            let mut sessionid = [0u8; 16];
            sessionid.copy_from_slice(&sid);
            Ok(NfsArgop4::BindConnToSession(BindConnToSessionArgs4 {
                sessionid,
                dir: u32::decode(src)?,
                use_conn_in_rdma_mode: bool::decode(src)?,
            }))
        }
        OP_SECINFO_NO_NAME => Ok(NfsArgop4::SecInfoNoName(u32::decode(src)?)),
        OP_FREE_STATEID => Ok(NfsArgop4::FreeStateid(FreeStateidArgs4 {
            stateid: Stateid4::decode(src)?,
        })),
        OP_TEST_STATEID => Ok(NfsArgop4::TestStateid(TestStateidArgs4 {
            stateids: decode_list(src)?,
        })),
        OP_DELEGRETURN => Ok(NfsArgop4::DelegReturn(DelegReturnArgs4 {
            stateid: Stateid4::decode(src)?,
        })),
        OP_SETCLIENTID => {
            let vdata = decode_fixed_opaque(src, 8)?;
            let mut verifier = [0u8; 8];
            verifier.copy_from_slice(&vdata);
            let ownerid = decode_opaque_max(src, 1024)?;
            let client = ClientOwner4 { verifier, ownerid };
            let cb_program = u32::decode(src)?;
            let cb_netid = String::decode(src)?;
            let cb_addr = String::decode(src)?;
            let callback_ident = u32::decode(src)?;
            Ok(NfsArgop4::SetClientId(SetClientIdArgs4 {
                client,
                callback: NfsClientCallback4 {
                    cb_program,
                    cb_netid,
                    cb_addr,
                },
                callback_ident,
            }))
        }
        OP_SETCLIENTID_CONFIRM => {
            let clientid = u64::decode(src)?;
            let vdata = decode_fixed_opaque(src, 8)?;
            let mut verifier = [0u8; 8];
            verifier.copy_from_slice(&vdata);
            Ok(NfsArgop4::SetClientIdConfirm(SetClientIdConfirmArgs4 {
                clientid,
                verifier,
            }))
        }
        OP_RENEW => Ok(NfsArgop4::Renew(u64::decode(src)?)),
        OP_RELEASE_LOCKOWNER => {
            let clientid = u64::decode(src)?;
            let owner = decode_opaque_max(src, 1024)?;
            Ok(NfsArgop4::ReleaseLockowner(ReleaseLockownerArgs4 {
                lock_owner: StateOwner4 { clientid, owner },
            }))
        }
        OP_LOCK => {
            let locktype = NfsLockType4::decode(src)?;
            let reclaim = bool::decode(src)?;
            let offset = u64::decode(src)?;
            let length = u64::decode(src)?;
            let new_lock_owner = bool::decode(src)?;
            let locker = if new_lock_owner {
                Locker4::NewLockOwner(OpenToLockOwner4 {
                    open_seqid: u32::decode(src)?,
                    open_stateid: Stateid4::decode(src)?,
                    lock_seqid: u32::decode(src)?,
                    lock_owner: StateOwner4 {
                        clientid: u64::decode(src)?,
                        owner: decode_opaque_max(src, 1024)?,
                    },
                })
            } else {
                Locker4::ExistingLockOwner(ExistLockOwner4 {
                    lock_stateid: Stateid4::decode(src)?,
                    lock_seqid: u32::decode(src)?,
                })
            };
            Ok(NfsArgop4::Lock(LockArgs4 {
                locktype,
                reclaim,
                offset,
                length,
                locker,
            }))
        }
        OP_LOCKT => Ok(NfsArgop4::Lockt(LocktArgs4 {
            locktype: NfsLockType4::decode(src)?,
            offset: u64::decode(src)?,
            length: u64::decode(src)?,
            owner: StateOwner4 {
                clientid: u64::decode(src)?,
                owner: decode_opaque_max(src, 1024)?,
            },
        })),
        OP_LOCKU => Ok(NfsArgop4::Locku(LockuArgs4 {
            locktype: NfsLockType4::decode(src)?,
            seqid: u32::decode(src)?,
            lock_stateid: Stateid4::decode(src)?,
            offset: u64::decode(src)?,
            length: u64::decode(src)?,
        })),
        OP_OPENATTR => Ok(NfsArgop4::OpenAttr(OpenAttrArgs4 {
            createdir: bool::decode(src)?,
        })),
        OP_DELEGPURGE => {
            let _clientid = u64::decode(src)?;
            Ok(NfsArgop4::DelegPurge)
        }
        OP_VERIFY => Ok(NfsArgop4::Verify(Fattr4::decode(src)?)),
        OP_NVERIFY => Ok(NfsArgop4::Nverify(Fattr4::decode(src)?)),
        OP_BACKCHANNEL_CTL => {
            let _cb_program = u32::decode(src)?;
            let _sec_parms: Vec<CallbackSecParms4> = decode_list(src)?;
            Ok(NfsArgop4::BackchannelCtl)
        }
        OP_GET_DIR_DELEGATION => {
            let _signal = bool::decode(src)?;
            let _notif_types = Bitmap4::decode(src)?;
            let _child_attr_delay = u64::decode(src)?;
            let _ = u32::decode(src)?;
            let _dir_attr_delay = u64::decode(src)?;
            let _ = u32::decode(src)?;
            let _child_attrs = Bitmap4::decode(src)?;
            let _dir_attrs = Bitmap4::decode(src)?;
            Ok(NfsArgop4::GetDirDelegation)
        }
        OP_GETDEVICEINFO => {
            let _deviceid = decode_fixed_opaque(src, 16)?;
            let _layout_type = u32::decode(src)?;
            let _maxcount = u32::decode(src)?;
            let _notif_types = Bitmap4::decode(src)?;
            Ok(NfsArgop4::GetDeviceInfo)
        }
        OP_GETDEVICELIST => {
            let _layout_type = u32::decode(src)?;
            let _maxdevices = u32::decode(src)?;
            let _cookie = u64::decode(src)?;
            let _vdata = decode_fixed_opaque(src, 8)?;
            Ok(NfsArgop4::GetDeviceList)
        }
        OP_LAYOUTCOMMIT => {
            let _offset = u64::decode(src)?;
            let _length = u64::decode(src)?;
            let _reclaim = bool::decode(src)?;
            let _stateid = Stateid4::decode(src)?;
            let _new_offset = bool::decode(src)?;
            if _new_offset {
                let _last_byte = u64::decode(src)?;
            }
            let _time_modify = bool::decode(src)?;
            if _time_modify {
                let _t = NfsTime4::decode(src)?;
            }
            let _layout_type = u32::decode(src)?;
            let _layoutupdate = decode_opaque(src)?;
            Ok(NfsArgop4::LayoutCommit)
        }
        OP_LAYOUTGET => {
            let _signal = bool::decode(src)?;
            let _layout_type = u32::decode(src)?;
            let _iomode = u32::decode(src)?;
            let _offset = u64::decode(src)?;
            let _length = u64::decode(src)?;
            let _minlength = u64::decode(src)?;
            let _stateid = Stateid4::decode(src)?;
            let _maxcount = u32::decode(src)?;
            Ok(NfsArgop4::LayoutGet)
        }
        OP_LAYOUTRETURN => {
            let _reclaim = bool::decode(src)?;
            let _layout_type = u32::decode(src)?;
            let _iomode = u32::decode(src)?;
            let _return_type = u32::decode(src)?;
            match _return_type {
                1 => {
                    let _offset = u64::decode(src)?;
                    let _length = u64::decode(src)?;
                    let _stateid = Stateid4::decode(src)?;
                    let _body = decode_opaque(src)?;
                }
                2 | 3 => {}
                _ => {}
            }
            Ok(NfsArgop4::LayoutReturn)
        }
        OP_SET_SSV => {
            let _ssv = decode_opaque(src)?;
            let _digest = decode_opaque(src)?;
            Ok(NfsArgop4::SetSsv)
        }
        OP_WANT_DELEGATION => {
            let _want = u32::decode(src)?;
            let claim_type = u32::decode(src)?;
            match claim_type {
                0 => {}
                3 => {
                    let _file = String::decode(src)?;
                }
                _ => {}
            }
            Ok(NfsArgop4::WantDelegation)
        }
        OP_GETXATTR => Ok(NfsArgop4::Getxattr(GetxattrArgs4 {
            name: String::decode(src)?,
        })),
        OP_SETXATTR => {
            let option_raw = u32::decode(src)?;
            let option = match option_raw {
                0 => SetxattrOption4::Either,
                1 => SetxattrOption4::Create,
                2 => SetxattrOption4::Replace,
                _ => return Err(XdrError::InvalidEnum(option_raw)),
            };
            Ok(NfsArgop4::Setxattr(SetxattrArgs4 {
                option,
                key: String::decode(src)?,
                value: decode_opaque(src)?,
            }))
        }
        OP_LISTXATTRS => Ok(NfsArgop4::Listxattrs(ListxattrsArgs4 {
            cookie: u64::decode(src)?,
            maxcount: u32::decode(src)?,
        })),
        OP_REMOVEXATTR => Ok(NfsArgop4::Removexattr(RemovexattrArgs4 {
            name: String::decode(src)?,
        })),
        OP_ALLOCATE => {
            decode_stateid_offset_length(src)?;
            Ok(NfsArgop4::Unsupported(OP_ALLOCATE))
        }
        OP_COPY => {
            let _src_stateid = Stateid4::decode(src)?;
            let _dst_stateid = Stateid4::decode(src)?;
            let _src_offset = u64::decode(src)?;
            let _dst_offset = u64::decode(src)?;
            let _count = u64::decode(src)?;
            let _consecutive = bool::decode(src)?;
            let _synchronous = bool::decode(src)?;
            decode_netloc_list(src)?;
            Ok(NfsArgop4::Unsupported(OP_COPY))
        }
        OP_COPY_NOTIFY => {
            let _src_stateid = Stateid4::decode(src)?;
            decode_netloc(src)?;
            Ok(NfsArgop4::Unsupported(OP_COPY_NOTIFY))
        }
        OP_DEALLOCATE => {
            decode_stateid_offset_length(src)?;
            Ok(NfsArgop4::Unsupported(OP_DEALLOCATE))
        }
        OP_IO_ADVISE => {
            let _stateid = Stateid4::decode(src)?;
            let _offset = u64::decode(src)?;
            let _count = u64::decode(src)?;
            let _hints = Bitmap4::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_IO_ADVISE))
        }
        OP_LAYOUTERROR => {
            let _offset = u64::decode(src)?;
            let _length = u64::decode(src)?;
            let _stateid = Stateid4::decode(src)?;
            let count = u32::decode(src)? as usize;
            for _ in 0..count {
                let _deviceid = decode_fixed_opaque(src, 16)?;
                let _status = u32::decode(src)?;
                let _opnum = u32::decode(src)?;
            }
            Ok(NfsArgop4::Unsupported(OP_LAYOUTERROR))
        }
        OP_LAYOUTSTATS => {
            let _offset = u64::decode(src)?;
            let _length = u64::decode(src)?;
            let _stateid = Stateid4::decode(src)?;
            let _read_count = u64::decode(src)?;
            let _read_bytes = u64::decode(src)?;
            let _write_count = u64::decode(src)?;
            let _write_bytes = u64::decode(src)?;
            let _deviceid = decode_fixed_opaque(src, 16)?;
            let _layoutupdate = decode_opaque(src)?;
            Ok(NfsArgop4::Unsupported(OP_LAYOUTSTATS))
        }
        OP_OFFLOAD_CANCEL => {
            let _stateid = Stateid4::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_OFFLOAD_CANCEL))
        }
        OP_OFFLOAD_STATUS => {
            let _stateid = Stateid4::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_OFFLOAD_STATUS))
        }
        OP_READ_PLUS => {
            let _stateid = Stateid4::decode(src)?;
            let _offset = u64::decode(src)?;
            let _count = u32::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_READ_PLUS))
        }
        OP_SEEK => {
            let _stateid = Stateid4::decode(src)?;
            let _offset = u64::decode(src)?;
            let _what = u32::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_SEEK))
        }
        OP_CLONE => {
            let _src_stateid = Stateid4::decode(src)?;
            let _dst_stateid = Stateid4::decode(src)?;
            let _src_offset = u64::decode(src)?;
            let _dst_offset = u64::decode(src)?;
            let _count = u64::decode(src)?;
            Ok(NfsArgop4::Unsupported(OP_CLONE))
        }
        _ => Ok(NfsArgop4::Illegal),
    }
}

fn decode_stateid_offset_length(src: &mut Bytes) -> XdrResult<()> {
    let _stateid = Stateid4::decode(src)?;
    let _offset = u64::decode(src)?;
    let _length = u64::decode(src)?;
    Ok(())
}

fn decode_netloc_list(src: &mut Bytes) -> XdrResult<()> {
    let count = u32::decode(src)? as usize;
    for _ in 0..count {
        decode_netloc(src)?;
    }
    Ok(())
}

fn decode_netloc(src: &mut Bytes) -> XdrResult<()> {
    match u32::decode(src)? {
        1 | 2 => {
            let _name_or_url = String::decode(src)?;
        }
        3 => {
            let _netid = String::decode(src)?;
            let _addr = String::decode(src)?;
        }
        value => return Err(XdrError::InvalidEnum(value)),
    }
    Ok(())
}
