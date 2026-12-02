use bytes::BytesMut;

use crate::xdr::*;

use super::*;

fn encode_open_none_delegation(why: &OpenNoneDelegation4, dst: &mut BytesMut) {
    match why {
        OpenNoneDelegation4::Contention {
            server_will_push_deleg,
        } => {
            (WhyNoDelegation4::Contention as u32).encode(dst);
            server_will_push_deleg.encode(dst);
        }
        OpenNoneDelegation4::Resource {
            server_will_signal_avail,
        } => {
            (WhyNoDelegation4::ResourceNotAvail as u32).encode(dst);
            server_will_signal_avail.encode(dst);
        }
        OpenNoneDelegation4::Other(why) => {
            (*why as u32).encode(dst);
        }
    }
}

fn encode_open_delegation(delegation: &OpenDelegation4, dst: &mut BytesMut) {
    match delegation {
        OpenDelegation4::None => {
            (OpenDelegationType4::None as u32).encode(dst);
        }
        OpenDelegation4::NoneExt(why) => {
            (OpenDelegationType4::NoneExt as u32).encode(dst);
            encode_open_none_delegation(why, dst);
        }
        OpenDelegation4::Read(read) => {
            (OpenDelegationType4::Read as u32).encode(dst);
            read.stateid.encode(dst);
            read.recall.encode(dst);
            read.permissions.encode(dst);
        }
        OpenDelegation4::Write(write) => {
            (OpenDelegationType4::Write as u32).encode(dst);
            write.stateid.encode(dst);
            write.recall.encode(dst);
            write.space_limit.encode(dst);
            write.permissions.encode(dst);
        }
    }
}

impl XdrEncode for NfsResop4 {
    fn encode(&self, dst: &mut BytesMut) {
        match self {
            NfsResop4::Access(status, supported, access) => {
                OP_ACCESS.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    supported.encode(dst);
                    access.encode(dst);
                }
            }
            NfsResop4::Close(status, stateid) => {
                OP_CLOSE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    stateid.encode(dst);
                }
            }
            NfsResop4::Commit(status, verf) => {
                OP_COMMIT.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    dst.extend_from_slice(verf);
                }
            }
            NfsResop4::Create(status, cinfo, attrset) => {
                OP_CREATE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    if let Some(ci) = cinfo {
                        ci.encode(dst);
                    }
                    attrset.encode(dst);
                }
            }
            NfsResop4::Getattr(status, attrs) => {
                OP_GETATTR.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(a) = attrs
                {
                    a.encode(dst);
                }
            }
            NfsResop4::Getfh(status, fh) => {
                OP_GETFH.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(f) = fh
                {
                    f.encode(dst);
                }
            }
            NfsResop4::Link(status, cinfo) => {
                OP_LINK.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(ci) = cinfo
                {
                    ci.encode(dst);
                }
            }
            NfsResop4::Lookup(status) => {
                OP_LOOKUP.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Lookupp(status) => {
                OP_LOOKUPP.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Open(status, res) => {
                OP_OPEN.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    r.stateid.encode(dst);
                    r.cinfo.encode(dst);
                    r.rflags.encode(dst);
                    r.attrset.encode(dst);
                    encode_open_delegation(&r.delegation, dst);
                }
            }
            NfsResop4::Putfh(status) => {
                OP_PUTFH.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Putpubfh(status) => {
                OP_PUTPUBFH.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Putrootfh(status) => {
                OP_PUTROOTFH.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Read(status, res) => {
                OP_READ.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    r.eof.encode(dst);
                    encode_opaque(dst, &r.data);
                }
            }
            NfsResop4::Readdir(status, res) => {
                OP_READDIR.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    dst.extend_from_slice(&r.cookieverf);
                    for entry in &r.entries {
                        true.encode(dst);
                        entry.cookie.encode(dst);
                        entry.name.encode(dst);
                        entry.attrs.encode(dst);
                    }
                    false.encode(dst);
                    r.eof.encode(dst);
                }
            }
            NfsResop4::Readlink(status, target) => {
                OP_READLINK.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(t) = target
                {
                    t.encode(dst);
                }
            }
            NfsResop4::Remove(status, cinfo) => {
                OP_REMOVE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(ci) = cinfo
                {
                    ci.encode(dst);
                }
            }
            NfsResop4::Rename(status, src_cinfo, tgt_cinfo) => {
                OP_RENAME.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    if let Some(ci) = src_cinfo {
                        ci.encode(dst);
                    }
                    if let Some(ci) = tgt_cinfo {
                        ci.encode(dst);
                    }
                }
            }
            NfsResop4::Restorefh(status) => {
                OP_RESTOREFH.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Savefh(status) => {
                OP_SAVEFH.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Secinfo(status, entries) => {
                OP_SECINFO.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    (entries.len() as u32).encode(dst);
                    for e in entries {
                        e.encode(dst);
                    }
                }
            }
            NfsResop4::Setattr(status, attrsset) => {
                OP_SETATTR.encode(dst);
                status.encode(dst);
                attrsset.encode(dst);
            }
            NfsResop4::Write(status, res) => {
                OP_WRITE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    r.count.encode(dst);
                    r.committed.encode(dst);
                    dst.extend_from_slice(&r.writeverf);
                }
            }
            NfsResop4::ExchangeId(status, res) => {
                OP_EXCHANGE_ID.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    r.clientid.encode(dst);
                    r.sequenceid.encode(dst);
                    r.flags.encode(dst);
                    r.state_protect.encode(dst);
                    r.server_owner.encode(dst);
                    encode_opaque(dst, &r.server_scope);
                    (r.server_impl_id.len() as u32).encode(dst);
                    for id in &r.server_impl_id {
                        id.encode(dst);
                    }
                }
            }
            NfsResop4::CreateSession(status, res) => {
                OP_CREATE_SESSION.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    dst.extend_from_slice(&r.sessionid);
                    r.sequenceid.encode(dst);
                    r.flags.encode(dst);
                    r.fore_chan_attrs.encode(dst);
                    r.back_chan_attrs.encode(dst);
                }
            }
            NfsResop4::DestroySession(status) => {
                OP_DESTROY_SESSION.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Sequence(status, res) => {
                OP_SEQUENCE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    dst.extend_from_slice(&r.sessionid);
                    r.sequenceid.encode(dst);
                    r.slotid.encode(dst);
                    r.highest_slotid.encode(dst);
                    r.target_highest_slotid.encode(dst);
                    r.status_flags.encode(dst);
                }
            }
            NfsResop4::ReclaimComplete(status) => {
                OP_RECLAIM_COMPLETE.encode(dst);
                status.encode(dst);
            }
            NfsResop4::DestroyClientid(status) => {
                OP_DESTROY_CLIENTID.encode(dst);
                status.encode(dst);
            }
            NfsResop4::BindConnToSession(status, res) => {
                OP_BIND_CONN_TO_SESSION.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    dst.extend_from_slice(&r.sessionid);
                    r.dir.encode(dst);
                    r.use_conn_in_rdma_mode.encode(dst);
                }
            }
            NfsResop4::SecInfoNoName(status, entries) => {
                OP_SECINFO_NO_NAME.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    (entries.len() as u32).encode(dst);
                    for e in entries {
                        e.encode(dst);
                    }
                }
            }
            NfsResop4::FreeStateid(status) => {
                OP_FREE_STATEID.encode(dst);
                status.encode(dst);
            }
            NfsResop4::TestStateid(status, results) => {
                OP_TEST_STATEID.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok {
                    (results.len() as u32).encode(dst);
                    for r in results {
                        r.encode(dst);
                    }
                }
            }
            NfsResop4::DelegReturn(status) => {
                OP_DELEGRETURN.encode(dst);
                status.encode(dst);
            }
            NfsResop4::OpenConfirm(status, stateid) => {
                OP_OPEN_CONFIRM.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(s) = stateid
                {
                    s.encode(dst);
                }
            }
            NfsResop4::Renew(status) => {
                OP_RENEW.encode(dst);
                status.encode(dst);
            }
            NfsResop4::SetClientId(status, res) => {
                OP_SETCLIENTID.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(r) = res
                {
                    r.clientid.encode(dst);
                    dst.extend_from_slice(&r.setclientid_confirm);
                }
            }
            NfsResop4::SetClientIdConfirm(status) => {
                OP_SETCLIENTID_CONFIRM.encode(dst);
                status.encode(dst);
            }
            NfsResop4::ReleaseLockowner(status) => {
                OP_RELEASE_LOCKOWNER.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Lock(status, stateid, denied) => {
                OP_LOCK.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(s) = stateid
                {
                    s.encode(dst);
                } else if *status == NfsStat4::Denied
                    && let Some(d) = denied
                {
                    d.offset.encode(dst);
                    d.length.encode(dst);
                    d.locktype.encode(dst);
                    d.owner.clientid.encode(dst);
                    encode_opaque(dst, &d.owner.owner);
                }
            }
            NfsResop4::Lockt(status, denied) => {
                OP_LOCKT.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Denied
                    && let Some(d) = denied
                {
                    d.offset.encode(dst);
                    d.length.encode(dst);
                    d.locktype.encode(dst);
                    d.owner.clientid.encode(dst);
                    encode_opaque(dst, &d.owner.owner);
                }
            }
            NfsResop4::Locku(status, stateid) => {
                OP_LOCKU.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(s) = stateid
                {
                    s.encode(dst);
                }
            }
            NfsResop4::OpenAttr(status) => {
                OP_OPENATTR.encode(dst);
                status.encode(dst);
            }
            NfsResop4::DelegPurge(status) => {
                OP_DELEGPURGE.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Verify(status) => {
                OP_VERIFY.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Nverify(status) => {
                OP_NVERIFY.encode(dst);
                status.encode(dst);
            }
            NfsResop4::OpenDowngrade(status, stateid) => {
                OP_OPEN_DOWNGRADE.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(s) = stateid
                {
                    s.encode(dst);
                }
            }
            NfsResop4::LayoutGet(status, res) => {
                OP_LAYOUTGET.encode(dst);
                status.encode(dst);
                match (*status, res) {
                    (NfsStat4::Ok, Some(LayoutGetRes4::Ok(ok))) => {
                        ok.return_on_close.encode(dst);
                        ok.stateid.encode(dst);
                        ok.layout.encode(dst);
                    }
                    (
                        NfsStat4::LayoutTrylater,
                        Some(LayoutGetRes4::LayoutTryLater {
                            will_signal_layout_avail,
                        }),
                    ) => {
                        will_signal_layout_avail.encode(dst);
                    }
                    _ => {}
                }
            }
            NfsResop4::LayoutReturn(status, res) => {
                OP_LAYOUTRETURN.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    match res {
                        LayoutReturnStateid4::None => false.encode(dst),
                        LayoutReturnStateid4::Some(stateid) => {
                            true.encode(dst);
                            stateid.encode(dst);
                        }
                    }
                }
            }
            NfsResop4::LayoutCommit(status, res) => {
                OP_LAYOUTCOMMIT.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    res.newsize.encode(dst);
                }
            }
            NfsResop4::GetDirDelegation(status, res) => {
                OP_GET_DIR_DELEGATION.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    match res {
                        GetDirDelegationRes4::Ok(ok) => {
                            0u32.encode(dst);
                            dst.extend_from_slice(&ok.cookieverf);
                            ok.stateid.encode(dst);
                            ok.notification.encode(dst);
                            ok.child_attributes.encode(dst);
                            ok.dir_attributes.encode(dst);
                        }
                        GetDirDelegationRes4::Unavail {
                            will_signal_deleg_avail,
                        } => {
                            1u32.encode(dst);
                            will_signal_deleg_avail.encode(dst);
                        }
                    }
                }
            }
            NfsResop4::WantDelegation(status, res) => {
                OP_WANT_DELEGATION.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    encode_open_delegation(res, dst);
                }
            }
            NfsResop4::BackchannelCtl(status) => {
                OP_BACKCHANNEL_CTL.encode(dst);
                status.encode(dst);
            }
            NfsResop4::GetDeviceInfo(status, res) => {
                OP_GETDEVICEINFO.encode(dst);
                status.encode(dst);
                match (*status, res) {
                    (
                        NfsStat4::Ok,
                        Some(GetDeviceInfoRes4::Ok {
                            device_addr,
                            notification,
                        }),
                    ) => {
                        device_addr.encode(dst);
                        notification.encode(dst);
                    }
                    (NfsStat4::Toosmall, Some(GetDeviceInfoRes4::TooSmall { mincount })) => {
                        mincount.encode(dst);
                    }
                    _ => {}
                }
            }
            NfsResop4::GetDeviceList(status, res) => {
                OP_GETDEVICELIST.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    res.cookie.encode(dst);
                    dst.extend_from_slice(&res.cookieverf);
                    (res.deviceid_list.len() as u32).encode(dst);
                    for deviceid in &res.deviceid_list {
                        dst.extend_from_slice(deviceid);
                    }
                    res.eof.encode(dst);
                }
            }
            NfsResop4::SetSsv(status, res) => {
                OP_SET_SSV.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    res.digest.encode(dst);
                }
            }
            NfsResop4::Getxattr(status, value) => {
                OP_GETXATTR.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(value) = value
                {
                    value.encode(dst);
                }
            }
            NfsResop4::Setxattr(status, cinfo) => {
                OP_SETXATTR.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(cinfo) = cinfo
                {
                    cinfo.encode(dst);
                }
            }
            NfsResop4::Listxattrs(status, res) => {
                OP_LISTXATTRS.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(res) = res
                {
                    res.cookie.encode(dst);
                    res.names.encode(dst);
                    res.eof.encode(dst);
                }
            }
            NfsResop4::Removexattr(status, cinfo) => {
                OP_REMOVEXATTR.encode(dst);
                status.encode(dst);
                if *status == NfsStat4::Ok
                    && let Some(cinfo) = cinfo
                {
                    cinfo.encode(dst);
                }
            }
            NfsResop4::Unsupported(opnum, status) => {
                opnum.encode(dst);
                status.encode(dst);
            }
            NfsResop4::Illegal(status) => {
                OP_ILLEGAL.encode(dst);
                status.encode(dst);
            }
        }
    }
}
