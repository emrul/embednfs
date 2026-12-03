use bytes::BytesMut;

use crate::xdr::XdrEncode;

use super::*;

#[derive(Debug)]
/// One operation in an ordered NFS COMPOUND request.
pub enum NfsArgop4 {
    /// ACCESS checks which requested permissions the caller has.
    Access(AccessArgs4),
    /// CLOSE releases an open stateid.
    Close(CloseArgs4),
    /// COMMIT flushes previously written file data to stable storage.
    Commit(CommitArgs4),
    /// CREATE adds a non-regular object to the current directory.
    Create(CreateArgs4),
    /// GETATTR retrieves attributes of the current object.
    Getattr(GetattrArgs4),
    /// GETFH returns the current filehandle.
    Getfh,
    /// LINK adds a hard link to the saved object in the current directory.
    Link(LinkArgs4),
    /// LOOKUP makes a child in the current directory the current object.
    Lookup(LookupArgs4),
    /// LOOKUPP makes the parent directory current.
    Lookupp,
    /// OPEN establishes a share reservation or reclaims previous open state.
    Open(OpenArgs4),
    /// PUTFH sets the current filehandle from an opaque handle.
    Putfh(PutfhArgs4),
    /// PUTPUBFH sets the current filehandle to the public filehandle.
    Putpubfh,
    /// PUTROOTFH sets the current filehandle to the server's root filehandle.
    Putrootfh,
    /// READ retrieves data at an offset in a file.
    Read(ReadArgs4),
    /// READDIR returns a page of directory entries.
    Readdir(ReaddirArgs4),
    /// READLINK retrieves the target of the current symbolic link.
    Readlink,
    /// REMOVE removes a name from the current directory.
    Remove(RemoveArgs4),
    /// RENAME moves a name from the saved directory into the current directory.
    Rename(RenameArgs4),
    /// RESTOREFH restores the saved filehandle and associated current stateid.
    Restorefh,
    /// SAVEFH saves the current filehandle and associated current stateid.
    Savefh,
    /// SECINFO retrieves the security flavors accepted for a named entry.
    Secinfo(SecinfoArgs4),
    /// SETATTR modifies attributes of the current object.
    Setattr(SetattrArgs4),
    /// WRITE writes data to a file at the specified offset.
    Write(WriteArgs4),
    /// EXCHANGE_ID establishes or looks up an NFSv4.1 client ID.
    ExchangeId(ExchangeIdArgs4),
    /// CREATE_SESSION creates a session and negotiates channel parameters.
    CreateSession(CreateSessionArgs4),
    /// DESTROY_SESSION releases session resources.
    DestroySession(DestroySessionArgs4),
    /// SEQUENCE selects the session slot and sequence number for a COMPOUND.
    Sequence(SequenceArgs4),
    /// RECLAIM_COMPLETE signals that the client has finished reclaiming state.
    ReclaimComplete(ReclaimCompleteArgs4),
    /// DESTROY_CLIENTID releases a client ID.
    DestroyClientid(DestroyClientidArgs4),
    /// BIND_CONN_TO_SESSION associates a transport connection with a session.
    BindConnToSession(BindConnToSessionArgs4),
    /// SECINFO_NO_NAME discovers security flavors using the current filehandle and a style discriminant.
    SecInfoNoName(u32),
    /// FREE_STATEID releases a stateid no longer required by the client.
    FreeStateid(FreeStateidArgs4),
    /// TEST_STATEID asks for the validity of one or more stateids.
    TestStateid(TestStateidArgs4),
    /// DELEGRETURN returns delegation state to the server.
    DelegReturn(DelegReturnArgs4),
    /// NFSv4.0 OPEN_CONFIRM confirms the state returned by OPEN.
    OpenConfirm(OpenConfirmArgs4),
    /// NFSv4.0 RENEW extends the lease of a client ID.
    Renew(Clientid4),
    /// NFSv4.0 SETCLIENTID registers a client identity and callback endpoint.
    SetClientId(SetClientIdArgs4),
    /// NFSv4.0 SETCLIENTID_CONFIRM confirms the assigned client ID.
    SetClientIdConfirm(SetClientIdConfirmArgs4),
    /// NFSv4.0 RELEASE_LOCKOWNER asks the server to release a lock owner.
    ReleaseLockowner(ReleaseLockownerArgs4),
    /// LOCK acquires a byte-range lock.
    Lock(LockArgs4),
    /// LOCKT tests a byte-range lock for conflicts.
    Lockt(LocktArgs4),
    /// LOCKU releases a byte-range lock.
    Locku(LockuArgs4),
    /// OPENATTR makes the current object's named-attribute directory current.
    OpenAttr(OpenAttrArgs4),
    /// DELEGPURGE purges delegation state associated with a client.
    DelegPurge,
    /// VERIFY succeeds only if the supplied attributes equal the server's values.
    Verify(Fattr4),
    /// NVERIFY succeeds only if the supplied attributes differ from the server's values.
    Nverify(Fattr4),
    /// OPEN_DOWNGRADE reduces the share reservation of an open.
    OpenDowngrade(OpenDowngradeArgs4),
    /// LAYOUTGET requests a layout for parallel NFS I/O. The variant carries only the operation discriminator.
    LayoutGet,
    /// LAYOUTRETURN returns a parallel NFS layout. The variant carries only the operation discriminator.
    LayoutReturn,
    /// LAYOUTCOMMIT commits metadata for I/O performed through a layout. The variant carries only the operation discriminator.
    LayoutCommit,
    /// GET_DIR_DELEGATION requests a read-only directory delegation.
    GetDirDelegation,
    /// WANT_DELEGATION requests a delegation without an OPEN. The variant carries only the operation discriminator.
    WantDelegation,
    /// BACKCHANNEL_CTL configures callback transport and security parameters. The variant carries only the operation discriminator.
    BackchannelCtl,
    /// GETDEVICEINFO requests the address of a parallel NFS device. The variant carries only the operation discriminator.
    GetDeviceInfo,
    /// GETDEVICELIST requests device IDs for a layout type. The variant carries only the operation discriminator.
    GetDeviceList,
    /// SET_SSV updates the Secret State Verifier. The variant carries only the operation discriminator.
    SetSsv,
    /// GETXATTR reads an RFC 8276 extended attribute value.
    Getxattr(GetxattrArgs4),
    /// SETXATTR creates or replaces an RFC 8276 extended attribute.
    Setxattr(SetxattrArgs4),
    /// LISTXATTRS lists RFC 8276 extended attribute names.
    Listxattrs(ListxattrsArgs4),
    /// REMOVEXATTR removes an RFC 8276 extended attribute.
    Removexattr(RemovexattrArgs4),
    /// Known wire operation whose arguments are not exposed by this crate.
    Unsupported(u32),
    /// Unrecognized or invalid operation number.
    Illegal,
}

/// A COMPOUND request (NFSv4.1 procedure 1).
#[derive(Debug)]
pub struct Compound4Args {
    /// Caller-supplied label echoed in the response.
    pub tag: String,
    /// NFSv4 minor version for interpreting the operations.
    pub minorversion: u32,
    /// Operations to execute in order, stopping at the first non-success result.
    pub argarray: Vec<NfsArgop4>,
}

/// A COMPOUND response.
#[derive(Debug)]
pub struct Compound4Res {
    /// Overall COMPOUND status, equal to the final operation status if there is a result.
    pub status: NfsStat4,
    /// Caller-supplied label echoed in the response.
    pub tag: String,
    /// Results for the operations that executed, in request order.
    pub resarray: Vec<NfsResop4>,
}

impl XdrEncode for Compound4Res {
    fn encode(&self, dst: &mut BytesMut) {
        self.status.encode(dst);
        self.tag.encode(dst);
        (self.resarray.len() as u32).encode(dst);
        for res in &self.resarray {
            res.encode(dst);
        }
    }
}

#[derive(Debug, Clone)]
/// Delegation grant or explanation returned by OPEN.
pub enum OpenDelegation4 {
    /// No delegation and no additional reason.
    None,
    /// No delegation, with an extended reason.
    NoneExt(OpenNoneDelegation4),
    /// A read delegation was granted.
    Read(OpenReadDelegation4),
    /// A write delegation was granted.
    Write(OpenWriteDelegation4),
}

#[derive(Debug, Clone)]
/// Successful OPEN result.
pub struct OpenRes4 {
    /// Stateid established for the open.
    pub stateid: Stateid4,
    /// Change information for the containing directory.
    pub cinfo: ChangeInfo4,
    /// OPEN result flags describing the server's behavior.
    pub rflags: u32,
    /// Attributes set by OPEN when creating an object.
    pub attrset: Bitmap4,
    /// Delegation grant or reason no delegation was granted.
    pub delegation: OpenDelegation4,
}

#[derive(Debug)]
/// Successful READ result containing data and an end-of-file flag.
pub struct ReadRes4 {
    /// Whether the read or enumeration reached the end.
    pub eof: bool,
    /// Bytes returned by the read.
    pub data: bytes::Bytes,
}

#[derive(Debug)]
/// Successful WRITE result with the achieved durability and server verifier.
pub struct WriteRes4 {
    /// Number of bytes the server wrote.
    pub count: Count4,
    /// Write stability achieved by the server.
    pub committed: u32,
    /// Server write verifier used to detect loss of uncommitted writes.
    pub writeverf: Verifier4,
}

#[derive(Debug)]
/// Successful READDIR result containing one page.
pub struct ReaddirRes4 {
    /// Verifier to pass with a continuation cookie on the next READDIR.
    pub cookieverf: Verifier4,
    /// Directory entries included in this page.
    pub entries: Vec<Entry4>,
    /// Whether the read or enumeration reached the end.
    pub eof: bool,
}

#[derive(Debug)]
/// One entry in a READDIR page.
pub struct Entry4 {
    /// Opaque continuation position after this entry.
    pub cookie: u64,
    /// Component name within the listed directory.
    pub name: String,
    /// Attributes returned for this entry.
    pub attrs: Fattr4,
}

/// A single operation result.
#[derive(Debug)]
pub enum NfsResop4 {
    /// Status, supported access mask, and granted access mask.
    Access(NfsStat4, u32, u32),
    /// Status and the resulting stateid on success.
    Close(NfsStat4, Stateid4),
    /// Status and the server's write verifier on success.
    Commit(NfsStat4, Verifier4),
    /// Status, directory change information, and bitmap of attributes set.
    Create(NfsStat4, Option<ChangeInfo4>, Bitmap4),
    /// Status and the requested attribute values on success.
    Getattr(NfsStat4, Option<Fattr4>),
    /// Status and the current filehandle on success.
    Getfh(NfsStat4, Option<NfsFh4>),
    /// Status and change information for the target directory.
    Link(NfsStat4, Option<ChangeInfo4>),
    /// Status of the lookup.
    Lookup(NfsStat4),
    /// Status of the parent lookup.
    Lookupp(NfsStat4),
    /// Status and the new open state, change information, and delegation result.
    Open(NfsStat4, Option<OpenRes4>),
    /// Status of setting the supplied handle.
    Putfh(NfsStat4),
    /// Status of setting the public handle.
    Putpubfh(NfsStat4),
    /// Status of setting the root handle.
    Putrootfh(NfsStat4),
    /// Status, returned bytes, and end-of-file flag.
    Read(NfsStat4, Option<ReadRes4>),
    /// Status, entries, cookie verifier, and end-of-directory flag.
    Readdir(NfsStat4, Option<ReaddirRes4>),
    /// Status and symbolic-link target on success.
    Readlink(NfsStat4, Option<String>),
    /// Status and change information for the current directory.
    Remove(NfsStat4, Option<ChangeInfo4>),
    /// Status and change information for the source and destination directories, in that order.
    Rename(NfsStat4, Option<ChangeInfo4>, Option<ChangeInfo4>),
    /// Status of restoring the saved filehandle.
    Restorefh(NfsStat4),
    /// Status of saving the current filehandle.
    Savefh(NfsStat4),
    /// Status and security flavors for the requested entry.
    Secinfo(NfsStat4, Vec<SecinfoEntry4>),
    /// Status and bitmap of attributes the server set.
    Setattr(NfsStat4, Bitmap4),
    /// Status, number of bytes written, achieved durability, and write verifier.
    Write(NfsStat4, Option<WriteRes4>),
    /// Status and the exchanged client and server identity information.
    ExchangeId(NfsStat4, Option<ExchangeIdRes4>),
    /// Status, session ID, and negotiated channel attributes.
    CreateSession(NfsStat4, Option<CreateSessionRes4>),
    /// Status of releasing the session.
    DestroySession(NfsStat4),
    /// Status and forechannel slot and lease information on success.
    Sequence(NfsStat4, Option<SequenceRes4>),
    /// Status of marking the reclaim scope complete.
    ReclaimComplete(NfsStat4),
    /// Status of releasing the client identity.
    DestroyClientid(NfsStat4),
    /// Status and the negotiated connection direction.
    BindConnToSession(NfsStat4, Option<BindConnToSessionRes4>),
    /// Status and the security flavors for the selected object.
    SecInfoNoName(NfsStat4, Vec<SecinfoEntry4>),
    /// Status of releasing the stateid.
    FreeStateid(NfsStat4),
    /// Operation status and individual statuses in request order.
    TestStateid(NfsStat4, Vec<NfsStat4>),
    /// Status of returning the delegation.
    DelegReturn(NfsStat4),
    /// Status and the confirmed stateid on success.
    OpenConfirm(NfsStat4, Option<Stateid4>),
    /// Status of renewing the lease.
    Renew(NfsStat4),
    /// Status, assigned client ID, and confirmation verifier.
    SetClientId(NfsStat4, Option<SetClientIdRes4>),
    /// Status of confirming the client identity.
    SetClientIdConfirm(NfsStat4),
    /// Status of releasing the lock owner.
    ReleaseLockowner(NfsStat4),
    /// Status, stateid on success, or information about a denied lock.
    Lock(NfsStat4, Option<Stateid4>, Option<LockDenied4>),
    /// Status and information about the conflicting lock, if denied.
    Lockt(NfsStat4, Option<LockDenied4>),
    /// Status and updated lock stateid on success.
    Locku(NfsStat4, Option<Stateid4>),
    /// Status of opening the named-attribute directory.
    OpenAttr(NfsStat4),
    /// Status of purging delegation state.
    DelegPurge(NfsStat4),
    /// Status of the attribute equality check.
    Verify(NfsStat4),
    /// Status of the attribute inequality check.
    Nverify(NfsStat4),
    /// Status and updated open stateid on success.
    OpenDowngrade(NfsStat4, Option<Stateid4>),
    /// Status and layout grant or retry information.
    LayoutGet(NfsStat4, Option<LayoutGetRes4>),
    /// Status and any stateid that still applies after the return.
    LayoutReturn(NfsStat4, Option<LayoutReturnStateid4>),
    /// Status and information about a file size change.
    LayoutCommit(NfsStat4, Option<LayoutCommitResOk4>),
    /// Status and the outcome of the directory delegation request.
    GetDirDelegation(NfsStat4, Option<GetDirDelegationRes4>),
    /// Status and any delegation granted without an open.
    WantDelegation(NfsStat4, Option<OpenDelegation4>),
    /// Status of setting the callback parameters.
    BackchannelCtl(NfsStat4),
    /// Status, device information, or a minimum reply size hint.
    GetDeviceInfo(NfsStat4, Option<GetDeviceInfoRes4>),
    /// Status and device-list page on success.
    GetDeviceList(NfsStat4, Option<GetDeviceListResOk4>),
    /// Status and verification digest on success.
    SetSsv(NfsStat4, Option<SetSsvResOk4>),
    /// Status and the opaque extended attribute bytes on success.
    Getxattr(NfsStat4, Option<bytes::Bytes>),
    /// Status and change information for the object.
    Setxattr(NfsStat4, Option<ChangeInfo4>),
    /// Status, names, and enumeration continuation state.
    Listxattrs(NfsStat4, Option<ListxattrsResOk4>),
    /// Status and change information for the object.
    Removexattr(NfsStat4, Option<ChangeInfo4>),
    /// Wire operation number and its unsupported-operation status.
    Unsupported(u32, NfsStat4),
    /// Illegal-operation status.
    Illegal(NfsStat4),
}
