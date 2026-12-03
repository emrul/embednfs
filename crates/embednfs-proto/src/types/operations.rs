use bytes::BytesMut;

use crate::xdr::{XdrDecode, XdrEncode, XdrResult};

use super::basic::*;
use super::session::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Wire discriminant identifying the file or existing state targeted by OPEN.
pub enum OpenClaimType4 {
    /// Claim an ordinary open by name.
    Null = 0,
    /// Reclaim a regular open using the current filehandle.
    Previous = 1,
    /// Claim an open by name under a current delegation.
    DelegateCur = 2,
    /// Reclaim an open by name under a previous delegation.
    DelegatePrev = 3,
    /// Claim an ordinary open using the current filehandle.
    Fh = 4,
    /// Claim an open using the current filehandle and an existing delegation.
    DelegCurFh = 5,
    /// Reclaim an open using the current filehandle under a previous delegation.
    DelegPrevFh = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Wire discriminant for the OPEN create mode.
pub enum Createmode4 {
    /// Create if absent and allow an existing file.
    Unchecked4 = 0,
    /// Create only if the name does not exist.
    Guarded4 = 1,
    /// NFSv4.0 exclusive create with a client verifier.
    Exclusive4 = 2,
    /// NFSv4.1 exclusive create with a verifier and attributes.
    Exclusive4_1 = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Wire discriminant identifying the kind of OPEN delegation result.
pub enum OpenDelegationType4 {
    /// No delegation granted.
    None = 0,
    /// Read delegation granted.
    Read = 1,
    /// Write delegation granted.
    Write = 2,
    /// No delegation granted, with a reason code.
    NoneExt = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Reason the server did not grant the requested OPEN delegation.
pub enum WhyNoDelegation4 {
    /// The client requested no delegation.
    NotWanted = 0,
    /// Conflicting access prevented the grant.
    Contention = 1,
    /// Server resources are unavailable for the grant.
    ResourceNotAvail = 2,
    /// This object type does not support delegations.
    NotSuppFtype = 3,
    /// This object type does not support write delegations.
    WriteDelegNotSuppFtype = 4,
    /// The server cannot upgrade the existing delegation.
    NotSuppUpgrade = 5,
    /// The server cannot downgrade the existing delegation.
    NotSuppDowngrade = 6,
    /// A pending delegation request was cancelled.
    Cancelled = 7,
    /// The object is a directory.
    IsDir = 8,
}

/// NFSv4.0 OPEN_CONFIRM arguments (RFC 7530 §16.18).
#[derive(Debug)]
pub struct OpenConfirmArgs4 {
    /// Stateid of the open associated with the request.
    pub open_stateid: Stateid4,
    /// Sequence number for this state-owner operation.
    pub seqid: Seqid4,
}

/// NFSv4.0 callback address parsed from the netaddr4 pair on the wire.
#[derive(Debug)]
pub struct NfsClientCallback4 {
    /// Transient ONC RPC program for callbacks to the client.
    pub cb_program: u32,
    /// Transport network identifier for the client's callback endpoint.
    pub cb_netid: String,
    /// Universal address of the client's callback endpoint.
    pub cb_addr: String,
}

/// NFSv4.0 SETCLIENTID arguments (RFC 7530 §16.33).
#[derive(Debug)]
pub struct SetClientIdArgs4 {
    /// Client identity and incarnation verifier.
    pub client: ClientOwner4,
    /// Client's advertised callback endpoint.
    pub callback: NfsClientCallback4,
    /// Client-supplied ID to echo in NFSv4.0 callback compounds.
    pub callback_ident: u32,
}

/// NFSv4.0 SETCLIENTID_CONFIRM arguments (RFC 7530 §16.34).
#[derive(Debug)]
pub struct SetClientIdConfirmArgs4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
    /// Verifier the server returned in SETCLIENTID.
    pub verifier: Verifier4,
}

/// NFSv4.0 RELEASE_LOCKOWNER arguments (RFC 7530 §16.37).
#[derive(Debug)]
pub struct ReleaseLockownerArgs4 {
    /// Client ID and opaque identity of the lock owner.
    pub lock_owner: StateOwner4,
}

/// NFSv4.0 SETCLIENTID success result (RFC 7530 §16.33).
#[derive(Debug)]
pub struct SetClientIdRes4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
    /// Server-issued verifier to echo in SETCLIENTID_CONFIRM.
    pub setclientid_confirm: Verifier4,
}

#[derive(Debug)]
/// Arguments for checking the caller's access to the current object.
pub struct AccessArgs4 {
    /// Requested mask of ACCESS4 permission bits.
    pub access: u32,
}

#[derive(Debug)]
/// Arguments for closing or releasing an open stateid.
pub struct CloseArgs4 {
    /// Sequence number for this state-owner operation.
    pub seqid: Seqid4,
    /// Stateid of the open associated with the request.
    pub open_stateid: Stateid4,
}

#[derive(Debug)]
/// Arguments for flushing previously written file data to stable storage.
pub struct CommitArgs4 {
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Number of bytes to commit. Zero means from the offset to end of file.
    pub count: Count4,
}

#[derive(Debug)]
/// Arguments for creating a non-regular object in the current directory.
pub struct CreateArgs4 {
    /// Object type and any type-specific initialization data.
    pub objtype: Createtype4,
    /// Name of the entry in the current directory.
    pub objname: String,
    /// Initial attributes to apply to the new object.
    pub createattrs: Fattr4,
}

#[derive(Debug)]
/// Requested CREATE object type and any type-specific payload.
pub enum Createtype4 {
    /// Regular file discriminant. CREATE cannot create regular files.
    Reg,
    /// Symbolic link with the supplied target path.
    Link(String),
    /// Block device with its device numbers.
    Blk(Specdata4),
    /// Character device with its device numbers.
    Chr(Specdata4),
    /// Socket.
    Sock,
    /// Named pipe.
    Fifo,
    /// Directory.
    Dir,
    /// Unrecognized wire object-type discriminant.
    Unsupported(u32),
}

#[derive(Debug)]
/// Arguments for retrieving attributes for the current filehandle.
pub struct GetattrArgs4 {
    /// Bitmap of attributes requested by the client.
    pub attr_request: Bitmap4,
}

#[derive(Debug)]
/// Arguments for adding a hard link to the saved object in the current directory.
pub struct LinkArgs4 {
    /// Name to create in the current directory.
    pub newname: String,
}

#[derive(Debug)]
/// Arguments for resolving a component in the current directory.
pub struct LookupArgs4 {
    /// Name of the entry in the current directory.
    pub objname: String,
}

#[derive(Debug, Clone)]
/// Client ID and opaque identifier for an open or lock owner.
pub struct StateOwner4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
    /// The client's opaque identifier for this open or lock owner.
    pub owner: bytes::Bytes,
}

impl XdrDecode for StateOwner4 {
    fn decode(src: &mut bytes::Bytes) -> XdrResult<Self> {
        Ok(StateOwner4 {
            clientid: u64::decode(src)?,
            owner: crate::xdr::decode_opaque_max(src, 1024)?,
        })
    }
}

#[derive(Debug)]
/// Selects between opening an existing file and an OPEN that may create it.
pub enum Openflag4 {
    /// Open an existing file only.
    NoCreate,
    /// Use the specified create policy.
    Create(Createhow4),
}

#[derive(Debug)]
/// OPEN create policy and the corresponding attributes or verifier.
pub enum Createhow4 {
    /// Create if absent and allow an existing file.
    Unchecked(Fattr4),
    /// Create only if the name does not exist.
    Guarded(Fattr4),
    /// Exclusive create identified by its verifier.
    Exclusive(Verifier4),
    /// Exclusive create with verification and initial attributes.
    Exclusive4_1 {
        /// Client-supplied verifier for exclusive creation and retries.
        verifier: Verifier4,
        /// Attributes to apply during creation.
        attrs: Fattr4,
    },
}

#[derive(Debug)]
/// How OPEN identifies an object or claims previously granted state.
pub enum OpenClaim4 {
    /// Open the name in the current directory.
    Null(String),
    /// Reclaim a previous open. The payload identifies the previous delegation type.
    Previous(u32),
    /// Open a name under the supplied current delegation.
    DelegateCur {
        /// Stateid of the delegation being used for this open.
        delegate_stateid: Stateid4,
        /// Component name in the current directory.
        file: String,
    },
    /// Reclaim an open by name under a previous delegation.
    DelegatePrev(String),
    /// Open the object identified by the current filehandle.
    Fh,
    /// Open the current filehandle under the supplied current delegation.
    DelegCurFh(Stateid4),
    /// Reclaim an open under a previous delegation using the current filehandle.
    DelegPrevFh,
}

#[derive(Debug)]
/// Arguments for OPEN, including the share reservation and object claim.
pub struct OpenArgs4 {
    /// Sequence number for this state-owner operation.
    pub seqid: Seqid4,
    /// Access modes to hold for the open.
    pub share_access: u32,
    /// Access modes to deny to other owners.
    pub share_deny: u32,
    /// Identity of the owner associated with the operation.
    pub owner: StateOwner4,
    /// Whether to create and which create mode to use.
    pub openhow: Openflag4,
    /// How the request identifies the file or previously granted state.
    pub claim: OpenClaim4,
}

#[derive(Debug)]
/// Arguments for setting the current filehandle.
pub struct PutfhArgs4 {
    /// Opaque filehandle to make current.
    pub object: NfsFh4,
}

#[derive(Debug)]
/// Arguments for reading a byte range from a file.
pub struct ReadArgs4 {
    /// Open, lock, delegation, or special stateid authorizing the operation.
    pub stateid: Stateid4,
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Maximum number of bytes the client requests.
    pub count: Count4,
}

#[derive(Debug)]
/// Arguments for reading part of a directory listing.
pub struct ReaddirArgs4 {
    /// Opaque continuation token. Zero requests the first page.
    pub cookie: u64,
    /// Verifier for the supplied continuation cookie.
    pub cookieverf: Verifier4,
    /// Requested bound on encoded entry names and cookies, in bytes.
    pub dircount: Count4,
    /// Maximum encoded listing size requested by the client, in bytes.
    pub maxcount: Count4,
    /// Bitmap of attributes requested by the client.
    pub attr_request: Bitmap4,
}

#[derive(Debug)]
/// Arguments for removing an entry from the current directory.
pub struct RemoveArgs4 {
    /// Name of the entry to remove from the current directory.
    pub target: String,
}

#[derive(Debug)]
/// Source and destination names for RENAME. The saved and current filehandles supply the directories.
pub struct RenameArgs4 {
    /// Name to move or rename in the saved directory.
    pub oldname: String,
    /// Destination component in the current directory.
    pub newname: String,
}

#[derive(Debug)]
/// Arguments for discovering the RPC security flavors supported at a named entry.
pub struct SecinfoArgs4 {
    /// Component name supplied by the client.
    pub name: String,
}

#[derive(Debug)]
/// Arguments for reducing an existing open's access or deny reservation.
pub struct OpenDowngradeArgs4 {
    /// Stateid of the open associated with the request.
    pub open_stateid: Stateid4,
    /// Sequence number for this state-owner operation.
    pub seqid: Seqid4,
    /// Access modes to hold for the open.
    pub share_access: u32,
    /// Access modes to deny to other owners.
    pub share_deny: u32,
}

#[derive(Debug)]
/// Arguments for changing the current object's attributes.
pub struct SetattrArgs4 {
    /// Open, lock, delegation, or special stateid authorizing the operation.
    pub stateid: Stateid4,
    /// Attributes and replacement values to apply.
    pub obj_attributes: Fattr4,
}

#[derive(Debug)]
/// Arguments for writing data to a regular or named-attribute file.
pub struct WriteArgs4 {
    /// Open, lock, delegation, or special stateid authorizing the operation.
    pub stateid: Stateid4,
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Requested write durability level.
    pub stable: u32,
    /// Bytes to write at the specified offset.
    pub data: bytes::Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Byte-range lock type and whether the client requests blocking behavior.
pub enum NfsLockType4 {
    /// Non-blocking read lock.
    ReadLt = 1,
    /// Non-blocking write lock.
    WriteLt = 2,
    /// Read lock with blocking behavior requested.
    ReadwLt = 3,
    /// Write lock with blocking behavior requested.
    WritewLt = 4,
}

impl XdrDecode for NfsLockType4 {
    fn decode(src: &mut bytes::Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            1 => Ok(NfsLockType4::ReadLt),
            2 => Ok(NfsLockType4::WriteLt),
            3 => Ok(NfsLockType4::ReadwLt),
            4 => Ok(NfsLockType4::WritewLt),
            v => Err(crate::xdr::XdrError::InvalidEnum(v)),
        }
    }
}

impl XdrEncode for NfsLockType4 {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

#[derive(Debug)]
/// Identifies the open and lock owner when establishing a new lock stateid.
pub struct OpenToLockOwner4 {
    /// Sequence number for the associated open owner.
    pub open_seqid: Seqid4,
    /// Stateid of the open associated with the request.
    pub open_stateid: Stateid4,
    /// Sequence number for the lock owner.
    pub lock_seqid: Seqid4,
    /// Client ID and opaque identity of the lock owner.
    pub lock_owner: StateOwner4,
}

#[derive(Debug)]
/// Identifies an existing lock stateid and the next lock-owner sequence number.
pub struct ExistLockOwner4 {
    /// Stateid previously established by the lock owner.
    pub lock_stateid: Stateid4,
    /// Sequence number for the lock owner.
    pub lock_seqid: Seqid4,
}

#[derive(Debug)]
/// State information supplied by a new or existing lock owner.
pub enum Locker4 {
    /// Establish lock state using an existing open.
    NewLockOwner(OpenToLockOwner4),
    /// Use the previously established lock stateid.
    ExistingLockOwner(ExistLockOwner4),
}

#[derive(Debug)]
/// Arguments for acquiring a byte-range lock.
pub struct LockArgs4 {
    /// Read or write lock type and blocking preference.
    pub locktype: NfsLockType4,
    /// Whether this request reclaims lock state after restart.
    pub reclaim: bool,
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Length of the byte range. The all-ones value extends to end of file.
    pub length: Length4,
    /// Identifies the new or existing lock owner.
    pub locker: Locker4,
}

#[derive(Debug)]
/// Arguments for testing a byte range for lock conflicts.
pub struct LocktArgs4 {
    /// Read or write lock type and blocking preference.
    pub locktype: NfsLockType4,
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Length of the byte range. The all-ones value extends to end of file.
    pub length: Length4,
    /// Lock owner on whose behalf the conflict check runs.
    pub owner: StateOwner4,
}

#[derive(Debug)]
/// Arguments for unlocking a byte range.
pub struct LockuArgs4 {
    /// Read or write lock type and blocking preference.
    pub locktype: NfsLockType4,
    /// Sequence number for this state-owner operation.
    pub seqid: Seqid4,
    /// Stateid previously established by the lock owner.
    pub lock_stateid: Stateid4,
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Length of the byte range. The all-ones value extends to end of file.
    pub length: Length4,
}

#[derive(Debug, Clone)]
/// Description of the conflicting lock returned when a requested lock is denied.
pub struct LockDenied4 {
    /// Starting byte offset in the file.
    pub offset: Offset4,
    /// Length of the byte range. The all-ones value extends to end of file.
    pub length: Length4,
    /// Type of the conflicting lock.
    pub locktype: NfsLockType4,
    /// Owner holding the conflicting lock.
    pub owner: StateOwner4,
}

#[derive(Debug)]
/// Arguments for opening the named-attribute directory of the current object.
pub struct OpenAttrArgs4 {
    /// Whether the server may create the named-attribute directory if needed.
    pub createdir: bool,
}

#[derive(Debug, Clone)]
/// Access-control entry with a principal, permissions, and inheritance flags.
pub struct NfsAce4 {
    /// Whether the entry allows, denies, audits, or alarms for the listed accesses.
    pub ace_type: u32,
    /// Inheritance and interpretation flags for the entry.
    pub ace_flags: u32,
    /// Permissions covered by the entry.
    pub access_mask: u32,
    /// Principal to which the entry applies.
    pub who: String,
}

impl XdrEncode for NfsAce4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.ace_type.encode(dst);
        self.ace_flags.encode(dst);
        self.access_mask.encode(dst);
        self.who.encode(dst);
    }
}

#[derive(Debug, Clone)]
/// Block-based write delegation space limit.
pub struct NfsModifiedLimit4 {
    /// Maximum number of modified blocks.
    pub num_blocks: u32,
    /// Size of each block in bytes.
    pub bytes_per_block: u32,
}

#[derive(Debug, Clone)]
/// Upper bound on modifications under a write delegation.
pub enum NfsSpaceLimit4 {
    /// Limit expressed as a file size in bytes.
    Size(u64),
    /// Limit expressed as a number and size of blocks.
    Blocks(NfsModifiedLimit4),
}

impl XdrEncode for NfsSpaceLimit4 {
    fn encode(&self, dst: &mut BytesMut) {
        match self {
            NfsSpaceLimit4::Size(filesize) => {
                1u32.encode(dst);
                filesize.encode(dst);
            }
            NfsSpaceLimit4::Blocks(limit) => {
                2u32.encode(dst);
                limit.num_blocks.encode(dst);
                limit.bytes_per_block.encode(dst);
            }
        }
    }
}

#[derive(Debug, Clone)]
/// Read delegation returned by OPEN.
pub struct OpenReadDelegation4 {
    /// Stateid for the granted read delegation.
    pub stateid: Stateid4,
    /// Whether the client should return the delegation promptly.
    pub recall: bool,
    /// Access-control entry supplied with the delegation.
    pub permissions: NfsAce4,
}

#[derive(Debug, Clone)]
/// Write delegation returned by OPEN.
pub struct OpenWriteDelegation4 {
    /// Stateid for the granted write delegation.
    pub stateid: Stateid4,
    /// Whether the client should return the delegation promptly.
    pub recall: bool,
    /// Amount of data the client can modify under the delegation.
    pub space_limit: NfsSpaceLimit4,
    /// Access-control entry supplied with the delegation.
    pub permissions: NfsAce4,
}

#[derive(Debug, Clone)]
/// Extended explanation of why OPEN returned no delegation.
pub enum OpenNoneDelegation4 {
    /// Conflicting access prevented the grant.
    Contention {
        /// Whether the server will send a delegation when contention clears.
        server_will_push_deleg: bool,
    },
    /// The server lacks the resources needed to grant a delegation.
    Resource {
        /// Whether the server will notify the client when resources become available.
        server_will_signal_avail: bool,
    },
    /// A reason that carries no additional callback information.
    Other(WhyNoDelegation4),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Controls whether SETXATTR may create or replace an attribute.
pub enum SetxattrOption4 {
    /// Create if absent or replace if present.
    Either,
    /// Create only if the attribute is absent.
    Create,
    /// Replace only if the attribute is present.
    Replace,
}

#[derive(Debug)]
/// Arguments for reading an RFC 8276 extended attribute.
pub struct GetxattrArgs4 {
    /// Extended attribute to read.
    pub name: String,
}

#[derive(Debug)]
/// Arguments for creating or replacing an RFC 8276 extended attribute.
pub struct SetxattrArgs4 {
    /// Create or replace policy for the request.
    pub option: SetxattrOption4,
    /// Name of the extended attribute to set.
    pub key: String,
    /// Opaque bytes of the extended attribute value.
    pub value: bytes::Bytes,
}

#[derive(Debug)]
/// Arguments for listing RFC 8276 extended attribute names.
pub struct ListxattrsArgs4 {
    /// Opaque continuation token. Zero requests the first page.
    pub cookie: u64,
    /// Maximum encoded listing size requested by the client, in bytes.
    pub maxcount: u32,
}

#[derive(Debug)]
/// One page of extended attribute names and its continuation state.
pub struct ListxattrsResOk4 {
    /// Opaque cookie to supply in the next LISTXATTRS request.
    pub cookie: u64,
    /// Extended attribute names included in this page.
    pub names: Vec<String>,
    /// Whether this is the final page.
    pub eof: bool,
}

#[derive(Debug)]
/// Arguments for removing an RFC 8276 extended attribute.
pub struct RemovexattrArgs4 {
    /// Extended attribute to remove.
    pub name: String,
}
