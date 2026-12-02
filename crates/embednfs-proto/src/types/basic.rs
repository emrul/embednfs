use bytes::{Buf, Bytes, BytesMut};

use crate::xdr::*;

/// Byte offset relative to the start of a file.
pub type Offset4 = u64;
/// A 32-bit NFS count, often measured in bytes.
pub type Count4 = u32;
/// A 64-bit NFS length, measured in bytes for file ranges.
pub type Length4 = u64;
/// Server-supplied change identifier for cache validation.
pub type Changeid4 = u64;
/// Server-assigned client identifier.
pub type Clientid4 = u64;
/// Sequence number for state-owner operations.
pub type Seqid4 = u32;
/// Sequence number for a session slot.
pub type Sequenceid4 = u32;
/// Index into a session's slot table.
pub type Slotid4 = u32;
/// Opaque 16-byte identifier assigned to a session by the server.
pub type Sessionid4 = [u8; 16];
/// Opaque 16-byte device identifier used by parallel NFS.
pub type Deviceid4 = [u8; 16];
/// Opaque eight-byte value used to detect a change of context.
pub type Verifier4 = [u8; 8];

/// NFS file handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NfsFh4(pub Bytes);

impl XdrEncode for NfsFh4 {
    fn encode(&self, dst: &mut BytesMut) {
        encode_opaque(dst, &self.0);
    }
}

impl XdrDecode for NfsFh4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let data = decode_opaque_max(src, 128)?;
        Ok(NfsFh4(data))
    }
}

/// NFS status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NfsStat4 {
    /// The operation succeeded.
    Ok = 0,
    /// The caller lacks the privilege required for the operation.
    Perm = 1,
    /// The named entry does not exist.
    Noent = 2,
    /// An input/output error occurred.
    Io = 5,
    /// The requested device or address does not exist.
    Nxio = 6,
    /// The caller lacks access to the object.
    Access = 13,
    /// An entry with the requested name already exists.
    Exist = 17,
    /// The operation crosses filesystem boundaries.
    Xdev = 18,
    /// The object required to be a directory has another type.
    Notdir = 20,
    /// An operation requiring a non-directory object received a directory.
    Isdir = 21,
    /// An argument is invalid for the operation.
    Inval = 22,
    /// The operation would exceed the maximum file size.
    Fbig = 27,
    /// The server lacks space for the requested operation.
    Nospc = 28,
    /// The filesystem is read-only.
    Rofs = 30,
    /// The requested operation would exceed the hard-link limit.
    Mlink = 31,
    /// A name exceeds the allowable length.
    Nametoolong = 63,
    /// The directory still contains entries.
    Notempty = 66,
    /// The operation would exceed a storage quota.
    Dquot = 69,
    /// The filehandle no longer identifies a valid object.
    Stale = 70,
    /// The filehandle is malformed.
    Badhandle = 10001,
    /// The supplied directory continuation cookie is invalid.
    BadCookie = 10003,
    /// The server does not support the operation or feature.
    Notsupp = 10004,
    /// The supplied request or reply size limit is too small.
    Toosmall = 10005,
    /// The server encountered an unexpected internal failure.
    Serverfault = 10006,
    /// The object type is invalid for the operation.
    Badtype = 10007,
    /// The server cannot complete the operation yet. The requester should retry.
    Delay = 10008,
    /// The supplied attribute values equal those on the server.
    Same = 10009,
    /// The requested byte-range lock conflicts with another lock.
    Denied = 10010,
    /// The state identified by the request expired.
    Expired = 10011,
    /// An existing lock prevents the requested I/O.
    Locked = 10012,
    /// The server is in its grace period and is restricting new operations.
    Grace = 10013,
    /// A volatile filehandle has expired.
    Fhexpired = 10014,
    /// The requested share reservation conflicts with an existing reservation.
    ShareDenied = 10015,
    /// The current RPC security flavor does not satisfy the object's policy.
    WrongSec = 10016,
    /// A conflicting client identity is already registered.
    ClidInuse = 10017,
    /// The server exhausted resources processing an NFSv4.0 COMPOUND.
    Resource = 10018,
    /// The filesystem has moved or is represented by a referral.
    Moved = 10019,
    /// The operation requires a current filehandle.
    Nofilehandle = 10020,
    /// The server does not support the requested NFS minor version.
    MinorVersMismatch = 10021,
    /// The supplied client ID is no longer valid.
    StaleClientid = 10022,
    /// The supplied stateid originated before the server's current incarnation.
    StaleStateid = 10023,
    /// The stateid's sequence number is older than the server's current value.
    OldStateid = 10024,
    /// The stateid is invalid for this request.
    BadStateid = 10025,
    /// The state-owner sequence number is invalid.
    BadSeqid = 10026,
    /// The supplied values do not match the server's values.
    NotSame = 10027,
    /// The lock range cannot be processed as requested.
    LockRange = 10028,
    /// A symbolic link appeared where the operation requires another object type.
    Symlink = 10029,
    /// There is no saved filehandle to restore.
    Restorefh = 10030,
    /// The client's lease state moved with a migrated filesystem.
    LeaseMoved = 10031,
    /// A requested attribute is unsupported for the operation.
    AttrNotsupp = 10032,
    /// The server is not accepting reclaim operations.
    NoGrace = 10033,
    /// The client is not entitled to reclaim the requested state.
    ReclaimBad = 10034,
    /// A reclaim conflicts with already established state.
    ReclaimConflict = 10035,
    /// The operation arguments could not be decoded as XDR.
    BadXdr = 10036,
    /// The state still has locks or other active state attached.
    LocksHeld = 10037,
    /// The file's open mode does not allow the requested operation.
    Openmode = 10038,
    /// An owner value could not be interpreted or mapped.
    BadOwner = 10039,
    /// A name or another UTF-8 field contains a prohibited character.
    Badchar = 10040,
    /// The server cannot use the supplied name in this context.
    Badname = 10041,
    /// The requested byte range is invalid.
    BadRange = 10042,
    /// The server cannot provide the requested locking semantics.
    LockNotsupp = 10043,
    /// The operation number is invalid for this protocol version.
    OpIllegal = 10044,
    /// Waiting for the requested lock would deadlock.
    Deadlock = 10045,
    /// State associated with an open file prevents the operation.
    FileOpen = 10046,
    /// An administrator revoked the state.
    AdminRevoked = 10047,
    /// The server has no working callback path to the client.
    CbPathDown = 10048,
    /// The layout I/O mode is invalid.
    BadIomode = 10049,
    /// The layout is invalid for the request.
    BadLayout = 10050,
    /// The session digest supplied with the request is invalid.
    BadSessionDigest = 10051,
    /// The specified session does not exist.
    BadSession = 10052,
    /// The slot ID is outside the valid range for the session.
    BadSlot = 10053,
    /// The requested reclaim-complete scope was already completed.
    CompleteAlready = 10054,
    /// The connection is not bound to the session for the required channel.
    ConnNotBoundToSession = 10055,
    /// A delegation request is already outstanding.
    DelegAlreadyWanted = 10056,
    /// The session has backchannel activity that prevents destruction.
    BackChanBusy = 10057,
    /// A layout is temporarily unavailable.
    LayoutTrylater = 10058,
    /// The server cannot supply a layout for the requested I/O.
    LayoutUnavailable = 10059,
    /// The supplied range or parameters do not match a held layout.
    NomatchingLayout = 10060,
    /// The request conflicts with an outstanding recall.
    RecallConflict = 10061,
    /// The requested layout type is unknown to the server.
    UnknownLayouttype = 10062,
    /// The request sequence ID is out of order for the slot.
    SeqMisordered = 10063,
    /// SEQUENCE appeared after the first operation in the COMPOUND.
    SequencePos = 10064,
    /// The request exceeds the negotiated maximum request size.
    ReqTooBig = 10065,
    /// The reply would exceed the negotiated maximum response size.
    RepTooBig = 10066,
    /// The requested cached reply would exceed the negotiated cache entry size.
    RepTooBigToCache = 10067,
    /// The request is a retry and its original reply was not cached.
    RetryUncachedRep = 10068,
    /// The server cannot safely guarantee replay semantics for this COMPOUND.
    UnsafeCompound = 10069,
    /// The COMPOUND exceeds the negotiated operation count.
    TooManyOps = 10070,
    /// The operation requires a session.
    OpNotInSession = 10071,
    /// The server supports none of the proposed hash algorithms.
    HashAlgUnsupp = 10072,
    /// The client ID still has state that prevents its destruction.
    ClientidBusy = 10074,
    /// The I/O range includes a hole in the relevant layout or data placement.
    PnfsIoHole = 10075,
    /// A retry used the same slot and sequence ID with different arguments or credentials.
    SeqFalseRetry = 10076,
    /// The supplied highest slot ID is inconsistent with the session.
    BadHighSlot = 10077,
    /// The session is no longer usable for new requests.
    DeadSession = 10078,
    /// The server supports none of the proposed encryption algorithms.
    EncrAlgUnsupp = 10079,
    /// The client lacks a layout for the requested I/O.
    PnfsNoLayout = 10080,
    /// The operation must appear alone in the COMPOUND.
    NotOnlyOp = 10081,
    /// The supplied credential is not authorized for the referenced state.
    WrongCred = 10082,
    /// The object is of an incorrect type for the requested operation.
    WrongType = 10083,
    /// A directory delegation cannot be granted.
    DirDelegUnavail = 10084,
    /// The client declined a delegation offered by callback.
    RejectDeleg = 10085,
    /// Outstanding layout return activity conflicts with the request.
    ReturnConflict = 10086,
    /// The server revoked the referenced delegation.
    DelegRevoked = 10087,
    /// The named extended attribute does not exist.
    NoXattr = 10095,
    /// The extended attribute value is too large.
    Xattr2Big = 10096,
}

impl NfsStat4 {
    /// Converts a wire status code to a known variant, or returns `None`.
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            0 => NfsStat4::Ok,
            1 => NfsStat4::Perm,
            2 => NfsStat4::Noent,
            5 => NfsStat4::Io,
            6 => NfsStat4::Nxio,
            13 => NfsStat4::Access,
            17 => NfsStat4::Exist,
            18 => NfsStat4::Xdev,
            20 => NfsStat4::Notdir,
            21 => NfsStat4::Isdir,
            22 => NfsStat4::Inval,
            27 => NfsStat4::Fbig,
            28 => NfsStat4::Nospc,
            30 => NfsStat4::Rofs,
            31 => NfsStat4::Mlink,
            63 => NfsStat4::Nametoolong,
            66 => NfsStat4::Notempty,
            69 => NfsStat4::Dquot,
            70 => NfsStat4::Stale,
            10001 => NfsStat4::Badhandle,
            10003 => NfsStat4::BadCookie,
            10004 => NfsStat4::Notsupp,
            10005 => NfsStat4::Toosmall,
            10006 => NfsStat4::Serverfault,
            10007 => NfsStat4::Badtype,
            10008 => NfsStat4::Delay,
            10009 => NfsStat4::Same,
            10010 => NfsStat4::Denied,
            10011 => NfsStat4::Expired,
            10012 => NfsStat4::Locked,
            10013 => NfsStat4::Grace,
            10014 => NfsStat4::Fhexpired,
            10015 => NfsStat4::ShareDenied,
            10016 => NfsStat4::WrongSec,
            10017 => NfsStat4::ClidInuse,
            10018 => NfsStat4::Resource,
            10019 => NfsStat4::Moved,
            10020 => NfsStat4::Nofilehandle,
            10021 => NfsStat4::MinorVersMismatch,
            10022 => NfsStat4::StaleClientid,
            10023 => NfsStat4::StaleStateid,
            10024 => NfsStat4::OldStateid,
            10025 => NfsStat4::BadStateid,
            10026 => NfsStat4::BadSeqid,
            10027 => NfsStat4::NotSame,
            10028 => NfsStat4::LockRange,
            10029 => NfsStat4::Symlink,
            10030 => NfsStat4::Restorefh,
            10031 => NfsStat4::LeaseMoved,
            10032 => NfsStat4::AttrNotsupp,
            10033 => NfsStat4::NoGrace,
            10034 => NfsStat4::ReclaimBad,
            10035 => NfsStat4::ReclaimConflict,
            10036 => NfsStat4::BadXdr,
            10037 => NfsStat4::LocksHeld,
            10038 => NfsStat4::Openmode,
            10039 => NfsStat4::BadOwner,
            10040 => NfsStat4::Badchar,
            10041 => NfsStat4::Badname,
            10042 => NfsStat4::BadRange,
            10043 => NfsStat4::LockNotsupp,
            10044 => NfsStat4::OpIllegal,
            10045 => NfsStat4::Deadlock,
            10046 => NfsStat4::FileOpen,
            10047 => NfsStat4::AdminRevoked,
            10048 => NfsStat4::CbPathDown,
            10049 => NfsStat4::BadIomode,
            10050 => NfsStat4::BadLayout,
            10051 => NfsStat4::BadSessionDigest,
            10052 => NfsStat4::BadSession,
            10053 => NfsStat4::BadSlot,
            10054 => NfsStat4::CompleteAlready,
            10055 => NfsStat4::ConnNotBoundToSession,
            10056 => NfsStat4::DelegAlreadyWanted,
            10057 => NfsStat4::BackChanBusy,
            10058 => NfsStat4::LayoutTrylater,
            10059 => NfsStat4::LayoutUnavailable,
            10060 => NfsStat4::NomatchingLayout,
            10061 => NfsStat4::RecallConflict,
            10062 => NfsStat4::UnknownLayouttype,
            10063 => NfsStat4::SeqMisordered,
            10064 => NfsStat4::SequencePos,
            10065 => NfsStat4::ReqTooBig,
            10066 => NfsStat4::RepTooBig,
            10067 => NfsStat4::RepTooBigToCache,
            10068 => NfsStat4::RetryUncachedRep,
            10069 => NfsStat4::UnsafeCompound,
            10070 => NfsStat4::TooManyOps,
            10071 => NfsStat4::OpNotInSession,
            10072 => NfsStat4::HashAlgUnsupp,
            10074 => NfsStat4::ClientidBusy,
            10075 => NfsStat4::PnfsIoHole,
            10076 => NfsStat4::SeqFalseRetry,
            10077 => NfsStat4::BadHighSlot,
            10078 => NfsStat4::DeadSession,
            10079 => NfsStat4::EncrAlgUnsupp,
            10080 => NfsStat4::PnfsNoLayout,
            10081 => NfsStat4::NotOnlyOp,
            10082 => NfsStat4::WrongCred,
            10083 => NfsStat4::WrongType,
            10084 => NfsStat4::DirDelegUnavail,
            10085 => NfsStat4::RejectDeleg,
            10086 => NfsStat4::ReturnConflict,
            10087 => NfsStat4::DelegRevoked,
            10095 => NfsStat4::NoXattr,
            10096 => NfsStat4::Xattr2Big,
            _ => return None,
        })
    }
}

impl XdrEncode for NfsStat4 {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

impl XdrDecode for NfsStat4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let value = u32::decode(src)?;
        NfsStat4::from_u32(value).ok_or(XdrError::InvalidEnum(value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// File type as used by the NFS type attribute.
pub enum NfsFtype4 {
    /// Regular file.
    Reg = 1,
    /// Directory.
    Dir = 2,
    /// Block device.
    Blk = 3,
    /// Character device.
    Chr = 4,
    /// Symbolic link.
    Lnk = 5,
    /// Socket.
    Sock = 6,
    /// Named pipe.
    Fifo = 7,
    /// Directory containing an object's named attributes.
    AttrDir = 8,
    /// File representing one named attribute.
    NamedAttr = 9,
}

impl XdrEncode for NfsFtype4 {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

impl XdrDecode for NfsFtype4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            1 => Ok(NfsFtype4::Reg),
            2 => Ok(NfsFtype4::Dir),
            3 => Ok(NfsFtype4::Blk),
            4 => Ok(NfsFtype4::Chr),
            5 => Ok(NfsFtype4::Lnk),
            6 => Ok(NfsFtype4::Sock),
            7 => Ok(NfsFtype4::Fifo),
            8 => Ok(NfsFtype4::AttrDir),
            9 => Ok(NfsFtype4::NamedAttr),
            v => Err(XdrError::InvalidEnum(v)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
/// NFS timestamp with nanosecond precision.
pub struct NfsTime4 {
    /// Whole seconds relative to the Unix epoch, including negative values.
    pub seconds: i64,
    /// Nanosecond offset within the second.
    pub nseconds: u32,
}

impl XdrEncode for NfsTime4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.seconds.encode(dst);
        self.nseconds.encode(dst);
    }
}

impl XdrDecode for NfsTime4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Ok(NfsTime4 {
            seconds: i64::decode(src)?,
            nseconds: u32::decode(src)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
/// Identifies server state such as an open, byte-range lock, delegation, or layout.
pub struct Stateid4 {
    /// Sequence number that distinguishes updates to this state.
    pub seqid: u32,
    /// Opaque part of the stateid assigned by the server.
    pub other: [u8; 12],
}

impl Stateid4 {
    /// Requests I/O without a previously acquired stateid, subject to normal state checks.
    pub const ANONYMOUS: Stateid4 = Stateid4 {
        seqid: 0,
        other: [0; 12],
    };
    /// Uses the stateid established by an earlier operation in the same COMPOUND.
    pub const CURRENT: Stateid4 = Stateid4 {
        seqid: 1,
        other: [0; 12],
    };
    /// Special stateid that can bypass locking checks for READ, subject to server policy.
    pub const BYPASS: Stateid4 = Stateid4 {
        seqid: 0xffffffff,
        other: [0xff; 12],
    };
}

impl XdrEncode for Stateid4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.seqid.encode(dst);
        dst.extend_from_slice(&self.other);
    }
}

impl XdrDecode for Stateid4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let seqid = u32::decode(src)?;
        let other_data = decode_fixed_opaque(src, 12)?;
        let mut other = [0u8; 12];
        other.copy_from_slice(&other_data);
        Ok(Stateid4 { seqid, other })
    }
}

/// Bitmap4 - variable length bitmap for file attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bitmap4(pub Vec<u32>);

impl Bitmap4 {
    /// Returns an empty bitmap.
    pub fn new() -> Self {
        Bitmap4(vec![])
    }

    /// Tests the numbered bit. Missing words are treated as zero.
    pub fn is_set(&self, bit: u32) -> bool {
        let word = (bit / 32) as usize;
        let mask = 1u32 << (bit % 32);
        self.0.get(word).is_some_and(|w| w & mask != 0)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "the loop below grows the bitmap through the requested word"
    )]
    /// Sets the numbered bit, growing the bitmap when needed.
    pub fn set(&mut self, bit: u32) {
        let word = (bit / 32) as usize;
        let mask = 1u32 << (bit % 32);
        while self.0.len() <= word {
            self.0.push(0);
        }
        self.0[word] |= mask;
    }
}

impl XdrEncode for Bitmap4 {
    fn encode(&self, dst: &mut BytesMut) {
        let trimmed_len = self
            .0
            .iter()
            .rposition(|word| *word != 0)
            .map_or(0, |idx| idx + 1);
        (trimmed_len as u32).encode(dst);
        for w in self.0.iter().take(trimmed_len) {
            w.encode(dst);
        }
    }
}

impl XdrDecode for Bitmap4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let count = u32::decode(src)? as usize;
        let bytes_needed = count
            .checked_mul(std::mem::size_of::<u32>())
            .ok_or(XdrError::Overflow)?;
        if src.remaining() < bytes_needed {
            return Err(XdrError::Underflow);
        }
        let mut words = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            words.push(u32::decode(src)?);
        }
        Ok(Bitmap4(words))
    }
}

#[derive(Debug, Clone, Copy, Default)]
/// Pair of values that identifies a filesystem on the server.
pub struct Fsid4 {
    /// Major component of the filesystem identifier.
    pub major: u64,
    /// Minor component of the filesystem identifier.
    pub minor: u64,
}

impl XdrEncode for Fsid4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.major.encode(dst);
        self.minor.encode(dst);
    }
}

impl XdrDecode for Fsid4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Ok(Fsid4 {
            major: u64::decode(src)?,
            minor: u64::decode(src)?,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
/// Device numbers for a block or character device.
pub struct Specdata4 {
    /// Major device number.
    pub specdata1: u32,
    /// Minor device number.
    pub specdata2: u32,
}

impl XdrEncode for Specdata4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.specdata1.encode(dst);
        self.specdata2.encode(dst);
    }
}

/// Fattr4 - file attributes with bitmap + opaque value.
#[derive(Debug, Clone)]
pub struct Fattr4 {
    /// Bitmap identifying the attributes present in the value payload.
    pub attrmask: Bitmap4,
    /// Concatenated XDR values in increasing attribute-bit order.
    pub attr_vals: Bytes,
}

impl XdrEncode for Fattr4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.attrmask.encode(dst);
        encode_opaque(dst, &self.attr_vals);
    }
}

impl XdrDecode for Fattr4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Ok(Fattr4 {
            attrmask: Bitmap4::decode(src)?,
            attr_vals: decode_opaque(src)?,
        })
    }
}

#[derive(Debug, Clone)]
/// Change identifiers observed across an operation that can modify an object.
pub struct ChangeInfo4 {
    /// Whether the server obtained the two change identifiers atomically with the operation.
    pub atomic: bool,
    /// Change identifier before the operation.
    pub before: Changeid4,
    /// Change identifier after the operation.
    pub after: Changeid4,
}

impl XdrEncode for ChangeInfo4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.atomic.encode(dst);
        self.before.encode(dst);
        self.after.encode(dst);
    }
}
