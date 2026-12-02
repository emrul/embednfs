//! ONC RPC message types and codec helpers for RFC 5531.

use crate::xdr::*;
use bytes::{Bytes, BytesMut};

/// Version of the ONC RPC wire protocol defined by RFC 5531.
pub const RPC_VERSION: u32 = 2;
/// Registered ONC RPC program number for NFS.
pub const NFS_PROGRAM: u32 = 100003;
/// NFSv4 ONC RPC program version, shared by all NFSv4 minor versions.
pub const NFS_V4: u32 = 4;
/// Default transient program number used for NFS callbacks.
pub const NFS_CB_PROGRAM: u32 = 0x40000000;

/// RPC message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    /// Client request to invoke a procedure.
    Call = 0,
    /// Server response to a call.
    Reply = 1,
}

impl XdrEncode for MsgType {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

impl XdrDecode for MsgType {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            0 => Ok(MsgType::Call),
            1 => Ok(MsgType::Reply),
            v => Err(XdrError::InvalidEnum(v)),
        }
    }
}

/// RPC reply status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyStat {
    /// The RPC layer accepted the message. Procedure dispatch can still fail.
    Accepted = 0,
    /// The RPC layer rejected the message before procedure dispatch.
    Denied = 1,
}

impl XdrEncode for ReplyStat {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

impl XdrDecode for ReplyStat {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            0 => Ok(ReplyStat::Accepted),
            1 => Ok(ReplyStat::Denied),
            v => Err(XdrError::InvalidEnum(v)),
        }
    }
}

/// Accept status in an accepted reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptStat {
    /// The procedure returned a result.
    Success = 0,
    /// The program is unavailable at the receiver.
    ProgUnavail = 1,
    /// The receiver did not support the requested program version.
    ProgMismatch = 2,
    /// The program does not provide the requested procedure.
    ProcUnavail = 3,
    /// The procedure arguments could not be decoded.
    GarbageArgs = 4,
    /// A server-side error prevented execution of the procedure.
    SystemErr = 5,
}

impl XdrEncode for AcceptStat {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

impl XdrDecode for AcceptStat {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            0 => Ok(AcceptStat::Success),
            1 => Ok(AcceptStat::ProgUnavail),
            2 => Ok(AcceptStat::ProgMismatch),
            3 => Ok(AcceptStat::ProcUnavail),
            4 => Ok(AcceptStat::GarbageArgs),
            5 => Ok(AcceptStat::SystemErr),
            v => Err(XdrError::InvalidEnum(v)),
        }
    }
}

/// Authentication failure status for rejected replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStat {
    /// Authentication succeeded.
    Ok = 0,
    /// The credential is malformed.
    BadCred = 1,
    /// The receiver rejected the credential.
    RejectedCred = 2,
    /// The verifier is malformed.
    BadVerf = 3,
    /// The receiver rejected an otherwise well-formed verifier.
    RejectedVerf = 4,
    /// The authentication flavor is insufficient for the request.
    TooWeak = 5,
    /// The response verifier is invalid.
    InvalidResp = 6,
    /// Authentication failed for an unspecified reason.
    Failed = 7,
    /// Kerberos authentication failed.
    KerbGeneric = 8,
    /// The authentication credential expired.
    TimeExpire = 9,
    /// The Kerberos ticket file could not be used.
    TktFile = 10,
    /// The authentication data could not be decoded.
    Decode = 11,
    /// The authenticated network address does not match.
    NetAddr = 12,
    /// The RPCSEC_GSS credential could not be accepted.
    RpcsecGssCredProblem = 13,
    /// The RPCSEC_GSS context could not be used.
    RpcsecGssCtxProblem = 14,
}

impl XdrEncode for AuthStat {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

/// Auth flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFlavor {
    /// AUTH_NONE, with an empty credential body.
    None = 0,
    /// AUTH_SYS, carrying a numeric user ID and group IDs.
    Sys = 1,
    /// AUTH_SHORT, a short reference to credentials previously established by the server.
    Short = 2,
    /// AUTH_DH, based on Diffie-Hellman authentication.
    Dh = 3,
    /// RPCSEC_GSS, which uses a GSS-API security context.
    RpcSecGss = 6,
}

impl XdrDecode for AuthFlavor {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            0 => Ok(AuthFlavor::None),
            1 => Ok(AuthFlavor::Sys),
            2 => Ok(AuthFlavor::Short),
            3 => Ok(AuthFlavor::Dh),
            6 => Ok(AuthFlavor::RpcSecGss),
            v => Err(XdrError::InvalidEnum(v)),
        }
    }
}

impl XdrEncode for AuthFlavor {
    fn encode(&self, dst: &mut BytesMut) {
        (*self as u32).encode(dst);
    }
}

/// Opaque auth (credential or verifier).
#[derive(Debug, Clone)]
pub struct OpaqueAuth {
    /// Wire authentication flavor number.
    pub flavor: u32,
    /// Flavor-specific XDR credential or verifier, up to 400 bytes.
    pub body: Bytes,
}

impl XdrEncode for OpaqueAuth {
    fn encode(&self, dst: &mut BytesMut) {
        self.flavor.encode(dst);
        encode_opaque(dst, &self.body);
    }
}

impl XdrDecode for OpaqueAuth {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let flavor = u32::decode(src)?;
        let body = decode_opaque_max(src, 400)?;
        Ok(OpaqueAuth { flavor, body })
    }
}

impl OpaqueAuth {
    /// Constructs an AUTH_NONE credential or verifier with an empty body.
    pub fn null() -> Self {
        OpaqueAuth {
            flavor: 0,
            body: Bytes::new(),
        }
    }
}

/// AUTH_SYS credentials.
#[derive(Debug, Clone)]
pub struct AuthSysParams {
    /// Caller-generated identifier for these credentials.
    pub stamp: u32,
    /// Machine name supplied by the caller.
    pub machinename: String,
    /// Caller user ID.
    pub uid: u32,
    /// Caller primary group ID.
    pub gid: u32,
    /// Caller supplementary group IDs.
    pub gids: Vec<u32>,
}

impl XdrDecode for AuthSysParams {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let stamp = u32::decode(src)?;
        let machinename = decode_string_max(src, 255)?;
        let uid = u32::decode(src)?;
        let gid = u32::decode(src)?;
        let gids = decode_list_max(src, 16)?;
        Ok(AuthSysParams {
            stamp,
            machinename,
            uid,
            gid,
            gids,
        })
    }
}

impl XdrEncode for AuthSysParams {
    fn encode(&self, dst: &mut BytesMut) {
        self.stamp.encode(dst);
        self.machinename.encode(dst);
        self.uid.encode(dst);
        self.gid.encode(dst);
        (self.gids.len() as u32).encode(dst);
        for gid in &self.gids {
            gid.encode(dst);
        }
    }
}

/// RPC call header.
#[derive(Debug, Clone)]
pub struct RpcCallHeader {
    /// Transaction ID used to match the reply to its call.
    pub xid: u32,
    /// Version of the ONC RPC wire protocol.
    pub rpcvers: u32,
    /// Target RPC program number.
    pub prog: u32,
    /// Version of the target RPC program.
    pub vers: u32,
    /// Procedure within the target RPC program.
    pub proc_num: u32,
    /// Authentication credential supplied by the caller.
    pub cred: OpaqueAuth,
    /// Authentication verifier for this message.
    pub verf: OpaqueAuth,
}

impl XdrDecode for RpcCallHeader {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let xid = u32::decode(src)?;
        let msg_type = u32::decode(src)?;
        if msg_type != 0 {
            return Err(XdrError::InvalidEnum(msg_type));
        }
        let rpcvers = u32::decode(src)?;
        let prog = u32::decode(src)?;
        let vers = u32::decode(src)?;
        let proc_num = u32::decode(src)?;
        let cred = OpaqueAuth::decode(src)?;
        let verf = OpaqueAuth::decode(src)?;
        Ok(RpcCallHeader {
            xid,
            rpcvers,
            prog,
            vers,
            proc_num,
            cred,
            verf,
        })
    }
}

/// RPC reply header accepted by a remote peer.
#[derive(Debug, Clone)]
pub struct RpcAcceptedReply {
    /// Transaction ID used to match the reply to its call.
    pub xid: u32,
    /// Authentication verifier for this message.
    pub verf: OpaqueAuth,
    /// Outcome of dispatching the call at the RPC layer.
    pub accept_stat: AcceptStat,
}

impl XdrDecode for RpcAcceptedReply {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let xid = u32::decode(src)?;
        let msg_type = MsgType::decode(src)?;
        if msg_type != MsgType::Reply {
            return Err(XdrError::InvalidEnum(msg_type as u32));
        }
        let reply_stat = ReplyStat::decode(src)?;
        if reply_stat != ReplyStat::Accepted {
            return Err(XdrError::InvalidEnum(reply_stat as u32));
        }
        let verf = OpaqueAuth::decode(src)?;
        let accept_stat = AcceptStat::decode(src)?;
        Ok(RpcAcceptedReply {
            xid,
            verf,
            accept_stat,
        })
    }
}

/// Encode an RPC call header.
pub fn encode_rpc_call(
    dst: &mut BytesMut,
    xid: u32,
    prog: u32,
    vers: u32,
    proc_num: u32,
    cred: &OpaqueAuth,
    verf: &OpaqueAuth,
) {
    xid.encode(dst);
    MsgType::Call.encode(dst);
    RPC_VERSION.encode(dst);
    prog.encode(dst);
    vers.encode(dst);
    proc_num.encode(dst);
    cred.encode(dst);
    verf.encode(dst);
}

/// Encode a successful RPC reply header.
pub fn encode_rpc_reply_accepted(dst: &mut BytesMut, xid: u32) {
    encode_rpc_accepted_status(dst, xid, AcceptStat::Success);
}

/// Encode an accepted RPC reply with SYSTEM_ERR.
pub fn encode_rpc_reply_system_err(dst: &mut BytesMut, xid: u32) {
    encode_rpc_accepted_status(dst, xid, AcceptStat::SystemErr);
}

fn encode_rpc_accepted_status(dst: &mut BytesMut, xid: u32, status: AcceptStat) {
    xid.encode(dst);
    MsgType::Reply.encode(dst);
    ReplyStat::Accepted.encode(dst);
    // Verifier: AUTH_NONE
    OpaqueAuth::null().encode(dst);
    status.encode(dst);
}

/// Encode an RPC reply with PROG_MISMATCH.
pub fn encode_rpc_reply_prog_mismatch(dst: &mut BytesMut, xid: u32, low: u32, high: u32) {
    encode_rpc_accepted_status(dst, xid, AcceptStat::ProgMismatch);
    low.encode(dst);
    high.encode(dst);
}

/// Encode an RPC reply with PROC_UNAVAIL.
pub fn encode_rpc_reply_proc_unavail(dst: &mut BytesMut, xid: u32) {
    encode_rpc_accepted_status(dst, xid, AcceptStat::ProcUnavail);
}

/// Encode an RPC reply rejected due to authentication failure.
pub fn encode_rpc_reply_auth_error(dst: &mut BytesMut, xid: u32, auth: AuthStat) {
    xid.encode(dst);
    MsgType::Reply.encode(dst);
    ReplyStat::Denied.encode(dst);
    1u32.encode(dst);
    auth.encode(dst);
}
