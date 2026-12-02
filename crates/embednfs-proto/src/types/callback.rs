use bytes::{Bytes, BytesMut};

use crate::xdr::*;

use super::basic::*;
use super::constants::{OP_CB_RECALL, OP_CB_SEQUENCE};

/// Forechannel request that granted the delegation being recalled (RFC 8881 §2.10.6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferringCall {
    /// Session of the original grant.
    pub sessionid: Sessionid4,
    /// Forechannel slot that carried the grant.
    pub slotid: Slotid4,
    /// Sequence number on that slot.
    pub sequenceid: Sequenceid4,
}

/// Arguments for `CB_SEQUENCE`.
#[derive(Debug, Clone)]
pub struct CbSequenceArgs4 {
    /// Session used for the callback.
    pub sessionid: Sessionid4,
    /// Sequence number of this callback within the selected backchannel slot.
    pub sequenceid: Sequenceid4,
    /// Backchannel slot used by the callback.
    pub slotid: Slotid4,
    /// Highest backchannel slot in use.
    pub highest_slotid: Slotid4,
    /// Whether the client should cache the complete callback reply.
    pub cachethis: bool,
    /// Original grant for a callback that can race the forechannel reply.
    pub referring_call: Option<ReferringCall>,
}

impl XdrEncode for CbSequenceArgs4 {
    fn encode(&self, dst: &mut BytesMut) {
        dst.extend_from_slice(&self.sessionid);
        self.sequenceid.encode(dst);
        self.slotid.encode(dst);
        self.highest_slotid.encode(dst);
        self.cachethis.encode(dst);
        u32::from(self.referring_call.is_some()).encode(dst);
        if let Some(call) = self.referring_call {
            dst.extend_from_slice(&call.sessionid);
            1u32.encode(dst);
            call.sequenceid.encode(dst);
            call.slotid.encode(dst);
        }
    }
}

/// Successful result payload for `CB_SEQUENCE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbSequenceResOk4 {
    /// Session used for the callback.
    pub sessionid: Sessionid4,
    /// Sequence number of this callback within the selected backchannel slot.
    pub sequenceid: Sequenceid4,
    /// Backchannel slot used by the callback.
    pub slotid: Slotid4,
    /// Highest backchannel slot the client currently accepts.
    pub highest_slotid: Slotid4,
    /// Highest backchannel slot the client would prefer to make available.
    pub target_highest_slotid: Slotid4,
}

impl XdrDecode for CbSequenceResOk4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let sessionid = decode_fixed_opaque(src, 16)?;
        let mut session = [0u8; 16];
        session.copy_from_slice(&sessionid);
        Ok(Self {
            sessionid: session,
            sequenceid: Sequenceid4::decode(src)?,
            slotid: Slotid4::decode(src)?,
            highest_slotid: Slotid4::decode(src)?,
            target_highest_slotid: Slotid4::decode(src)?,
        })
    }
}

/// Arguments for `CB_RECALL`.
#[derive(Debug, Clone)]
pub struct CbRecallArgs4 {
    /// Delegation stateid to return to the server.
    pub stateid: Stateid4,
    /// Whether the server intends to truncate the object after recall.
    pub truncate: bool,
    /// Filehandle of the object whose delegation is being recalled.
    pub fh: NfsFh4,
}

impl XdrEncode for CbRecallArgs4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.stateid.encode(dst);
        self.truncate.encode(dst);
        self.fh.encode(dst);
    }
}

/// A callback operation sent by the server.
#[derive(Debug, Clone)]
pub enum NfsCbArgop4 {
    /// Starts a backchannel COMPOUND on a session slot.
    Sequence(CbSequenceArgs4),
    /// Requests the return of a delegation.
    Recall(CbRecallArgs4),
}

impl XdrEncode for NfsCbArgop4 {
    fn encode(&self, dst: &mut BytesMut) {
        match self {
            NfsCbArgop4::Sequence(args) => {
                OP_CB_SEQUENCE.encode(dst);
                args.encode(dst);
            }
            NfsCbArgop4::Recall(args) => {
                OP_CB_RECALL.encode(dst);
                args.encode(dst);
            }
        }
    }
}

/// A callback operation result returned by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NfsCbResop4 {
    /// Operation status followed by the slot result on success.
    Sequence(NfsStat4, Option<CbSequenceResOk4>),
    /// Status of the delegation recall request.
    Recall(NfsStat4),
}

impl XdrDecode for NfsCbResop4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        match u32::decode(src)? {
            OP_CB_SEQUENCE => {
                let status = NfsStat4::decode(src)?;
                let res = if status == NfsStat4::Ok {
                    Some(CbSequenceResOk4::decode(src)?)
                } else {
                    None
                };
                Ok(NfsCbResop4::Sequence(status, res))
            }
            OP_CB_RECALL => Ok(NfsCbResop4::Recall(NfsStat4::decode(src)?)),
            op => Err(XdrError::InvalidEnum(op)),
        }
    }
}

/// A `CB_COMPOUND` request.
#[derive(Debug, Clone)]
pub struct CbCompound4Args {
    /// Requester-supplied tag echoed in the callback reply.
    pub tag: String,
    /// NFS minor version for this callback.
    pub minorversion: u32,
    /// NFSv4.0 callback identifier. It is ignored in NFSv4.1.
    pub callback_ident: u32,
    /// Callback operations in execution order.
    pub argarray: Vec<NfsCbArgop4>,
}

impl XdrEncode for CbCompound4Args {
    fn encode(&self, dst: &mut BytesMut) {
        self.tag.encode(dst);
        self.minorversion.encode(dst);
        self.callback_ident.encode(dst);
        (self.argarray.len() as u32).encode(dst);
        for op in &self.argarray {
            op.encode(dst);
        }
    }
}

/// A `CB_COMPOUND` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbCompound4Res {
    /// Status of the final operation executed by the client.
    pub status: NfsStat4,
    /// Tag echoed from the callback request.
    pub tag: String,
    /// Results in request order, ending at the first failed operation.
    pub resarray: Vec<NfsCbResop4>,
}

impl XdrDecode for CbCompound4Res {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Self::decode_with_max_operations(src, usize::MAX)
    }
}

impl CbCompound4Res {
    /// Decodes a reply with no more results than the callback requested.
    ///
    /// Returns [`XdrError::Overflow`] when the result count exceeds the limit.
    pub fn decode_with_max_operations(src: &mut Bytes, max_operations: usize) -> XdrResult<Self> {
        let status = NfsStat4::decode(src)?;
        let tag = String::decode(src)?;
        let len = u32::decode(src)? as usize;
        if len > max_operations {
            return Err(XdrError::Overflow);
        }
        // Each result starts with an operation number and a status.
        if len > src.len() / 8 {
            return Err(XdrError::Underflow);
        }
        let mut resarray = Vec::new();
        for _ in 0..len {
            resarray.push(NfsCbResop4::decode(src)?);
        }
        Ok(Self {
            status,
            tag,
            resarray,
        })
    }
}
