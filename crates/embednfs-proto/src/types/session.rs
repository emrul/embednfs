use bytes::{Bytes, BytesMut};

use crate::rpc::AuthSysParams;
use crate::xdr::*;

use super::basic::*;

/// Channel attributes for CREATE_SESSION.
#[derive(Debug, Clone)]
pub struct ChannelAttrs4 {
    /// Requested RPC-over-RDMA header padding boundary in bytes.
    pub headerpadsize: Count4,
    /// Maximum encoded request size in bytes, including RPC headers.
    pub maxrequestsize: Count4,
    /// Maximum encoded response size in bytes, including RPC headers.
    pub maxresponsesize: Count4,
    /// Maximum encoded response size eligible for replay caching.
    pub maxresponsesize_cached: Count4,
    /// Maximum operations in one COMPOUND, including SEQUENCE.
    pub maxoperations: Count4,
    /// Maximum concurrent requests, which determines the slot count.
    pub maxrequests: Count4,
    /// Optional inbound RDMA read depth. The array contains at most one value.
    pub rdma_ird: Vec<u32>,
}

impl XdrEncode for ChannelAttrs4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.headerpadsize.encode(dst);
        self.maxrequestsize.encode(dst);
        self.maxresponsesize.encode(dst);
        self.maxresponsesize_cached.encode(dst);
        self.maxoperations.encode(dst);
        self.maxrequests.encode(dst);
        (self.rdma_ird.len() as u32).encode(dst);
        for v in &self.rdma_ird {
            v.encode(dst);
        }
    }
}

impl XdrDecode for ChannelAttrs4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Ok(ChannelAttrs4 {
            headerpadsize: u32::decode(src)?,
            maxrequestsize: u32::decode(src)?,
            maxresponsesize: u32::decode(src)?,
            maxresponsesize_cached: u32::decode(src)?,
            maxoperations: u32::decode(src)?,
            maxrequests: u32::decode(src)?,
            rdma_ird: decode_list(src)?,
        })
    }
}

impl Default for ChannelAttrs4 {
    fn default() -> Self {
        ChannelAttrs4 {
            headerpadsize: 0,
            maxrequestsize: 1_049_620,
            maxresponsesize: 1_049_620,
            maxresponsesize_cached: 6144,
            maxoperations: 16,
            maxrequests: 64,
            rdma_ird: vec![],
        }
    }
}

/// Callback security parameters.
#[derive(Debug, Clone)]
pub enum CallbackSecParms4 {
    /// The server may issue callbacks with AUTH_NONE.
    None,
    /// The server may issue callbacks with the supplied AUTH_SYS identity.
    Sys(AuthSysParams),
    /// The server may use the supplied GSS context handles for callbacks.
    RpcSecGss(GssCbHandles4),
}

#[derive(Debug, Clone)]
/// RPCSEC_GSS context handles and service level for callbacks.
pub struct GssCbHandles4 {
    /// RPCSEC_GSS service level for callbacks.
    pub service: u32,
    /// Context handle supplied by the server.
    pub handle_from_server: GssHandle4,
    /// Context handle supplied by the client.
    pub handle_from_client: GssHandle4,
}

impl XdrDecode for CallbackSecParms4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let cb_secflavor = u32::decode(src)?;
        match cb_secflavor {
            0 => Ok(CallbackSecParms4::None),
            1 => Ok(CallbackSecParms4::Sys(AuthSysParams::decode(src)?)),
            6 => Ok(CallbackSecParms4::RpcSecGss(GssCbHandles4 {
                service: u32::decode(src)?,
                handle_from_server: decode_opaque(src)?,
                handle_from_client: decode_opaque(src)?,
            })),
            _ => Err(XdrError::InvalidEnum(cb_secflavor)),
        }
    }
}

/// Opaque handle for an RPCSEC_GSS context.
pub type GssHandle4 = Bytes;
/// Encoded object identifier naming a security algorithm.
pub type SecOid4 = Bytes;

#[derive(Debug, Clone)]
/// Stable client owner identifier paired with a per-incarnation verifier.
pub struct ClientOwner4 {
    /// Client incarnation verifier, changed after a restart.
    pub verifier: Verifier4,
    /// Opaque client identity that is stable across restarts.
    pub ownerid: Bytes,
}

impl XdrDecode for ClientOwner4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        let vdata = decode_fixed_opaque(src, 8)?;
        let mut verifier = [0u8; 8];
        verifier.copy_from_slice(&vdata);
        let ownerid = decode_opaque_max(src, 1024)?;
        Ok(ClientOwner4 { verifier, ownerid })
    }
}

#[derive(Debug)]
/// State-protection mechanism requested by the client on EXCHANGE_ID.
pub enum StateProtect4A {
    /// The client does not request additional state protection.
    None,
    /// The client requests protection using a machine credential.
    MachCred {
        /// Operation masks for this state-protection mechanism.
        ops: StateProtectOps4,
    },
    /// The client requests Secret State Verifier protection.
    Ssv {
        /// Client proposals for the Secret State Verifier mechanism.
        parms: SsvSpParms4,
    },
}

#[derive(Debug)]
/// Operation masks for state protection on an NFSv4.1 client ID.
pub struct StateProtectOps4 {
    /// Operations that must use the negotiated protection.
    pub enforce: Bitmap4,
    /// Operations that may use the negotiated protection.
    pub allow: Bitmap4,
}

impl XdrEncode for StateProtectOps4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.enforce.encode(dst);
        self.allow.encode(dst);
    }
}

#[derive(Debug)]
/// Client's proposal for Secret State Verifier protection.
pub struct SsvSpParms4 {
    /// Operation masks for this state-protection mechanism.
    pub ops: StateProtectOps4,
    /// Supported hash algorithms in the client's preference order.
    pub hash_algs: Vec<SecOid4>,
    /// Supported encryption algorithms in the client's preference order.
    pub encr_algs: Vec<SecOid4>,
    /// Sequence window for Secret State Verifier operations.
    pub window: u32,
    /// Requested number of RPCSEC_GSS context handles.
    pub num_gss_handles: u32,
}

#[derive(Debug)]
/// Server's selected Secret State Verifier protection parameters.
pub struct SsvProtInfo4 {
    /// Operation masks for this state-protection mechanism.
    pub ops: StateProtectOps4,
    /// Index of the selected hash algorithm in the client's proposal.
    pub hash_alg: u32,
    /// Index of the selected encryption algorithm in the client's proposal.
    pub encr_alg: u32,
    /// Length of the selected Secret State Verifier in bytes.
    pub ssv_len: u32,
    /// Sequence window for Secret State Verifier operations.
    pub window: u32,
    /// RPCSEC_GSS context handles supplied by the server.
    pub handles: Vec<GssHandle4>,
}

#[derive(Debug, Clone)]
/// Optional implementation identification data exchanged by peers.
pub struct NfsImplId4 {
    /// Domain of the implementation's owner or publisher.
    pub domain: String,
    /// Implementation name.
    pub name: String,
    /// Implementation date or build timestamp.
    pub date: NfsTime4,
}

impl XdrEncode for NfsImplId4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.domain.encode(dst);
        self.name.encode(dst);
        self.date.encode(dst);
    }
}

impl XdrDecode for NfsImplId4 {
    fn decode(src: &mut Bytes) -> XdrResult<Self> {
        Ok(NfsImplId4 {
            domain: String::decode(src)?,
            name: String::decode(src)?,
            date: NfsTime4::decode(src)?,
        })
    }
}

#[derive(Debug)]
/// Arguments for establishing or looking up an NFSv4.1 client ID.
pub struct ExchangeIdArgs4 {
    /// Client identity and incarnation verifier.
    pub clientowner: ClientOwner4,
    /// Operation-specific capability and behavior flags.
    pub flags: u32,
    /// State-protection mechanism for this client ID.
    pub state_protect: StateProtect4A,
    /// Optional identification of the client software.
    pub client_impl_id: Vec<NfsImplId4>,
}

#[derive(Debug)]
/// Arguments for establishing a session and negotiating its channel limits.
pub struct CreateSessionArgs4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
    /// Client ID sequence number supplied by EXCHANGE_ID or CREATE_SESSION.
    pub sequence: Sequenceid4,
    /// Operation-specific capability and behavior flags.
    pub flags: u32,
    /// Limits for client-to-server procedure calls.
    pub fore_chan_attrs: ChannelAttrs4,
    /// Limits for server-to-client callback calls.
    pub back_chan_attrs: ChannelAttrs4,
    /// ONC RPC program number for callbacks.
    pub cb_program: u32,
    /// Security flavors and parameters offered for callbacks.
    pub sec_parms: Vec<CallbackSecParms4>,
}

#[derive(Debug)]
/// Arguments for destroying an existing session.
pub struct DestroySessionArgs4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
}

#[derive(Debug)]
/// Arguments for selecting a forechannel slot and sequence number.
pub struct SequenceArgs4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
    /// Sequence number used for this request or returned by the operation.
    pub sequenceid: Sequenceid4,
    /// Index of the slot used by this request.
    pub slotid: Slotid4,
    /// Highest forechannel slot the client is currently using.
    pub highest_slotid: Slotid4,
    /// Whether the server must cache the complete COMPOUND reply.
    pub cachethis: bool,
}

#[derive(Debug)]
/// Arguments for indicating the client has finished reclaiming state.
pub struct ReclaimCompleteArgs4 {
    /// Whether reclaim is complete only for the current filehandle's filesystem.
    pub one_fs: bool,
}

#[derive(Debug)]
/// Arguments for releasing a client ID.
pub struct DestroyClientidArgs4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
}

#[derive(Debug)]
/// Arguments for binding an existing transport connection to a session.
pub struct BindConnToSessionArgs4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
    /// Client's requested channel direction or allowed directions.
    pub dir: u32,
    /// Whether to use this connection in RPC-over-RDMA mode.
    pub use_conn_in_rdma_mode: bool,
}

#[derive(Debug)]
/// Arguments for releasing a stateid.
pub struct FreeStateidArgs4 {
    /// Stateid targeted by the operation.
    pub stateid: Stateid4,
}

#[derive(Debug)]
/// Arguments for checking whether stateids are still valid.
pub struct TestStateidArgs4 {
    /// Stateids to check, in the order in which results should be returned.
    pub stateids: Vec<Stateid4>,
}

#[derive(Debug)]
/// Arguments for returning an existing delegation.
pub struct DelegReturnArgs4 {
    /// Stateid targeted by the operation.
    pub stateid: Stateid4,
}

#[derive(Debug)]
/// State-protection mechanism selected by the server on EXCHANGE_ID.
pub enum StateProtect4R {
    /// The server selected no additional state protection.
    None,
    /// The server selected machine-credential protection and these operation masks.
    MachCred {
        /// Operation masks for this state-protection mechanism.
        ops: StateProtectOps4,
    },
    /// The server selected Secret State Verifier protection.
    Ssv {
        /// Server's selected Secret State Verifier parameters.
        info: SsvProtInfo4,
    },
}

impl XdrEncode for StateProtect4R {
    fn encode(&self, dst: &mut BytesMut) {
        match self {
            StateProtect4R::None => 0u32.encode(dst),
            StateProtect4R::MachCred { ops } => {
                1u32.encode(dst);
                ops.encode(dst);
            }
            StateProtect4R::Ssv { info } => {
                2u32.encode(dst);
                info.ops.encode(dst);
                info.hash_alg.encode(dst);
                info.encr_alg.encode(dst);
                info.ssv_len.encode(dst);
                info.window.encode(dst);
                info.handles.encode(dst);
            }
        }
    }
}

#[derive(Debug, Clone)]
/// Server owner identity used to compare server instances.
pub struct ServerOwner4 {
    /// Numeric component used to distinguish server instances with the same major ID.
    pub minor_id: u64,
    /// Opaque identity of the server owner.
    pub major_id: Bytes,
}

impl XdrEncode for ServerOwner4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.minor_id.encode(dst);
        encode_opaque(dst, &self.major_id);
    }
}

#[derive(Debug)]
/// Successful EXCHANGE_ID result.
pub struct ExchangeIdRes4 {
    /// Server-assigned client identifier.
    pub clientid: Clientid4,
    /// Initial sequence number to use when creating a session.
    pub sequenceid: Sequenceid4,
    /// Operation-specific capability and behavior flags.
    pub flags: u32,
    /// State-protection mechanism for this client ID.
    pub state_protect: StateProtect4R,
    /// Identity of the server owner, including its major and minor IDs.
    pub server_owner: ServerOwner4,
    /// Opaque identity of the server's shared state scope.
    pub server_scope: Bytes,
    /// Optional identification of the server software.
    pub server_impl_id: Vec<NfsImplId4>,
}

#[derive(Debug)]
/// Successful CREATE_SESSION result with the chosen channel attributes.
pub struct CreateSessionRes4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
    /// Sequence number from the CREATE_SESSION request.
    pub sequenceid: Sequenceid4,
    /// Operation-specific capability and behavior flags.
    pub flags: u32,
    /// Limits for client-to-server procedure calls.
    pub fore_chan_attrs: ChannelAttrs4,
    /// Limits for server-to-client callback calls.
    pub back_chan_attrs: ChannelAttrs4,
}

#[derive(Debug, Clone, Copy)]
/// Successful forechannel SEQUENCE result.
pub struct SequenceRes4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
    /// Sequence number used for this request or returned by the operation.
    pub sequenceid: Sequenceid4,
    /// Index of the slot used by this request.
    pub slotid: Slotid4,
    /// Highest forechannel slot the server currently accepts.
    pub highest_slotid: Slotid4,
    /// Highest slot the server would like the client to use.
    pub target_highest_slotid: Slotid4,
    /// Session, lease, and callback status flags for the client.
    pub status_flags: u32,
}

#[derive(Debug)]
/// Successful connection binding result.
pub struct BindConnToSessionRes4 {
    /// Opaque identifier for the session.
    pub sessionid: Sessionid4,
    /// Channel direction or directions selected by the server.
    pub dir: u32,
    /// Whether to use this connection in RPC-over-RDMA mode.
    pub use_conn_in_rdma_mode: bool,
}

#[derive(Debug)]
/// Security flavor advertised for an NFS object or namespace.
pub struct SecinfoEntry4 {
    /// ONC RPC authentication flavor number.
    pub flavor: u32,
}

impl XdrEncode for SecinfoEntry4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.flavor.encode(dst);
    }
}
