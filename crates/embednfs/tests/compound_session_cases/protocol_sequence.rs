use super::*;

use embednfs::NfsServerIdentity;

/// Enforces the negotiated forechannel operation count and both reply size limits.
/// Origin: pynfs SEQ7, CSESS26, and CSESS27.
/// RFC: RFC 8881 §§2.10.6.4, 18.36.3.
#[tokio::test]
async fn negotiated_forechannel_limits() {
    let mut stream = connect(start_server().await).await;
    let exchange = encode_compound("", &[&encode_exchange_id()]);
    let mut reply = send_rpc(&mut stream, 1, 1, &exchange).await;
    parse_rpc_reply(&mut reply);
    assert_eq!(parse_compound_header(&mut reply).0, NfsStat4::Ok as u32);
    assert_eq!(parse_op_header(&mut reply), (OP_EXCHANGE_ID, 0));
    let (client, seq) = skip_exchange_id_res(&mut reply);
    let create = encode_create_session_channels(
        client,
        seq,
        0,
        0,
        &ChannelAttrs4 {
            maxoperations: 4,
            maxrequestsize: 512,
            maxresponsesize: 120,
            maxresponsesize_cached: 100,
            ..ChannelAttrs4::default()
        },
    );
    let mut reply = send_rpc(&mut stream, 2, 1, &encode_compound("", &[&create])).await;
    parse_rpc_reply(&mut reply);
    assert_eq!(parse_compound_header(&mut reply).0, NfsStat4::Ok as u32);
    assert_eq!(parse_op_header(&mut reply), (OP_CREATE_SESSION, 0));
    let session = parse_create_session_res(&mut reply);

    let root = encode_putrootfh();
    let fh = encode_getfh();
    let create_dir = encode_create_dir("uncreated");
    let attrs = encode_getattr(&[FATTR4_SUPPORTED_ATTRS, FATTR4_FSID, FATTR4_MAXFILESIZE]);
    let lookup = encode_lookup("uncreated");
    let long_lookup = encode_lookup(&"x".repeat(480));
    for (xid, seq, cache, tail, expected, count) in [
        (
            3,
            1,
            false,
            vec![&root, &root, &root, &create_dir],
            NfsStat4::TooManyOps,
            1,
        ),
        (4, 1, false, vec![&root, &attrs], NfsStat4::RepTooBig, 3),
        (
            5,
            2,
            true,
            vec![&root, &create_dir],
            NfsStat4::RepTooBigToCache,
            3,
        ),
        (
            6,
            2,
            true,
            vec![&root, &create_dir],
            NfsStat4::RepTooBigToCache,
            3,
        ),
        (7, 3, false, vec![&root, &lookup], NfsStat4::Noent, 3),
        (
            8,
            4,
            false,
            vec![&root, &long_lookup],
            NfsStat4::ReqTooBig,
            1,
        ),
        (9, 4, false, vec![&root, &fh], NfsStat4::Ok, 3),
        (
            10,
            4,
            false,
            vec![&root, &fh],
            NfsStat4::RetryUncachedRep,
            2,
        ),
    ] {
        let sequence = encode_sequence_with_cache(&session, seq, 0, cache);
        let ops: Vec<&[u8]> = std::iter::once(sequence.as_slice())
            .chain(tail.into_iter().map(Vec::as_slice))
            .collect();
        let mut reply = send_rpc(&mut stream, xid, 1, &encode_compound("", &ops)).await;
        assert!(reply.len() <= 120);
        if cache {
            assert!(reply.len() <= 100);
        }
        parse_rpc_reply(&mut reply);
        let (status, _, num_results) = parse_compound_header(&mut reply);
        assert_eq!((status, num_results), (expected as u32, count), "RPC {xid}");
    }
}

// ===== NULL procedure (pynfs COMP1) =====

/// NULL procedure must return success with empty body.
/// Origin: RFC 8881 §17.1; no direct pynfs server41tests case.
/// RFC: RFC 8881 §17.1.
#[tokio::test]
async fn test_null_procedure() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let mut resp = send_rpc(&mut stream, 1, 0, &[]).await;
    let (xid, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(xid, 1);
    assert_eq!(accept_stat, 0);
}

// ===== COMPOUND basics =====

/// COMPOUND with unsupported minor versions must return NFS4ERR_MINOR_VERS_MISMATCH. minor versions 0, 1, and 2 are supported (NFSv4.0, NFSv4.1, NFSv4.2); any higher minor version still has to be rejected.
/// Origin: `pynfs/nfs4.1/server41tests/st_compound.py` (CODE `COMP4a`, `COMP4b`).
/// RFC: RFC 8881 §2.10.6.4.
#[tokio::test]
async fn test_minor_version_mismatch_rejects_unsupported_minor_versions() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let illegal_op = encode_illegal();

    let compound = encode_compound_minor("bad-minor", 3, &[&illegal_op[..]]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::MinorVersMismatch as u32);
    assert_eq!(num_results, 0);
}

/// COMPOUND at minorversion=0 (NFSv4.0) must be accepted and operations that do not require sessions (PUTROOTFH here) must run normally.
/// Origin: portal-sync §13 phase-0 mac-client compatibility probe.
/// RFC: RFC 7530 §16.
#[tokio::test]
async fn test_minorversion_zero_accepts_putrootfh() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let rootfh_op = encode_putrootfh();

    let compound = encode_compound_minor("v40-mount", 0, &[&rootfh_op[..]]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);

    let (status, tag, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(tag, "v40-mount");
    assert_eq!(num_results, 1);
}

/// Full NFSv4.0 mount handshake: SETCLIENTID → SETCLIENTID_CONFIRM → PUTROOTFH → GETATTR. Verifies the v4.0 client-id lifecycle plus the minorversion=0 dispatch wiring. This is the kernel path macOS `mount_nfs -o vers=4` follows.
/// Origin: portal-sync §13 phase-0 mac-client probe; RFC 7530 §16.33–§16.34.
/// RFC: RFC 7530 §16.33, §16.34.
#[tokio::test]
async fn test_v40_setclientid_handshake() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let verifier = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let ownerid = b"v40-test-client";

    // 1. SETCLIENTID — expect Ok and a (clientid, confirm_verifier) pair.
    let op = encode_setclientid(&verifier, ownerid);
    let compound = encode_compound_minor("setclientid", 0, &[&op[..]]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SETCLIENTID);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let (clientid, confirm_verifier) = parse_setclientid_res(&mut resp);
    assert!(clientid != 0);

    // 2. SETCLIENTID_CONFIRM — must echo the verifier the server returned.
    let op = encode_setclientid_confirm(clientid, &confirm_verifier);
    let compound = encode_compound_minor("setclientid-confirm", 0, &[&op[..]]);
    let mut resp = send_rpc(&mut stream, 2, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SETCLIENTID_CONFIRM);
    assert_eq!(op_status, NfsStat4::Ok as u32);

    // 3. PUTROOTFH + GETATTR — confirms the bare COMPOUND path works at v4.0.
    let put = encode_putrootfh();
    let getattr = encode_getattr(&[]);
    let compound = encode_compound_minor("rootfh-getattr", 0, &[&put[..], &getattr[..]]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 2);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_PUTROOTFH);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_GETATTR);
    assert_eq!(op_status, NfsStat4::Ok as u32);
}

/// SETCLIENTID_CONFIRM with the wrong verifier must return NFS4ERR_STALE_CLIENTID (RFC 7530 §16.34).
/// Origin: portal-sync §13 phase-0 mac-client probe.
/// RFC: RFC 7530 §16.34.
#[tokio::test]
async fn test_v40_setclientid_confirm_rejects_bad_verifier() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let op = encode_setclientid(&[7u8; 8], b"v40-bad-confirm");
    let compound = encode_compound_minor("setclientid", 0, &[&op[..]]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    let (_opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let (clientid, _real_verifier) = parse_setclientid_res(&mut resp);

    let bogus = [0xffu8; 8];
    let op = encode_setclientid_confirm(clientid, &bogus);
    let compound = encode_compound_minor("setclientid-confirm-bad", 0, &[&op[..]]);
    let mut resp = send_rpc(&mut stream, 2, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::StaleClientid as u32);
}

/// SETCLIENTID and friends must be rejected by an NFSv4.1 server (minorversion=1) per RFC 8881 §16 mandatory not-to-implement list. At v4.1 the first-op-must-be-SEQUENCE check fires first, so the rejection surfaces as `NFS4ERR_OP_NOT_IN_SESSION` rather than `NFS4ERR_NOTSUPP`. Both forms are correct rejections; the test guards against accidental v4.0 dispatch in a v4.1 COMPOUND.
/// Origin: RFC 8881 §16 (must-not-implement v4.0 ops at v4.1).
/// RFC: RFC 8881 §16, §2.10.6.4.
#[tokio::test]
async fn test_v40_ops_rejected_at_minorversion_one() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let op = encode_setclientid(&[2u8; 8], b"v41-rejects-v40");
    let compound = encode_compound_minor("v41-rejects-setclientid", 1, &[&op[..]]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    let rejected = status == NfsStat4::OpNotInSession as u32 || status == NfsStat4::Notsupp as u32;
    assert!(
        rejected,
        "expected NFS4ERR_OP_NOT_IN_SESSION or NFS4ERR_NOTSUPP, got {status}"
    );
}

/// Empty COMPOUND with minorversion=1 and zero ops must succeed.
/// Origin: `pynfs/nfs4.1/server41tests/st_compound.py` (CODE `COMP1`).
/// RFC: RFC 8881 §2.10.6.4.
#[tokio::test]
async fn test_empty_compound_succeeds() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let compound = encode_compound("empty", &[]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);

    let (status, tag, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(tag, "empty");
    assert_eq!(num_results, 0);
}

/// COMPOUND tag must be echoed back in the response.
/// Origin: `pynfs/nfs4.1/server41tests/st_compound.py` (CODE `COMP2`).
/// RFC: RFC 8881 §2.10.6.2.
#[tokio::test]
async fn test_compound_tag_echo() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("my-unique-tag-123", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (_status, tag, _) = parse_compound_header(&mut resp);
    assert_eq!(tag, "my-unique-tag-123");
}

// ===== EXCHANGE_ID (pynfs EXID) =====

/// Basic EXCHANGE_ID succeeds and returns a valid clientid.
/// Origin: derived from `pynfs/nfs4.1/server41tests/st_exchange_id.py` (CODE `EID1`, `EID1a`).
/// RFC: RFC 8881 §18.35.3.
#[tokio::test]
async fn test_exchange_id_basic() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_EXCHANGE_ID);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let (clientid, sequenceid, flags) = parse_exchange_id_res(&mut resp);
    assert_ne!(clientid, 0);
    assert!(sequenceid > 0);
    assert_ne!(flags & EXCHGID4_FLAG_MASK_PNFS, 0);
}

/// EXCHANGE_ID returns the configured server owner and scope.
/// Origin: regression coverage for configurable NFSv4.1 server identity.
/// RFC: RFC 8881 §§2.10.4, 2.10.5, 18.35.3.
#[tokio::test]
async fn test_exchange_id_returns_configured_server_identity() {
    let identity = NfsServerIdentity::new("embednfs-test-owner", 42, "embednfs-test-scope");
    let port = start_server_with_identity(identity).await;
    let mut stream = connect(port).await;

    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid-identity", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_EXCHANGE_ID);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let fields = parse_exchange_id_res_full(&mut resp);
    assert_eq!(fields.server_owner_minor_id, 42);
    assert_eq!(
        fields.server_owner_major_id.as_slice(),
        b"embednfs-test-owner"
    );
    assert_eq!(fields.server_scope.as_slice(), b"embednfs-test-scope");
}

/// Default server identities differ across independent NFS server instances.
/// Origin: regression coverage for avoiding accidental Linux session trunking.
/// RFC: RFC 8881 §§2.10.4, 2.10.5, 18.35.3.
#[tokio::test]
async fn test_exchange_id_default_identity_is_per_instance() {
    let first_port = start_server().await;
    let second_port = start_server().await;

    let first = exchange_id_identity(first_port).await;
    let second = exchange_id_identity(second_port).await;

    assert_ne!(first.server_owner_major_id, second.server_owner_major_id);
    assert_ne!(first.server_scope, second.server_scope);
}

async fn exchange_id_identity(port: u16) -> ExchangeIdFields {
    let mut stream = connect(port).await;
    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid-identity", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_EXCHANGE_ID);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    parse_exchange_id_res_full(&mut resp)
}

/// EXCHANGE_ID with unsupported non-`SP4_NONE` state protection returns `NFS4ERR_INVAL`.
/// Origin: RFC 8881 state-protection negotiation; no direct pynfs one-to-one case.
/// RFC: RFC 8881 §18.35.3.
#[tokio::test]
async fn test_exchange_id_non_none_state_protect_returns_inval() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    for (xid, op) in [
        (1, encode_exchange_id_with_mach_cred(b"mach-cred-client")),
        (
            2,
            encode_exchange_id_with_ssv(
                b"ssv-client",
                &[b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"],
                &[b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a"],
            ),
        ),
    ] {
        let compound = encode_compound("exid-state-protect", &[&op]);
        let mut resp = send_rpc(&mut stream, xid, 1, &compound).await;
        parse_rpc_reply(&mut resp);
        let (status, _, num_results) = parse_compound_header(&mut resp);
        assert_eq!(status, NfsStat4::Inval as u32);
        assert_eq!(num_results, 1);
        let (opnum, op_status) = parse_op_header(&mut resp);
        assert_eq!(opnum, OP_EXCHANGE_ID);
        assert_eq!(op_status, NfsStat4::Inval as u32);
    }
}

/// EXCHANGE_ID with `client_owner4.co_ownerid` longer than 1024 bytes returns `NFS4ERR_BADXDR`.
/// Origin: RFC 8881 `client_owner4` length bound; no direct pynfs one-to-one case.
/// RFC: RFC 8881 §2.4, §3.3.10.1.
#[tokio::test]
async fn test_exchange_id_ownerid_too_long_returns_badxdr() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let owner = vec![b'x'; 1025];

    let exchange_id_op = encode_exchange_id_with_name(&owner);
    let compound = encode_compound("exid-ownerid-too-long", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::BadXdr as u32);
    assert_eq!(num_results, 0);
}

/// EXCHANGE_ID must be the only op in a non-SEQUENCE COMPOUND.
/// Origin: `pynfs/nfs4.1/server41tests/st_exchange_id.py` (CODE `EID8`).
/// RFC: RFC 8881 §18.35.3.
#[tokio::test]
async fn test_exchange_id_without_sequence_must_be_only_op() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let exchange_id_op = encode_exchange_id();
    let rootfh_op = encode_putrootfh();
    let compound = encode_compound("not-only-op", &[&exchange_id_op, &rootfh_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::NotOnlyOp as u32);
    assert_eq!(num_results, 1);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_EXCHANGE_ID);
    assert_eq!(op_status, NfsStat4::NotOnlyOp as u32);
}

/// Re-sending EXCHANGE_ID for a confirmed client returns the same client and sets `EXCHGID4_FLAG_CONFIRMED_R`.
/// Origin: RFC 8881 §18.35.3 confirmed-record handling; not a direct one-to-one pynfs case.
/// RFC: RFC 8881 §18.35.3.
#[tokio::test]
async fn test_exchange_id_confirmed_on_reissue() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    // First: exchange + create session to confirm
    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid1", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    let (_, _) = parse_op_header(&mut resp);
    let (clientid, sequenceid) = skip_exchange_id_res(&mut resp);

    let create_session_op = encode_create_session(clientid, sequenceid);
    let compound = encode_compound("csess", &[&create_session_op]);
    let mut resp = send_rpc(&mut stream, 2, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);

    // Second EXCHANGE_ID with the same owner
    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid2", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    let (_, _) = parse_op_header(&mut resp);
    let (clientid2, _seq2, flags2) = parse_exchange_id_res(&mut resp);
    assert_eq!(clientid2, clientid);
    assert_ne!(flags2 & EXCHGID4_FLAG_CONFIRMED_R, 0);
}

// ===== CREATE_SESSION (pynfs CSESS) =====

/// Full session establishment flow works and the resulting session can service a simple fore-channel operation.
/// Origin: derived from `pynfs/nfs4.1/server41tests/st_create_session.py` (CODE `CSESS1`) plus READDIR coverage.
/// RFC: RFC 8881 §18.36.3.
#[tokio::test]
async fn test_v41_session_flow_and_readdir() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    let seq_op = encode_sequence(&sessionid, 1, 0);
    let rootfh_op = encode_putrootfh();
    let readdir_op = encode_readdir();
    let compound = encode_compound("readdir", &[&seq_op, &rootfh_op, &readdir_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    let (_, accept_stat) = parse_rpc_reply_fields(&mut resp);
    assert_eq!(accept_stat, 0);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 3);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    skip_sequence_res(&mut resp);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_PUTROOTFH);
    assert_eq!(op_status, NfsStat4::Ok as u32);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_READDIR);
    assert_eq!(op_status, NfsStat4::Ok as u32);
}

/// CREATE_SESSION with an unknown clientid returns `NFS4ERR_STALE_CLIENTID`.
/// Origin: `pynfs/nfs4.1/server41tests/st_create_session.py` (CODE `CSESS3`).
/// RFC: RFC 8881 §18.36.3.
#[tokio::test]
async fn test_create_session_stale_clientid() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let create_session_op = encode_create_session(0xDEADBEEF, 1);
    let compound = encode_compound("bad-csess", &[&create_session_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_CREATE_SESSION);
    // Should be STALE_CLIENTID
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::StaleClientid as u32);
}

/// CREATE_SESSION with a too-large sequenceid returns `NFS4ERR_SEQ_MISORDERED`.
/// Origin: `pynfs/nfs4.1/server41tests/st_create_session.py` (CODE `CSESS7`).
/// RFC: RFC 8881 §18.36.3.
#[tokio::test]
async fn test_create_session_wrong_sequenceid() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    // Get a real clientid first
    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    let (_, _) = parse_op_header(&mut resp);
    let (clientid, sequenceid) = skip_exchange_id_res(&mut resp);

    let create_session_op = encode_create_session(clientid, sequenceid);
    let compound = encode_compound("csess-good", &[&create_session_op]);
    let mut resp = send_rpc(&mut stream, 2, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);

    // Use a too-large sequenceid after the successful CREATE_SESSION.
    let create_session_op = encode_create_session(clientid, sequenceid + 2);
    let compound = encode_compound("bad-seq", &[&create_session_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_CREATE_SESSION);
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::SeqMisordered as u32);
}

/// CREATE_SESSION accepts RFC-compliant RPCSEC_GSS callback security parameters.
/// Origin: RFC 8881 callback security parameter grammar; no direct pynfs one-to-one case.
/// RFC: RFC 8881 §18.36.1, §18.33.1.
#[tokio::test]
async fn test_create_session_rpcsec_gss_callback_params_succeed() {
    let port = start_server().await;
    let mut stream = connect(port).await;

    let exchange_id_op = encode_exchange_id();
    let compound = encode_compound("exid", &[&exchange_id_op]);
    let mut resp = send_rpc(&mut stream, 1, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    let (_, _) = parse_op_header(&mut resp);
    let (clientid, sequenceid) = skip_exchange_id_res(&mut resp);

    let create_session_op =
        encode_create_session_rpcsec_gss(clientid, sequenceid, 1, b"fore-handle", b"back-handle");
    let compound = encode_compound("csess-gss", &[&create_session_op]);
    let mut resp = send_rpc(&mut stream, 2, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_CREATE_SESSION);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let sessionid = parse_create_session_res(&mut resp);
    assert_ne!(sessionid, [0u8; 16]);
}

// ===== SEQUENCE (pynfs SEQ) =====

/// Fore-channel ops without SEQUENCE must return `NFS4ERR_OP_NOT_IN_SESSION`.
/// Origin: `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ11`).
/// RFC: RFC 8881 §18.46.3.
#[tokio::test]
async fn test_fore_channel_ops_require_sequence() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let _sessionid = setup_session(&mut stream).await;

    let rootfh_op = encode_putrootfh();
    let compound = encode_compound("missing-sequence", &[&rootfh_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::OpNotInSession as u32);
    assert_eq!(num_results, 1);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_PUTROOTFH);
    assert_eq!(op_status, NfsStat4::OpNotInSession as u32);
}

/// SEQUENCE must be the first op and must not appear more than once.
/// Origin: `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ2`) plus RFC 8881 duplicate-SEQUENCE enforcement.
/// RFC: RFC 8881 §18.46.3.
#[tokio::test]
async fn test_sequence_must_be_first_and_unique() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    let seq_op1 = encode_sequence(&sessionid, 1, 0);
    let seq_op2 = encode_sequence(&sessionid, 2, 0);
    let rootfh_op = encode_putrootfh();
    let compound = encode_compound("sequence-pos", &[&seq_op1, &rootfh_op, &seq_op2]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::SequencePos as u32);
    assert_eq!(num_results, 3);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    skip_sequence_res(&mut resp);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_PUTROOTFH);
    assert_eq!(op_status, NfsStat4::Ok as u32);

    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::SequencePos as u32);
}

/// SEQUENCE with a bad session ID must return `NFS4ERR_BADSESSION`.
/// Origin: `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ5`).
/// RFC: RFC 8881 §18.46.3.
#[tokio::test]
async fn test_sequence_bad_session() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let _sessionid = setup_session(&mut stream).await;

    let fake_session = [0xFFu8; 16];
    let seq_op = encode_sequence(&fake_session, 1, 0);
    let rootfh_op = encode_putrootfh();
    let compound = encode_compound("bad-session", &[&seq_op, &rootfh_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::BadSession as u32);
}

/// SEQUENCE with a misordered sequenceid must return `NFS4ERR_SEQ_MISORDERED`.
/// Origin: `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ13`).
/// RFC: RFC 8881 §18.46.3.
#[tokio::test]
async fn test_sequence_misordered() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    let seq_ok = encode_sequence(&sessionid, 1, 2);
    let compound = encode_compound("sequence-ok", &[&seq_ok]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);

    let seq_too_large = encode_sequence(&sessionid, 3, 2);
    let compound = encode_compound("misordered-high", &[&seq_too_large]);
    let mut resp = send_rpc(&mut stream, 4, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, _) = parse_compound_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::SeqMisordered as u32);

    let seq_too_small = encode_sequence(&sessionid, 0, 2);
    let compound = encode_compound("misordered-low", &[&seq_too_small]);
    let mut resp = send_rpc(&mut stream, 5, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, _) = parse_compound_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::SeqMisordered as u32);
}

/// Replaying a cached non-idempotent COMPOUND on the same slot returns the cached reply.
/// Origin: derived from `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ9b`).
/// RFC: RFC 8881 §2.10.6.1.3.
#[tokio::test]
async fn test_open_create_retry_replays_cached_reply() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    let seq_op = encode_sequence_with_cache(&sessionid, 1, 0, true);
    let rootfh_op = encode_putrootfh();
    let open_op = encode_open_create("once.txt");
    let compound = encode_compound("open-create-retry", &[&seq_op, &rootfh_op, &open_op]);

    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 3);
    let _ = parse_op_header(&mut resp);
    skip_sequence_res(&mut resp);
    let _ = parse_op_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_OPEN);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let first_stateid = skip_open_res(&mut resp);

    let mut retry_resp = send_rpc(&mut stream, 4, 1, &compound).await;
    parse_rpc_reply(&mut retry_resp);
    let (status, _, num_results) = parse_compound_header(&mut retry_resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 3);
    let _ = parse_op_header(&mut retry_resp);
    skip_sequence_res(&mut retry_resp);
    let _ = parse_op_header(&mut retry_resp);
    let (opnum, op_status) = parse_op_header(&mut retry_resp);
    assert_eq!(opnum, OP_OPEN);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    let retry_stateid = skip_open_res(&mut retry_resp);
    assert_eq!(retry_stateid.seqid, first_stateid.seqid);
    assert_eq!(retry_stateid.other, first_stateid.other);
}

/// Reusing a slot/seqid for a different request returns `NFS4ERR_SEQ_FALSE_RETRY`.
/// Origin: RFC 8881 §2.10.6.1.3.1; not a direct one-to-one pynfs case.
/// RFC: RFC 8881 §2.10.6.1.3.1.
#[tokio::test]
async fn test_false_retry_returns_seq_false_retry() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    let seq_op = encode_sequence(&sessionid, 1, 0);
    let rootfh_op = encode_putrootfh();
    let getattr_op = encode_getattr(&[FATTR4_TYPE]);
    let compound = encode_compound("false-retry-a", &[&seq_op, &rootfh_op, &getattr_op]);

    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);

    let readdir_op = encode_readdir();
    let false_retry = encode_compound("false-retry-b", &[&seq_op, &rootfh_op, &readdir_op]);
    let mut retry_resp = send_rpc(&mut stream, 4, 1, &false_retry).await;
    parse_rpc_reply(&mut retry_resp);
    let (status, _, num_results) = parse_compound_header(&mut retry_resp);
    assert_eq!(status, NfsStat4::SeqFalseRetry as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut retry_resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::SeqFalseRetry as u32);
}

/// Retrying while the original request is still in progress returns `NFS4ERR_DELAY`.
/// Origin: RFC 8881 §2.10.6.1.3; implementation-driven concurrency check.
/// RFC: RFC 8881 §2.10.6.1.3.
#[tokio::test]
async fn test_retry_while_in_progress_returns_delay() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let inner = populated_fs(&["slow.txt"]).await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let fs = BlockingRemoveFs {
        inner,
        entered: entered.clone(),
        release: release.clone(),
    };
    let port = start_server_with_fs(fs).await;
    let mut stream1 = connect(port).await;
    let sessionid = setup_session(&mut stream1).await;
    let mut stream2 = connect(port).await;

    let seq_op = encode_sequence_with_cache(&sessionid, 1, 0, true);
    let rootfh_op = encode_putrootfh();
    let remove_op = encode_remove("slow.txt");
    let compound = encode_compound("remove-delay", &[&seq_op, &rootfh_op, &remove_op]);

    let request = compound.clone();
    let handle = tokio::spawn(async move { send_rpc(&mut stream1, 3, 1, &request).await });
    entered.notified().await;

    let mut retry_resp = send_rpc(&mut stream2, 4, 1, &compound).await;
    parse_rpc_reply(&mut retry_resp);
    let (status, _, num_results) = parse_compound_header(&mut retry_resp);
    assert_eq!(status, NfsStat4::Delay as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut retry_resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::Delay as u32);

    release.notify_waiters();
    let mut resp = handle.await.unwrap();
    parse_rpc_reply(&mut resp);
    let (status, _, _) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
}

/// SEQUENCE with slot > highest_slot returns `NFS4ERR_BADSLOT`.
/// Origin: `pynfs/nfs4.1/server41tests/st_sequence.py` (CODE `SEQ8`).
/// RFC: RFC 8881 §18.46.3.
#[tokio::test]
async fn test_sequence_bad_slot() {
    let port = start_server().await;
    let mut stream = connect(port).await;
    let sessionid = setup_session(&mut stream).await;

    // Use a very high slot number
    let seq_op = encode_sequence(&sessionid, 1, 9999);
    let rootfh_op = encode_putrootfh();
    let compound = encode_compound("bad-slot", &[&seq_op, &rootfh_op]);
    let mut resp = send_rpc(&mut stream, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, _) = parse_compound_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(status, op_status);
    assert_eq!(op_status, NfsStat4::BadSlot as u32);
}

// ===== DESTROY_SESSION (pynfs DSESS) =====

/// DESTROY_SESSION over an unbound connection fails until SEQUENCE binds the connection.
/// Origin: `pynfs/nfs4.1/server41tests/st_destroy_session.py` (CODE `DSESS9001`).
/// RFC: RFC 8881 §18.37.3.
#[tokio::test]
async fn test_destroy_session_basic() {
    let port = start_server().await;
    let mut stream1 = connect(port).await;
    let sessionid = setup_session(&mut stream1).await;
    let mut stream2 = connect(port).await;

    let destroy_op = encode_destroy_session(&sessionid);
    let compound = encode_compound("destroy-session", &[&destroy_op]);
    let mut resp = send_rpc(&mut stream2, 3, 1, &compound).await;
    parse_rpc_reply(&mut resp);

    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::ConnNotBoundToSession as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_DESTROY_SESSION);
    assert_eq!(op_status, NfsStat4::ConnNotBoundToSession as u32);

    let seq_op = encode_sequence(&sessionid, 1, 0);
    let seq_compound = encode_compound("bind-by-sequence", &[&seq_op]);
    let mut resp = send_rpc(&mut stream2, 4, 1, &seq_compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_SEQUENCE);
    assert_eq!(op_status, NfsStat4::Ok as u32);
    skip_sequence_res(&mut resp);

    let mut resp = send_rpc(&mut stream2, 5, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 1);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_DESTROY_SESSION);
    assert_eq!(op_status, NfsStat4::Ok as u32);
}
