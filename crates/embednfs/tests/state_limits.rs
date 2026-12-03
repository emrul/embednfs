//! Integration tests for bounded NFS state.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use embednfs::{FileSystem, FsError, MemFs, NfsServer, RequestContext, StateLimits};
use embednfs_proto::*;
use tokio::net::TcpStream;

use common::*;

async fn request(
    stream: &mut TcpStream,
    session: &[u8; 16],
    sequence: u32,
    ops: &[&[u8]],
    expected: NfsStat4,
) -> Bytes {
    let seq = encode_sequence(session, sequence, 0);
    let mut with_sequence = vec![seq.as_slice()];
    with_sequence.extend_from_slice(ops);
    let compound = encode_compound("state-limits", &with_sequence);
    let mut resp = send_rpc(stream, 10 + sequence, 1, &compound).await;
    parse_rpc_reply(&mut resp);
    assert_eq!(parse_compound_header(&mut resp).0, expected as u32);
    assert_eq!(
        parse_op_header(&mut resp),
        (OP_SEQUENCE, NfsStat4::Ok as u32)
    );
    skip_sequence_res(&mut resp);
    resp
}

/// A full open table rejects OPEN-create before creating the file and reuses capacity on CLOSE.
/// Origin: embednfs review regression for open-state admission.
/// RFC: RFC 8881 §§18.2.3 and 18.16.3.
#[tokio::test]
async fn open_limit_allows_upgrade_and_reuses_closed_slot() {
    let fs = Arc::new(MemFs::new());
    let server = NfsServer::builder_shared(fs.clone())
        .state_limits(StateLimits {
            max_open_states: 1,
            ..StateLimits::default()
        })
        .build();
    let mut stream = connect(start_server_instance(server).await).await;
    let session = setup_session(&mut stream).await;
    let root = encode_putrootfh();
    let first = encode_open_create("first");
    let mut resp = request(
        &mut stream,
        &session,
        1,
        &[&root, &first, &encode_getfh()],
        NfsStat4::Ok,
    )
    .await;
    let _ = parse_op_header(&mut resp);
    let _ = parse_op_header(&mut resp);
    let first_stateid = skip_open_res(&mut resp);
    let _ = parse_op_header(&mut resp);
    let fh = parse_getfh(&mut resp);

    let mut resp = request(&mut stream, &session, 2, &[&root, &first], NfsStat4::Ok).await;
    let _ = parse_op_header(&mut resp);
    let _ = parse_op_header(&mut resp);
    let upgraded = skip_open_res(&mut resp);
    assert_eq!(upgraded.other, first_stateid.other);

    let second = encode_open_create("second");
    let _ = request(&mut stream, &session, 3, &[&root, &second], NfsStat4::Delay).await;
    let ctx = RequestContext::anonymous();
    assert!(matches!(
        fs.lookup(&ctx, &fs.root(), "second").await,
        Err(FsError::NotFound)
    ));

    let _ = request(
        &mut stream,
        &session,
        4,
        &[&encode_putfh(&fh), &encode_close(&upgraded)],
        NfsStat4::Ok,
    )
    .await;
    let _ = request(&mut stream, &session, 5, &[&root, &second], NfsStat4::Ok).await;
}

/// Backend CREATE waits for registry capacity while the root filehandle stays usable.
/// Origin: embednfs review regression for filehandle admission before namespace mutation.
/// RFC: RFC 8881 §§4.2.2 and 18.3.3.
#[tokio::test]
async fn backend_object_limit_rejects_create_before_mutation() {
    let fs = Arc::new(MemFs::new());
    let server = NfsServer::builder_shared(fs.clone())
        .state_limits(StateLimits {
            max_backend_objects: 2,
            ..StateLimits::default()
        })
        .build();
    let control = server.control_handle();
    let mut stream = connect(start_server_instance(server).await).await;
    let session = setup_session(&mut stream).await;
    let root = encode_putrootfh();
    let _ = request(
        &mut stream,
        &session,
        1,
        &[&root, &encode_create_dir("first")],
        NfsStat4::Ok,
    )
    .await;
    let next = encode_create_dir("second");
    let _ = request(&mut stream, &session, 2, &[&root, &next], NfsStat4::Delay).await;
    let ctx = RequestContext::anonymous();
    assert!(matches!(
        fs.lookup(&ctx, &fs.root(), "second").await,
        Err(FsError::NotFound)
    ));
    let _ = request(
        &mut stream,
        &session,
        3,
        &[&root, &encode_getfh()],
        NfsStat4::Ok,
    )
    .await;

    let retired = fs.lookup(&ctx, &fs.root(), "first").await.unwrap();
    let _ = control
        .retire_handles(move |handle| *handle == retired)
        .await;
    let _ = request(&mut stream, &session, 4, &[&root, &next], NfsStat4::Ok).await;
}

/// Default exports keep issuing handles as entries are created and deleted.
/// Origin: code review regression for lifetime filehandle quotas.
/// RFC: RFC 8881 §§4.2.2, 18.3.3, and 18.25.3.
#[tokio::test]
async fn default_export_allows_directory_churn() {
    assert_eq!(StateLimits::default().max_backend_objects, usize::MAX);
    assert_eq!(
        StateLimits::default().max_named_attribute_objects,
        usize::MAX
    );
    let mut stream = connect(start_server().await).await;
    let session = setup_session(&mut stream).await;
    let root = encode_putrootfh();
    let create = encode_create_dir("scratch");
    let remove = encode_remove("scratch");
    for sequence in 1..=8 {
        let _ = request(
            &mut stream,
            &session,
            sequence,
            &[&root, &create, &encode_getfh(), &root, &remove],
            NfsStat4::Ok,
        )
        .await;
    }
}

/// A full synthetic registry refuses attribute creation without writing an xattr.
/// Origin: embednfs review regression for named-attribute metadata admission.
/// RFC: RFC 8881 §§5.3 and 18.17.3.
#[tokio::test]
async fn named_attribute_limit_rejects_create_before_mutation() {
    let fs = Arc::new(MemFs::new());
    let server = NfsServer::builder_shared(fs.clone())
        .state_limits(StateLimits {
            max_named_attribute_objects: 1,
            ..StateLimits::default()
        })
        .build();
    let mut stream = connect(start_server_instance(server).await).await;
    let session = setup_session(&mut stream).await;
    let root = encode_putrootfh();
    let openattr = encode_openattr(true);
    let _ = request(
        &mut stream,
        &session,
        1,
        &[&root, &openattr, &encode_open_create("user.second")],
        NfsStat4::Delay,
    )
    .await;
    let xattrs = fs.xattrs().unwrap();
    assert!(
        xattrs
            .list_xattrs(&RequestContext::anonymous(), &fs.root())
            .await
            .unwrap()
            .is_empty()
    );
    let _ = request(
        &mut stream,
        &session,
        2,
        &[&root, &openattr, &encode_getfh()],
        NfsStat4::Ok,
    )
    .await;
}

/// Lock quota failures preserve the current stateid and allow a later full unlock.
/// Origin: embednfs review regression for owner and range quotas.
/// RFC: RFC 8881 §§18.10.3 and 18.12.3.
#[tokio::test]
async fn lock_limits_preserve_state_on_rejection() {
    let server = NfsServer::builder(MemFs::new())
        .state_limits(StateLimits {
            max_lock_states: 1,
            max_lock_ranges_per_state: 1,
            ..StateLimits::default()
        })
        .build();
    let mut stream = connect(start_server_instance(server).await).await;
    let session = setup_session(&mut stream).await;
    let mut resp = request(
        &mut stream,
        &session,
        1,
        &[
            &encode_putrootfh(),
            &encode_open_create("locks"),
            &encode_getfh(),
        ],
        NfsStat4::Ok,
    )
    .await;
    let _ = parse_op_header(&mut resp);
    let _ = parse_op_header(&mut resp);
    let open = skip_open_res(&mut resp);
    let _ = parse_op_header(&mut resp);
    let putfh = encode_putfh(&parse_getfh(&mut resp));
    let new_lock = encode_lock_new(2, false, 0, 100, &open, b"first", 0);
    let mut resp = request(&mut stream, &session, 2, &[&putfh, &new_lock], NfsStat4::Ok).await;
    let _ = parse_op_header(&mut resp);
    let _ = parse_op_header(&mut resp);
    let lock = parse_lock_res(&mut resp);

    let other_owner = encode_lock_new(2, false, 200, 100, &open, b"second", 0);
    let _ = request(
        &mut stream,
        &session,
        3,
        &[&putfh, &other_owner],
        NfsStat4::Delay,
    )
    .await;
    let split = encode_locku(2, &lock, 20, 10);
    let _ = request(
        &mut stream,
        &session,
        4,
        &[&putfh, &split],
        NfsStat4::LockRange,
    )
    .await;
    let full = encode_locku(2, &lock, 0, 100);
    let _ = request(&mut stream, &session, 5, &[&putfh, &full], NfsStat4::Ok).await;
    let _ = request(
        &mut stream,
        &session,
        6,
        &[&putfh, &encode_close(&open)],
        NfsStat4::Ok,
    )
    .await;
}
