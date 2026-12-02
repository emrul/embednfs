use super::*;

/// The server rejects oversized compounds before executing any operation.
/// Origin: embednfs review regression for COMPOUND operation admission.
/// RFC: RFC 8881 §15.1.3.11 and RFC 5531 §9.
#[tokio::test]
async fn oversized_compounds_are_rejected_at_admission() {
    let mut stream = connect(start_server().await).await;
    let session = setup_session(&mut stream).await;
    let root = encode_putrootfh();
    let create = encode_create_dir("not-created");
    let mut legacy_ops = vec![root.as_slice(); 65];
    legacy_ops[1] = &create;
    let legacy = encode_compound_minor("large-legacy", 0, &legacy_ops);
    let mut reply = send_rpc(&mut stream, 3, 1, &legacy).await;
    assert_eq!(
        parse_rpc_reply_fields(&mut reply),
        (3, AcceptStat::SystemErr as u32)
    );
    assert!(reply.is_empty());

    let sequence = encode_sequence(&session, 1, 0);
    let mut ops = legacy_ops;
    ops.insert(0, &sequence);
    let mut reply = send_rpc(&mut stream, 4, 1, &encode_compound("large-session", &ops)).await;
    parse_rpc_reply(&mut reply);
    assert_eq!(
        parse_compound_header(&mut reply),
        (NfsStat4::TooManyOps as u32, "large-session".into(), 1)
    );
    assert_eq!(
        parse_op_header(&mut reply),
        (OP_SEQUENCE, NfsStat4::TooManyOps as u32)
    );

    let lookup = encode_lookup("not-created");
    let mut reply = send_rpc(
        &mut stream,
        5,
        1,
        &encode_compound("retry", &[&sequence, &root, &lookup]),
    )
    .await;
    parse_rpc_reply(&mut reply);
    assert_eq!(parse_compound_header(&mut reply).0, NfsStat4::Noent as u32);
}

/// A legacy READ respects the server's read limit and the compound's total reply budget.
/// Origin: embednfs review regression for bounding backend reads and RPC replies.
/// RFC: RFC 7530 §§13.1.3.4 and 16.25.4.
#[tokio::test]
async fn legacy_read_limits_bound_each_result_and_the_total_reply() {
    use embednfs::{
        CreateKind, CreateRequest, FileSystem, MemFs, NfsServer, RequestContext, WriteStability,
    };
    const MAX_REPLY: usize = 4 * 1024 * 1024;
    const MAX_READ: usize = MAX_REPLY - 1024;
    let fs = MemFs::new();
    let ctx = RequestContext::anonymous();
    let file = fs
        .create(
            &ctx,
            &fs.root(),
            "large-file",
            CreateRequest {
                kind: CreateKind::File,
                attrs: Default::default(),
            },
        )
        .await
        .unwrap();
    let _ = fs
        .write(
            &ctx,
            &file.handle,
            0,
            bytes::Bytes::from(vec![b'a'; MAX_READ + 64]),
            WriteStability::FileSync,
        )
        .await
        .unwrap();
    let mut stream = connect(start_server_instance(NfsServer::new(fs)).await).await;
    let root = encode_putrootfh();
    let lookup = encode_lookup("large-file");
    let read = encode_read(0, (MAX_READ + 64) as u32);
    let compound = encode_compound_minor("read-budget", 0, &[&root, &lookup, &read, &read]);
    let mut reply = send_rpc(&mut stream, 1, 1, &compound).await;
    assert!(reply.len() <= MAX_REPLY);
    parse_rpc_reply(&mut reply);
    assert_eq!(
        parse_compound_header(&mut reply).0,
        NfsStat4::Resource as u32
    );
    assert_eq!(parse_op_header(&mut reply), (OP_PUTROOTFH, 0));
    assert_eq!(parse_op_header(&mut reply), (OP_LOOKUP, 0));
    assert_eq!(parse_op_header(&mut reply), (OP_READ, 0));
    let (eof, data) = parse_read_res(&mut reply);
    assert!(!eof);
    assert_eq!(data.len(), MAX_READ);
    assert_eq!(
        parse_op_header(&mut reply),
        (OP_READ, NfsStat4::Resource as u32)
    );
    assert!(reply.is_empty());
}
