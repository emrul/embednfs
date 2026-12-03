mod common;

use crate::common::*;
use embednfs_proto::{NfsStat4, OP_READ, OpaqueAuth};

const LARGE_READ_BYTES: usize = 3 * 1024 * 1024;

/// A deep NFSv4.0 pipeline receives every reply and keeps the connection open.
/// Origin: macOS review regression for normal asynchronous I/O exceeding the server's in-flight budget.
/// RFC: RFC 5531 §11.
#[tokio::test]
async fn test_pipelined_reads_wait_for_capacity() {
    use std::collections::HashSet;
    use std::time::Duration;

    const REQUESTS: u32 = 128;
    const READ_BYTES: usize = 256 * 1024;
    let fs = fs_with_data("pipelined.bin", &vec![7; READ_BYTES]).await;
    let mut stream = connect(start_server_with_fs(fs).await).await;
    let compound = encode_compound_minor(
        "pipelined-read",
        0,
        &[
            &encode_putrootfh(),
            &encode_lookup("pipelined.bin"),
            &encode_read(0, READ_BYTES as u32),
        ],
    );
    let auth = OpaqueAuth::null();

    // Queue all requests before reading replies, so the writer experiences backpressure.
    tokio::time::timeout(Duration::from_secs(20), async {
        for xid in 1..=REQUESTS {
            write_rpc_call(&mut stream, xid, 1, &compound, &auth, &auth).await;
        }
        let mut remaining: HashSet<_> = (1..=REQUESTS).collect();
        for _ in 0..REQUESTS {
            let (mut reply, _) = read_rpc_record(&mut stream).await;
            let (xid, status) = parse_rpc_reply_fields(&mut reply);
            assert_eq!(status, 0);
            assert!(remaining.remove(&xid));
            assert_eq!(parse_compound_header(&mut reply).0, NfsStat4::Ok as u32);
            let _ = parse_op_header(&mut reply);
            let _ = parse_op_header(&mut reply);
            assert_eq!(parse_op_header(&mut reply), (OP_READ, 0));
            assert_eq!(parse_read_res(&mut reply).1.len(), READ_BYTES);
        }
        assert!(remaining.is_empty());
        let mut reply = send_rpc(&mut stream, REQUESTS + 1, 0, &[]).await;
        assert_eq!(parse_rpc_reply_fields(&mut reply), (REQUESTS + 1, 0));
    })
    .await
    .unwrap();
}

/// Large NFSv4.0 READ replies span several record fragments and decode as one RPC reply.
/// Origin: transport interoperability smoke for outbound RPC-over-TCP fragmentation, after confirming `nfs4j` can reassemble multi-fragment replies.
/// RFC: RFC 5531 §11 and RFC 7530 §16.25.
#[tokio::test]
async fn test_large_read_reply_uses_multiple_rpc_fragments() {
    let payload = vec![0x5a; LARGE_READ_BYTES];
    let fs = fs_with_data("big.bin", &payload).await;
    let port = start_server_with_fs(fs).await;
    let mut stream = connect(port).await;

    let rootfh_op = encode_putrootfh();
    let lookup_op = encode_lookup("big.bin");
    let read_op = encode_read(0, LARGE_READ_BYTES as u32);
    let compound = encode_compound_minor("fragmented-read", 0, &[&rootfh_op, &lookup_op, &read_op]);

    let (mut resp, fragment_count) = send_rpc_record(&mut stream, 3, 1, &compound).await;
    assert!(
        fragment_count > 1,
        "expected fragmented reply, got {fragment_count} fragment(s)"
    );

    parse_rpc_reply(&mut resp);
    let (status, _, num_results) = parse_compound_header(&mut resp);
    assert_eq!(status, NfsStat4::Ok as u32);
    assert_eq!(num_results, 3);

    let _ = parse_op_header(&mut resp);
    let _ = parse_op_header(&mut resp);
    let (opnum, op_status) = parse_op_header(&mut resp);
    assert_eq!(opnum, OP_READ);
    assert_eq!(op_status, NfsStat4::Ok as u32);

    let (eof, data) = parse_read_res(&mut resp);
    assert!(eof);
    assert_eq!(data.len(), LARGE_READ_BYTES);
    assert!(data.iter().all(|byte| *byte == 0x5a));
}
