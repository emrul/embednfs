use super::*;
use embednfs::{CreateKind, CreateRequest, RequestContext};
use tokio::sync::oneshot;

// Each call consumes the next sequence number on slot zero, including a refusal.
async fn request_root(stream: &mut TcpStream, session: &[u8; 16], seq: u32) -> Bytes {
    let ops = encode_compound(
        "reserved-root",
        &[
            &encode_sequence(session, seq, 0),
            &encode_putrootfh(),
            &encode_get_dir_delegation(),
        ],
    );
    send_rpc(stream, 100 + seq, 1, &ops).await
}

async fn assert_reserved(stream: &mut TcpStream, session: &[u8; 16], seq: u32) {
    let mut response = request_root(stream, session, seq).await;
    parse_rpc_reply(&mut response);
    let (status, _, count) = parse_compound_header(&mut response);
    assert_eq!((status, count), (NfsStat4::DirDelegUnavail as u32, 3));
}

fn directory() -> CreateRequest {
    CreateRequest {
        kind: CreateKind::Directory,
        attrs: Default::default(),
    }
}

/// A publisher retains its reservation from recall through visible publication after caller cancellation.
/// Origin: Shared cache invalidation design and the external namespace publisher contract.
/// RFC: RFC 8881 §§10.9.4, 18.39, 20.2.
#[tokio::test]
async fn external_publication_after_cancel() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let backend = PersistentMemFs::new(MemFs::new());
        let root = backend.root();
        let fs = backend.inner.clone();
        let server = NfsServer::builder(backend)
            .directory_delegations(true)
            .build();
        let control = server.control_handle();
        // Reserve before the first filehandle for this directory exists.
        let initial = control.reserve_directory_mutation(&root).await.unwrap();
        let port = start_server_instance(server).await;
        let mut client = connect(port).await;
        let session = setup_session_with_callback(&mut client, 0x4000_1010).await;
        assert_reserved(&mut client, &session, 1).await;
        drop(initial);
        let stateid = grant_root_directory_delegation(&mut client, &session, 2, 102, "first").await;

        let (ready, paused) = oneshot::channel();
        let (resume, proceed) = oneshot::channel();
        let (finished, published) = oneshot::channel();
        let caller = tokio::spawn(async move {
            tokio::spawn(async move {
                let guard = control.reserve_directory_mutation(&root).await.unwrap();
                ready.send(()).unwrap();
                proceed.await.unwrap();
                let ctx = RequestContext::anonymous();
                let _ = fs
                    .create(&ctx, &root, "published", directory())
                    .await
                    .unwrap();
                let version = fs.getattr(&ctx, &root).await.unwrap().change;
                drop(guard);
                finished.send(version).unwrap();
            })
            .await
            .unwrap();
        });
        let callback = read_record(&mut client).await;
        reply_to_callback(&mut client, callback).await;
        // RFC 8881 preserves the existing holder's GDD4_UNAVAIL reply even while
        // its delegation is recalled and every new grant is fenced.
        let mut duplicate = request_root(&mut client, &session, 3).await;
        assert_compound_final_op_ok(&mut duplicate, 3, OP_GET_DIR_DELEGATION);
        assert!(!parse_get_dir_delegation_unavail(&mut duplicate));
        write_delegreturn_call(&mut client, 800, &session, &stateid).await;
        assert_compound_final_op_ok(&mut read_record(&mut client).await, 2, OP_DELEGRETURN);
        paused.await.unwrap();
        assert_reserved(&mut client, &session, 4).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_reserved(&mut client, &session, 5).await;
        resume.send(()).unwrap();
        let version = published.await.unwrap();
        let mut response = request_root(&mut client, &session, 6).await;
        assert_compound_final_op_ok(&mut response, 3, OP_GET_DIR_DELEGATION);
        assert_eq!(u32::decode(&mut response).unwrap(), 0);
        assert_eq!(
            decode_fixed_opaque(&mut response, 8).unwrap().as_ref(),
            &version.to_be_bytes()
        );
    })
    .await
    .expect("publisher and callback must complete");
}

/// Cancelling a reservation while the first callback is pending preserves the remaining recall.
/// Origin: Review of cancellation during external directory recall.
/// RFC: RFC 8881 §§10.9.4, 20.2.
#[tokio::test]
async fn cancelling_reservation_does_not_stop_pending_recalls() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let fs = MemFs::new();
        let root = fs.root();
        let server = NfsServer::builder(fs)
            .delegation_config(DelegationConfig {
                directory_delegations: true,
                recall_timeout: Duration::from_secs(30),
                ..DelegationConfig::default()
            })
            .build();
        let control = server.control_handle();
        let port = start_server_instance(server).await;
        let mut a = connect(port).await;
        let mut b = connect(port).await;
        let a_session = setup_named_session_with_callback(&mut a, b"recall-a", 0x4000_1022).await;
        let b_session = setup_named_session_with_callback(&mut b, b"recall-b", 0x4000_1023).await;
        let a_state = grant_root_directory_delegation(&mut a, &a_session, 1, 201, "a").await;
        let b_state = grant_root_directory_delegation(&mut b, &b_session, 1, 202, "b").await;

        let publisher = tokio::spawn({
            let control = control.clone();
            async move { control.reserve_directory_mutation(&root).await }
        });
        let (mut a_probe, mut b_probe) = ([0; 1], [0; 1]);
        let (first, first_session, first_state, second, second_session, second_state) =
            tokio::select! {
                ready = a.peek(&mut a_probe) => {
                    assert_eq!(ready.unwrap(), 1);
                    (&mut a, a_session, a_state, &mut b, b_session, b_state)
                }
                ready = b.peek(&mut b_probe) => {
                    assert_eq!(ready.unwrap(), 1);
                    (&mut b, b_session, b_state, &mut a, a_session, a_state)
                }
            };
        let callback = read_record(first).await;
        publisher.abort();
        assert!(matches!(publisher.await, Err(error) if error.is_cancelled()));
        let next = tokio::spawn(async move { control.reserve_directory_mutation(&root).await });

        reply_to_callback(first, callback).await;
        let callback = read_record(second).await;
        reply_to_callback(second, callback).await;
        for (client, session, stateid) in [
            (first, first_session, first_state),
            (second, second_session, second_state),
        ] {
            write_delegreturn_call(client, 203, &session, &stateid).await;
            assert_compound_final_op_ok(&mut read_record(client).await, 2, OP_DELEGRETURN);
        }
        drop(next.await.unwrap().unwrap());
    })
    .await
    .expect("both callbacks and the next reservation must complete before the recall timeout");
}

/// A paused NFS REMOVE prevents another client from acquiring a directory delegation.
/// Origin: In-band namespace mutation admission during backend I/O.
/// RFC: RFC 8881 §§10.9.4, 18.25, 18.39.
#[tokio::test]
async fn remove_holds_reservation_during_backend_apply() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let inner = MemFs::new();
        let _ = inner
            .create(
                &RequestContext::anonymous(),
                &inner.root(),
                "victim",
                directory(),
            )
            .await
            .unwrap();
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let server = NfsServer::builder(BlockingRemoveFs {
            inner,
            entered: entered.clone(),
            release: release.clone(),
        })
        .directory_delegations(true)
        .build();
        let port = start_server_instance(server).await;
        let mut writer = connect(port).await;
        let writer_session = setup_session_with_callback(&mut writer, 0x4000_1011).await;
        let mut reader = connect(port).await;
        let reader_session = setup_session_with_callback(&mut reader, 0x4000_1012).await;
        let paused = entered.notified();
        let ops = encode_compound(
            "paused-remove",
            &[
                &encode_sequence(&writer_session, 1, 0),
                &encode_putrootfh(),
                &encode_remove("victim"),
            ],
        );
        write_rpc_call(&mut writer, 901, 1, &ops).await;
        paused.await;
        assert_reserved(&mut reader, &reader_session, 1).await;
        release.notify_one();
        assert_compound_final_op_ok(&mut read_record(&mut writer).await, 3, OP_REMOVE);
        let _ =
            grant_root_directory_delegation(&mut reader, &reader_session, 2, 902, "after-remove")
                .await;
    })
    .await
    .expect("remove and grant must complete");
}

/// External recall can precede the grant reply and identifies its precise forechannel request.
/// Origin: Shared-directory grant and callback ordering across concurrent publishers.
/// RFC: RFC 8881 §§2.10.6.3, 20.9.
#[tokio::test]
async fn callback_identifies_grant_before_compound_reply() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let inner = MemFs::new();
        let root = inner.root();
        let _ = inner
            .create(&RequestContext::anonymous(), &root, "victim", directory())
            .await
            .unwrap();
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let server = NfsServer::builder(BlockingRemoveFs {
            inner,
            entered: entered.clone(),
            release: release.clone(),
        })
        .directory_delegations(true)
        .build();
        let control = server.control_handle();
        let port = start_server_instance(server).await;
        let mut client = connect(port).await;
        let session = setup_session_with_callback(&mut client, 0x4000_1020).await;
        let ops = encode_compound(
            "grant-then-block",
            &[
                &encode_sequence(&session, 1, 0),
                &encode_putrootfh(),
                &encode_get_dir_delegation(),
                &encode_remove("victim"),
            ],
        );
        let paused = entered.notified();
        write_rpc_call(&mut client, 400, 1, &ops).await;
        paused.await;
        let publisher =
            tokio::spawn(async move { control.reserve_directory_mutation(&root).await });
        let callback = read_record(&mut client).await;
        assert_eq!(rpc_record_type(&callback).1, MsgType::Call);
        let delayed = reply_to_referring_callback(&mut client, callback, NfsStat4::Delay).await;
        let retry = read_record(&mut client).await;
        release.notify_one();
        let reply = read_record(&mut client).await;
        assert_eq!(rpc_record_type(&reply), (400, MsgType::Reply));
        let (call, stateid) = reply_to_referring_callback(&mut client, retry, NfsStat4::Ok).await;
        assert_eq!(delayed, (call, stateid));
        assert_eq!(
            call,
            ReferringCall {
                sessionid: session,
                sequenceid: 1,
                slotid: 0
            }
        );
        write_delegreturn_call(&mut client, 401, &session, &stateid).await;
        assert_compound_final_op_ok(&mut read_record(&mut client).await, 2, OP_DELEGRETURN);
        drop(publisher.await.unwrap().unwrap());
    })
    .await
    .unwrap();
}

/// A namespace change recalls the other NFS server's holder while preserving the origin client's grant.
/// Origin: Multiple frontends over one storage-owned cache domain.
/// RFC: RFC 8881 §§10.9.4, 18.39.
#[tokio::test]
async fn shared_storage_recalls_other_nfs_server() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let fs = std::sync::Arc::new(MemFs::with_cache_domain());
        let first = start_server_instance(
            NfsServer::builder_shared(fs.clone())
                .directory_delegations(true)
                .build(),
        )
        .await;
        let other = start_server_instance(
            NfsServer::builder_shared(fs)
                .directory_delegations(true)
                .build(),
        )
        .await;
        let mut writer = connect(first).await;
        let mut reader = connect(other).await;
        let w = setup_session_with_callback(&mut writer, 0x4000_1021).await;
        let r = setup_session_with_callback(&mut reader, 0x4000_1021).await;
        let _own = grant_root_directory_delegation(&mut writer, &w, 1, 4, "own").await;
        let old = grant_root_directory_delegation(&mut reader, &r, 1, 4, "other").await;
        let ops = encode_compound(
            "shared-create",
            &[
                &encode_sequence(&w, 2, 0),
                &encode_putrootfh(),
                &encode_create_dir("published"),
            ],
        );
        write_rpc_call(&mut writer, 402, 1, &ops).await;
        let callback = read_record(&mut reader).await;
        reply_to_callback(&mut reader, callback).await;
        write_delegreturn_call(&mut reader, 403, &r, &old).await;
        assert_compound_final_op_ok(&mut read_record(&mut reader).await, 2, OP_DELEGRETURN);
        assert_compound_final_op_ok(&mut read_record(&mut writer).await, 3, OP_CREATE);
    })
    .await
    .unwrap();
}
