use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tracing::{trace, warn};

use embednfs_proto::xdr::*;
use embednfs_proto::*;

use crate::fs::FileSystem;
use crate::session::{MAX_COMPOUND_OPERATIONS, SequenceReplay, SequenceReply};

use super::compound::{
    error_res_for_op, res_status, sequence_error_compound, sequence_only_compound,
};
use super::compound_limits::{
    CompoundReply, SEQUENCE_RESULT_SIZE, error_result_size, reply_header_size,
};
use super::{
    CONN_BUF_SIZE, Compound4Res, MAX_FRAGMENT_SIZE, NfsServer, RPC_FRAG_LEN_MASK,
    RPC_LAST_FRAGMENT, hex_bytes, replay_fingerprint,
};

pub(super) const MAX_SERVER_REQUESTS: usize = 256;
pub(super) const MAX_SERVER_CONNECTIONS: usize = 256;
pub(super) const MAX_DELEGATION_RETURNS: usize = 16;
const MAX_CONNECTION_REQUESTS: usize = 64;
const OUTBOUND_CAPACITY: usize = MAX_CONNECTION_REQUESTS + 2;

type RequestPermits = (OwnedSemaphorePermit, OwnedSemaphorePermit);

pub(super) struct OutboundRecord {
    pub(super) bytes: Bytes,
    // Keep the request admitted until the reply is written or discarded.
    pub(super) permits: Option<RequestPermits>,
    pub(super) flushed: Option<oneshot::Sender<()>>,
}

async fn admit_request(
    connection: &Arc<Semaphore>,
    server: &Arc<Semaphore>,
    callbacks_started: &mut watch::Receiver<bool>,
) -> Option<RequestPermits> {
    if let (Ok(connection), Ok(server)) = (
        connection.clone().try_acquire_owned(),
        server.clone().try_acquire_owned(),
    ) {
        return Some((connection, server));
    }

    tokio::select! {
        biased;
        _ = callbacks_started.wait_for(|started| *started) => None,
        permits = async {
            let connection = connection.clone().acquire_owned().await.ok()?;
            let server = server.clone().acquire_owned().await.ok()?;
            Some((connection, server))
        } => permits,
    }
}

fn callback_overload_reply(record: &Bytes) -> (Option<Bytes>, bool) {
    let mut src = record.clone();
    let Ok(call) = RpcCallHeader::decode(&mut src) else {
        return (None, false);
    };
    let mut response = BytesMut::new();
    if call.rpcvers == RPC_VERSION
        && call.prog == NFS_PROGRAM
        && call.vers == NFS_V4
        && call.proc_num == 1
        && let Ok((args, count)) = Compound4Args::decode_with_max_operations(&mut src, 4)
        && matches!(args.minorversion, 1 | 2)
        && matches!(args.argarray.first(), Some(NfsArgop4::Sequence(_)))
    {
        // Reserve separate, bounded capacity for returning recalled state.
        // Linux sends SEQUENCE, PUTFH, GETATTR, DELEGRETURN; other clients
        // omit the GETATTR.
        let returns_delegation = count == args.argarray.len()
            && matches!(
                args.argarray.as_slice(),
                [
                    NfsArgop4::Sequence(_),
                    NfsArgop4::Putfh(_),
                    NfsArgop4::DelegReturn(_)
                ] | [
                    NfsArgop4::Sequence(_),
                    NfsArgop4::Putfh(_),
                    NfsArgop4::Getattr(_),
                    NfsArgop4::DelegReturn(_)
                ]
            );
        encode_rpc_reply_accepted(&mut response, call.xid);
        sequence_error_compound(&args.tag, NfsStat4::Delay).encode(&mut response);
        return (Some(response.freeze()), returns_delegation);
    }
    encode_rpc_reply_system_err(&mut response, call.xid);
    (Some(response.freeze()), false)
}

#[expect(
    clippy::indexing_slicing,
    reason = "body_start is captured from the pre-encode length and response only grows afterward"
)]
fn replay_cache_entry(
    response: &BytesMut,
    body_start: usize,
    result: &Compound4Res,
    max_cached: usize,
) -> SequenceReply {
    if response.len() > max_cached
        && let Some(NfsResop4::Sequence(NfsStat4::Ok, Some(sequence))) = result.resarray.first()
    {
        let status = match result.resarray.get(1).map(res_status) {
            Some(status @ (NfsStat4::OpIllegal | NfsStat4::BadXdr | NfsStat4::Notsupp)) => status,
            _ => NfsStat4::RetryUncachedRep,
        };
        return SequenceReply::Uncached(*sequence, status);
    }
    SequenceReply::Encoded(Bytes::copy_from_slice(&response[body_start..]))
}

impl<F: FileSystem> NfsServer<F> {
    #[expect(
        clippy::indexing_slicing,
        reason = "fragment lengths and replay body offsets are validated before slicing"
    )]
    pub(super) async fn handle_connection(
        self: &std::sync::Arc<Self>,
        stream: TcpStream,
    ) -> std::io::Result<()> {
        let connection_id = self.state.alloc_connection_id();
        let (mut reader, writer) = stream.into_split();
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        let mut callbacks_started = self
            .backchannels
            .register_connection(connection_id, outbound_tx.clone());
        let writer_task = tokio::spawn(async move { write_records(writer, outbound_rx).await });
        let connection_requests = Arc::new(Semaphore::new(MAX_CONNECTION_REQUESTS));
        let delegation_returns = Arc::new(Semaphore::new(1));

        let mut read_result = Ok(());
        loop {
            let mut record = BytesMut::with_capacity(CONN_BUF_SIZE);
            let mut close_connection = false;

            loop {
                let mut header = [0u8; 4];
                match reader.read_exact(&mut header).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        read_result = Ok(());
                        break;
                    }
                    Err(e) => {
                        read_result = Err(e);
                        break;
                    }
                }
                let header_val = u32::from_be_bytes(header);
                let last_fragment = (header_val & RPC_LAST_FRAGMENT) != 0;
                let frag_len = (header_val & RPC_FRAG_LEN_MASK) as usize;

                if frag_len > MAX_FRAGMENT_SIZE {
                    warn!("Fragment too large: {frag_len}");
                    close_connection = true;
                    break;
                }

                let record_len = record.len();
                let new_len = match record_len.checked_add(frag_len) {
                    Some(len) if len <= MAX_FRAGMENT_SIZE => len,
                    _ => {
                        warn!(
                            "RPC record exceeds configured limit: current={}, incoming={}",
                            record_len, frag_len
                        );
                        close_connection = true;
                        break;
                    }
                };
                record.resize(new_len, 0);
                if let Err(e) = reader.read_exact(&mut record[record_len..new_len]).await {
                    read_result = Err(e);
                    break;
                }

                if last_fragment {
                    break;
                }
            }

            if read_result.is_err() || close_connection || record.is_empty() {
                break;
            }

            let record = record.freeze();
            if rpc_message_type(&record) == Some(MsgType::Reply) {
                if !self.backchannels.handle_reply(connection_id, record) {
                    warn!("unexpected RPC reply on connection {connection_id}");
                }
                continue;
            }

            // Pause ordinary forechannels while capacity is exhausted. A
            // connection carrying recalls must keep reading callback replies.
            let permits = match admit_request(
                &connection_requests,
                &self.active_requests,
                &mut callbacks_started,
            )
            .await
            {
                Some(permits) => permits,
                None => {
                    let (reply, returns_delegation) = callback_overload_reply(&record);
                    let permits = returns_delegation
                        .then(|| {
                            Some((
                                delegation_returns.clone().try_acquire_owned().ok()?,
                                self.active_delegation_returns
                                    .clone()
                                    .try_acquire_owned()
                                    .ok()?,
                            ))
                        })
                        .flatten();
                    if let Some(permits) = permits {
                        permits
                    } else {
                        if let Some(bytes) = reply {
                            // Keep at most one unadmitted reply per connection.
                            let (flushed, written) = oneshot::channel();
                            if outbound_tx
                                .send(OutboundRecord {
                                    bytes,
                                    permits: None,
                                    flushed: Some(flushed),
                                })
                                .await
                                .is_err()
                                || written.await.is_err()
                            {
                                break;
                            }
                        }
                        continue;
                    }
                }
            };
            let server = self.clone();
            let response_tx = outbound_tx.clone();
            std::mem::drop(tokio::spawn(async move {
                let Some(response) = server.process_rpc_message(record, connection_id).await else {
                    return;
                };
                let _ = response_tx
                    .send(OutboundRecord {
                        bytes: response,
                        permits: Some(permits),
                        flushed: None,
                    })
                    .await;
            }));
        }

        self.backchannels.unregister_connection(connection_id);
        self.state.remove_connection(connection_id).await;
        drop(outbound_tx);
        match writer_task.await {
            Ok(Ok(())) => {}
            Err(e) if e.is_cancelled() => {}
            Ok(Err(e)) => warn!("writer failed for connection {connection_id}: {e}"),
            Err(e) => warn!("writer task failed for connection {connection_id}: {e}"),
        }
        read_result
    }

    pub(super) async fn process_rpc_message(
        &self,
        data: Bytes,
        connection_id: u64,
    ) -> Option<Bytes> {
        trace!("RPC request bytes={} hex={}", data.len(), hex_bytes(&data));
        let request_size = data.len();
        let mut src = data;

        let call = match RpcCallHeader::decode(&mut src) {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to decode RPC header: {e}");
                return None;
            }
        };

        let mut response = BytesMut::with_capacity(8192);

        if call.rpcvers != RPC_VERSION {
            encode_rpc_reply_prog_mismatch(&mut response, call.xid, RPC_VERSION, RPC_VERSION);
            return Some(response.freeze());
        }

        if call.prog != NFS_PROGRAM {
            encode_rpc_reply_prog_mismatch(&mut response, call.xid, NFS_PROGRAM, NFS_PROGRAM);
            return Some(response.freeze());
        }

        if call.vers != NFS_V4 {
            encode_rpc_reply_prog_mismatch(&mut response, call.xid, NFS_V4, NFS_V4);
            return Some(response.freeze());
        }

        // RPC NULL is the standard no-op probe and does not require auth.
        if call.proc_num == 0 {
            encode_rpc_reply_accepted(&mut response, call.xid);
            return Some(response.freeze());
        }

        if let Err(auth) = self.validate_rpc_auth(&call) {
            encode_rpc_reply_auth_error(&mut response, call.xid, auth);
            return Some(response.freeze());
        }

        match call.proc_num {
            1 => {
                let compound_payload = src.clone();
                match Compound4Args::decode_with_max_operations(
                    &mut src,
                    MAX_COMPOUND_OPERATIONS as usize,
                ) {
                    Ok((args, operation_count)) => {
                        if args.minorversion == 0 && operation_count > args.argarray.len() {
                            // NFSv4.0 has no compound-wide operation limit error.
                            encode_rpc_reply_system_err(&mut response, call.xid);
                            return Some(response.freeze());
                        }
                        encode_rpc_reply_accepted(&mut response, call.xid);
                        let request_ctx = Self::request_context(&call.cred);
                        let rpc_header_size = response.len();
                        let header_size = reply_header_size(rpc_header_size, &args.tag);
                        let mut replay_token = None;
                        let prepared_sequence = if matches!(args.minorversion, 1 | 2) {
                            match args.argarray.first() {
                                Some(NfsArgop4::Sequence(seq_args)) => {
                                    let fingerprint =
                                        replay_fingerprint(&call.cred, &compound_payload);
                                    match self
                                        .state
                                        .prepare_sequence(
                                            seq_args,
                                            fingerprint,
                                            connection_id,
                                            operation_count,
                                            request_size,
                                            header_size
                                                + SEQUENCE_RESULT_SIZE
                                                + args.argarray.get(1).map_or(0, error_result_size),
                                        )
                                        .await
                                    {
                                        SequenceReplay::Execute(res, token) => {
                                            replay_token = Some(token);
                                            Some(NfsResop4::Sequence(NfsStat4::Ok, Some(res)))
                                        }
                                        SequenceReplay::Replay(cached) => {
                                            match cached {
                                                SequenceReply::Encoded(body) => {
                                                    response.extend_from_slice(&body)
                                                }
                                                SequenceReply::Uncached(sequence, status) => {
                                                    let mut result =
                                                        sequence_only_compound(&args.tag, sequence);
                                                    if let Some(next) = args.argarray.get(1) {
                                                        result.status = status;
                                                        result
                                                            .resarray
                                                            .push(error_res_for_op(next, status));
                                                    }
                                                    result.encode(&mut response);
                                                }
                                            }
                                            return Some(response.freeze());
                                        }
                                        SequenceReplay::StatusOnly(res) => {
                                            let result = sequence_only_compound(&args.tag, res);
                                            result.encode(&mut response);
                                            return Some(response.freeze());
                                        }
                                        SequenceReplay::Error(status) => {
                                            let result = sequence_error_compound(&args.tag, status);
                                            result.encode(&mut response);
                                            return Some(response.freeze());
                                        }
                                    }
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };

                        let body_start = response.len();
                        let mut reply = CompoundReply::new(
                            &mut response,
                            &args.tag,
                            args.minorversion,
                            replay_token.as_ref().map(|token| token.reply_limits),
                        );
                        let result = self
                            .handle_compound(
                                args,
                                operation_count,
                                prepared_sequence,
                                &request_ctx,
                                connection_id,
                                &mut reply,
                            )
                            .await;
                        reply.finish(result.status, result.resarray.len());
                        if let Some(token) = replay_token {
                            let cached = replay_cache_entry(
                                &response,
                                body_start,
                                &result,
                                token.max_cached,
                            );
                            if let Err(status) = self.state.finish_sequence(token, cached).await {
                                warn!("Failed to finalize replay cache entry: {status:?}");
                            }
                        }
                    }
                    Err(e) => {
                        warn!("Failed to decode COMPOUND: {e}");
                        encode_rpc_reply_accepted(&mut response, call.xid);
                        Compound4Res {
                            status: NfsStat4::BadXdr,
                            tag: String::new(),
                            resarray: vec![],
                        }
                        .encode(&mut response);
                    }
                }
            }
            _ => encode_rpc_reply_proc_unavail(&mut response, call.xid),
        }

        let response = response.freeze();
        trace!(
            "RPC response xid={} bytes={} hex={}",
            call.xid,
            response.len(),
            hex_bytes(&response)
        );
        Some(response)
    }
}

fn rpc_message_type(record: &Bytes) -> Option<MsgType> {
    let mut src = record.clone();
    let _xid = u32::decode(&mut src).ok()?;
    MsgType::decode(&mut src).ok()
}

#[expect(
    clippy::expect_used,
    reason = "each outbound fragment must fit the RFC 5531 fragment length field"
)]
async fn write_records(
    writer: tokio::net::tcp::OwnedWriteHalf,
    mut outbound_rx: mpsc::Receiver<OutboundRecord>,
) -> std::io::Result<()> {
    let mut writer = BufWriter::with_capacity(CONN_BUF_SIZE, writer);
    while let Some(OutboundRecord {
        bytes: mut response,
        permits: _permits,
        flushed,
    }) = outbound_rx.recv().await
    {
        while !response.is_empty() {
            let frag_len = response.len().min(MAX_FRAGMENT_SIZE);
            let last_fragment = frag_len == response.len();
            let fragment = response.split_to(frag_len);
            let resp_len = u32::try_from(fragment.len())
                .ok()
                .filter(|len| *len <= RPC_FRAG_LEN_MASK)
                .expect("response exceeds RPC fragment limit");
            let resp_len = if last_fragment {
                resp_len | RPC_LAST_FRAGMENT
            } else {
                resp_len
            };
            writer.write_all(&resp_len.to_be_bytes()).await?;
            writer.write_all(&fragment).await?;
        }
        writer.flush().await?;
        if let Some(flushed) = flushed {
            let _ = flushed.send(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_waits_for_global_capacity() {
        let connection = Arc::new(Semaphore::new(1));
        let server = Arc::new(Semaphore::new(0));
        let (_tx, mut rx) = watch::channel(false);
        let waiting = admit_request(&connection, &server, &mut rx);
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("request bypassed global capacity"),
            () = std::future::ready(()) => {}
        }
        server.add_permits(1);
        assert!(waiting.await.is_some());
    }

    #[tokio::test]
    async fn starting_a_callback_unblocks_the_record_reader() {
        let connection = Arc::new(Semaphore::new(0));
        let server = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = watch::channel(false);
        let waiting = admit_request(&connection, &server, &mut rx);
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("request bypassed connection capacity before any callback"),
            () = std::future::ready(()) => {}
        }
        let _ = tx.send_replace(true);
        assert!(waiting.await.is_none());
        assert_eq!(server.available_permits(), 1);
    }

    fn compound_record(ops: &[u32]) -> Bytes {
        let mut record = BytesMut::new();
        let null = OpaqueAuth::null();
        encode_rpc_call(&mut record, 7, NFS_PROGRAM, NFS_V4, 1, &null, &null);
        "".to_string().encode(&mut record);
        1u32.encode(&mut record);
        (ops.len() as u32).encode(&mut record);
        for &op in ops {
            op.encode(&mut record);
            match op {
                OP_SEQUENCE => {
                    record.extend_from_slice(&[0; 16]);
                    for value in [1u32, 0, 0, 0] {
                        value.encode(&mut record);
                    }
                }
                OP_PUTFH => Bytes::from_static(&[1; 8]).encode(&mut record),
                OP_GETATTR => [1u32, 0].iter().for_each(|word| word.encode(&mut record)),
                _ => Stateid4::default().encode(&mut record),
            }
        }
        record.freeze()
    }

    #[test]
    fn delegation_return_forms_use_reserved_capacity() {
        let returns = |ops: &[u32]| callback_overload_reply(&compound_record(ops)).1;
        assert!(returns(&[OP_SEQUENCE, OP_PUTFH, OP_DELEGRETURN]));
        // Linux adds GETATTR before DELEGRETURN.
        assert!(returns(&[
            OP_SEQUENCE,
            OP_PUTFH,
            OP_GETATTR,
            OP_DELEGRETURN
        ]));
        assert!(!returns(&[OP_SEQUENCE, OP_PUTFH, OP_GETATTR]));
        assert!(!returns(&[
            OP_SEQUENCE,
            OP_PUTFH,
            OP_GETATTR,
            OP_DELEGRETURN,
            OP_GETATTR
        ]));
    }
}
