use bytes::BytesMut;
use embednfs_proto::xdr::XdrEncode;
use embednfs_proto::{NfsArgop4, NfsResop4, NfsStat4};

use crate::session::ReplyLimits;

use super::{readdir_resok_len, xdr_bitmap4_len, xdr_opaque_len};

const OP_HEADER_SIZE: usize = 8;
pub(super) const SEQUENCE_RESULT_SIZE: usize = OP_HEADER_SIZE + 16 + 5 * 4;

pub(super) fn error_result_size(op: &NfsArgop4) -> usize {
    // SETATTR includes an empty bitmap on error.
    OP_HEADER_SIZE + usize::from(matches!(op, NfsArgop4::Setattr(_))) * 4
}

pub(super) fn reply_header_size(rpc_header_size: usize, tag: &str) -> usize {
    rpc_header_size + 4 + xdr_opaque_len(tag.len()) + 4
}

pub(super) struct CompoundReply<'a> {
    wire: &'a mut BytesMut,
    status_offset: usize,
    count_offset: usize,
    limits: Option<ReplyLimits>,
    oversized_response: NfsStat4,
}

impl<'a> CompoundReply<'a> {
    pub(super) fn new(
        wire: &'a mut BytesMut,
        tag: &str,
        minorversion: u32,
        session_limits: Option<ReplyLimits>,
    ) -> Self {
        let status_offset = wire.len();
        NfsStat4::Ok.encode(wire);
        embednfs_proto::xdr::encode_opaque(wire, tag.as_bytes());
        let count_offset = wire.len();
        0u32.encode(wire);
        let (limits, oversized_response) = if minorversion == 0 {
            (
                Some(ReplyLimits {
                    max_response: super::MAX_LEGACY_REPLY_SIZE,
                    max_cached: None,
                }),
                NfsStat4::Resource,
            )
        } else {
            (session_limits, NfsStat4::RepTooBig)
        };
        Self {
            wire,
            status_offset,
            count_offset,
            limits,
            oversized_response,
        }
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "new writes both fixed-width fields before any operation is appended"
    )]
    pub(super) fn finish(self, status: NfsStat4, count: usize) {
        self.wire[self.status_offset..self.status_offset + 4]
            .copy_from_slice(&(status as u32).to_be_bytes());
        self.wire[self.count_offset..self.count_offset + 4]
            .copy_from_slice(&(count as u32).to_be_bytes());
    }

    pub(super) fn append_error(&mut self, result: &NfsResop4) {
        result.encode(self.wire);
    }

    fn check_size(&self, size: usize) -> Result<(), NfsStat4> {
        let Some(limits) = self.limits else {
            return Ok(());
        };
        limits.check(size).map_err(|status| match status {
            NfsStat4::RepTooBig => self.oversized_response,
            other => other,
        })
    }

    pub(super) fn check_operation(
        &self,
        op: &NfsArgop4,
        next_error: usize,
    ) -> Result<(), NfsStat4> {
        // A successful mutation must fit before we perform it. The sizes
        // include the operation number and status, and match the wire encoder.
        let size = match op {
            NfsArgop4::Sequence(_) => SEQUENCE_RESULT_SIZE,
            NfsArgop4::Close(_)
            | NfsArgop4::Lock(_)
            | NfsArgop4::Locku(_)
            | NfsArgop4::OpenConfirm(_)
            | NfsArgop4::OpenDowngrade(_)
            | NfsArgop4::SetClientId(_)
            | NfsArgop4::Write(_) => 24,
            NfsArgop4::Commit(_) => 16,
            NfsArgop4::Create(_) => 32,
            NfsArgop4::Link(_)
            | NfsArgop4::Remove(_)
            | NfsArgop4::Setxattr(_)
            | NfsArgop4::Removexattr(_) => 28,
            NfsArgop4::Rename(_) | NfsArgop4::GetDirDelegation => 48,
            NfsArgop4::Open(args) => {
                56 + usize::from(args.share_access & !embednfs_proto::OPEN4_SHARE_ACCESS_BOTH != 0)
                    * 4
            }
            NfsArgop4::Setattr(args) => {
                OP_HEADER_SIZE + xdr_bitmap4_len(&args.obj_attributes.attrmask)
            }
            _ => OP_HEADER_SIZE,
        };
        self.check_size(self.wire.len() + size + next_error)
    }

    pub(super) fn accept_result(
        &mut self,
        result: &NfsResop4,
        next_error: usize,
    ) -> Result<(), NfsStat4> {
        let start = self.wire.len();
        let size = match result {
            // Avoid copying large payloads just to measure their wire size.
            NfsResop4::Read(NfsStat4::Ok, Some(read)) => {
                OP_HEADER_SIZE + 4 + xdr_opaque_len(read.data.len())
            }
            NfsResop4::Getxattr(NfsStat4::Ok, Some(value)) => {
                OP_HEADER_SIZE + xdr_opaque_len(value.len())
            }
            NfsResop4::Getattr(NfsStat4::Ok, Some(attrs)) => {
                OP_HEADER_SIZE
                    + xdr_bitmap4_len(&attrs.attrmask)
                    + xdr_opaque_len(attrs.attr_vals.len())
            }
            NfsResop4::Readdir(NfsStat4::Ok, Some(page)) => {
                OP_HEADER_SIZE + 8 + readdir_resok_len(&page.entries, page.eof)
            }
            _ => {
                result.encode(self.wire);
                let check = self.check_size(self.wire.len() + next_error);
                if check.is_err() {
                    self.wire.truncate(start);
                }
                return check;
            }
        };
        self.check_size(start + size + next_error)?;
        result.encode(self.wire);
        Ok(())
    }
}
