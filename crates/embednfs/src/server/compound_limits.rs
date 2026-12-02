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

pub(super) struct ReplyBudget {
    limits: ReplyLimits,
    oversized_response: NfsStat4,
    used: usize,
    scratch: BytesMut,
}

impl ReplyBudget {
    pub(super) fn new(limits: ReplyLimits, header_size: usize) -> Self {
        Self {
            limits,
            oversized_response: NfsStat4::RepTooBig,
            used: header_size,
            scratch: BytesMut::new(),
        }
    }

    pub(super) fn for_v4_0(header_size: usize) -> Self {
        let mut budget = Self::new(
            ReplyLimits {
                max_response: super::MAX_LEGACY_REPLY_SIZE,
                max_cached: None,
            },
            header_size,
        );
        budget.oversized_response = NfsStat4::Resource;
        budget
    }

    fn check_size(&self, size: usize) -> Result<(), NfsStat4> {
        self.limits.check(size).map_err(|status| match status {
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
        self.check_size(self.used + size + next_error)
    }

    pub(super) fn accept_result(
        &mut self,
        result: &NfsResop4,
        next_error: usize,
    ) -> Result<(), NfsStat4> {
        let size = match result {
            // Avoid copying large payloads just to measure their wire size.
            NfsResop4::Read(NfsStat4::Ok, Some(read)) => {
                OP_HEADER_SIZE + 4 + xdr_opaque_len(read.data.len())
            }
            NfsResop4::Getxattr(NfsStat4::Ok, Some(value)) => {
                OP_HEADER_SIZE + xdr_opaque_len(value.len())
            }
            NfsResop4::Readdir(NfsStat4::Ok, Some(page)) => {
                OP_HEADER_SIZE + 8 + readdir_resok_len(&page.entries, page.eof)
            }
            _ => {
                self.scratch.clear();
                result.encode(&mut self.scratch);
                self.scratch.len()
            }
        };
        self.check_size(self.used + size + next_error)?;
        self.used += size;
        Ok(())
    }
}
