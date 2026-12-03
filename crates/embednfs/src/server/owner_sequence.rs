use embednfs_proto::{Clientid4, NfsArgop4, NfsResop4};

use crate::fs::{FileSystem, RequestContext};
use crate::session::PendingOwnerSequence;

use super::NfsServer;
use super::compound::{CompoundExecutionState, error_res_for_op};

impl<F: FileSystem> NfsServer<F> {
    pub(super) async fn handle_sequenced_op(
        &self,
        op: &NfsArgop4,
        state: &mut CompoundExecutionState,
        request_ctx: &RequestContext,
        connection_id: u64,
        sequence_clientid: Option<Clientid4>,
    ) -> (NfsResop4, Option<PendingOwnerSequence>) {
        let mut pending = None;
        if state.minorversion == 0
            && let Some(fh) = &state.current_fh
        {
            match self.state.begin_owner_sequence(op, request_ctx, fh).await {
                Ok(Some(sequence)) => match sequence.replay() {
                    Ok(Some((reply, output_fh))) => {
                        state.current_fh = output_fh;
                        return (reply, None);
                    }
                    Ok(None) => pending = Some(sequence),
                    Err(status) => return (error_res_for_op(op, status), None),
                },
                Ok(None) => {}
                Err(status) => return (error_res_for_op(op, status), None),
            }
        }
        let result = self
            .handle_op(op, state, request_ctx, connection_id, sequence_clientid)
            .await;
        (result, pending)
    }
}
