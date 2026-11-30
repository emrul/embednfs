//! Generation-bound share management for embedders.
use crate::{Access, ConfigHandle, build_share, lifecycle::Writers, metadata::error};
use embednfs::{FileSystem, FsResult, RequestContext};
use smb_server::{RegisteredShare, SmbError, SmbResult};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{RwLock, RwLockReadGuard};

pub(crate) struct WriteAccess {
    enabled: AtomicBool,
    pub(crate) operations: RwLock<()>,
}

impl WriteAccess {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled: enabled.into(),
            operations: RwLock::new(()),
        }
    }

    pub(crate) fn allowed(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) async fn mutation(&self) -> SmbResult<RwLockReadGuard<'_, ()>> {
        let guard = self.operations.read().await;
        if self.allowed() {
            Ok(guard)
        } else {
            Err(SmbError::AccessDenied)
        }
    }
}

struct Generation<F: FileSystem> {
    registration: RegisteredShare,
    writes_finished: tokio::sync::OnceCell<FsResult<()>>,
    writes: Arc<WriteAccess>,
    writers: Arc<Writers<F>>,
}

impl<F: FileSystem> Generation<F> {
    async fn finish_writes(&self) -> FsResult<()> {
        *self
            .writes_finished
            .get_or_init(|| async {
                {
                    let _drained = self.writes.operations.write().await;
                    self.writes.enabled.store(false, Ordering::Release);
                }
                self.writers.finish_all().await
            })
            .await
    }
}

/// Control for exactly one registered filesystem export. Retain it until
/// withdrawal completes. A fresh registration is required to restore write access.
pub struct ManagedShare<F: FileSystem>(Arc<Generation<F>>);

/// Expose an admitted filesystem tree on a running SMB server. The caller
/// provisions the SMB user, sets `SmbServer::builder().require_signing(true)`,
/// and retains the filesystem grant through retirement. Registration fails before
/// accessing the tree if the server allows optional signing.
pub async fn register_filesystem_share<F: FileSystem>(
    config: &ConfigHandle,
    name: &str,
    user: &str,
    access: Access,
    fs: Arc<F>,
    root: F::Handle,
    context: RequestContext,
) -> SmbResult<ManagedShare<F>> {
    if !config.requires_signing() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed SMB shares require SmbServer::builder().require_signing(true)",
        )
        .into());
    }
    let read_caching = !access.allows_write() && fs.cache_domain().is_some();
    let (share, writes, writers) = build_share(name, user, access, fs, root, context).await?;
    let registration = config
        .register_share(share.leases(read_caching))
        .await
        .map_err(|e| SmbError::Io(std::io::Error::other(e)))?;
    Ok(ManagedShare(Arc::new(Generation {
        registration,
        writes_finished: Default::default(),
        writes,
        writers,
    })))
}

impl<F: FileSystem> ManagedShare<F> {
    /// Drain admitted mutations and finalize existing writers. Existing handles
    /// remain readable. A publication failure is returned with writes still fenced.
    pub async fn downgrade(&self) -> SmbResult<()> {
        let generation = self.0.clone();
        tokio::spawn(async move { generation.finish_writes().await })
            .await
            .map_err(|e| SmbError::Io(std::io::Error::other(e)))?
            .map_err(error)
    }

    /// Reject new operations, drain publications and retire handles and cursors.
    /// Cleanup runs to completion even when the waiter is cancelled.
    pub async fn retire(&self) -> SmbResult<()> {
        let generation = self.0.clone();
        generation.registration.stop_admission();
        tokio::spawn(async move {
            let result = generation.finish_writes().await;
            generation
                .registration
                .retire()
                .await
                .map_err(|e| SmbError::Io(std::io::Error::other(e)))?;
            result.map_err(error)
        })
        .await
        .map_err(|e| SmbError::Io(std::io::Error::other(e)))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embednfs::MemFs;

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions distinguish pending and fenced admissions."
    )]
    async fn cancelled_downgrade_waits_for_admitted_work_and_keeps_writes_fenced()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = crate::SmbServer::builder()
            .require_signing(true)
            .listen(([127, 0, 0, 1], 0).into())
            .user("editor", "fixture")
            .build()?;
        let fs = Arc::new(MemFs::new());
        let grant = Arc::new(
            register_filesystem_share(
                &server.config_handle(),
                "home",
                "editor",
                Access::ReadWrite,
                fs.clone(),
                fs.root(),
                RequestContext::anonymous(),
            )
            .await?,
        );
        let admitted = grant.0.writes.mutation().await?;
        let waiter = tokio::spawn({
            let grant = grant.clone();
            async move { grant.downgrade().await }
        });
        while grant.0.writes.operations.try_read().is_ok() {
            tokio::task::yield_now().await;
        }
        assert!(!waiter.is_finished());
        waiter.abort();
        drop(admitted);
        grant.downgrade().await?;
        assert!(grant.0.writes.mutation().await.is_err());
        grant.retire().await?;
        Ok(())
    }
}
