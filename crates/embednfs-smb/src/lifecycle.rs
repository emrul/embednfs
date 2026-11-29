//! Per-object serialization for backends with publish-on-close behavior.
use embednfs::{FileSystem, FsResult, RequestContext};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Default)]
struct Slot {
    active: Arc<AsyncMutex<usize>>,
    registrations: usize,
}
type Counts<H> = Arc<Mutex<HashMap<H, Slot>>>;

pub(crate) struct Writers<F: FileSystem>(Counts<F::Handle>);

impl<F: FileSystem> Default for Writers<F> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<F: FileSystem> Writers<F> {
    pub(crate) async fn open(
        &self,
        fs: &Arc<F>,
        ctx: &Arc<RequestContext>,
        handle: &F::Handle,
    ) -> FsResult<Option<Writer<F>>> {
        let Some(hooks) = fs.open_lifecycle() else {
            return Ok(None);
        };
        let count = {
            let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
            let slot = map.entry(handle.clone()).or_default();
            slot.registrations += 1;
            slot.active.clone()
        };
        let registration = Registration {
            map: self.0.clone(),
            handle: handle.clone(),
            count,
        };
        {
            let mut active = registration.count.lock().await;
            hooks.on_open(ctx, handle, true).await?;
            *active += 1;
        }
        Ok(Some(Writer(Some((registration, fs.clone(), ctx.clone())))))
    }
}

struct Registration<H: Clone + Eq + std::hash::Hash> {
    map: Counts<H>,
    handle: H,
    count: Arc<AsyncMutex<usize>>,
}

impl<H: Clone + Eq + std::hash::Hash> Drop for Registration<H> {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = map.get_mut(&self.handle) {
            slot.registrations -= 1;
            if slot.registrations == 0 {
                let _ = map.remove(&self.handle);
            }
        }
    }
}

type WriterState<F> = (
    Registration<<F as FileSystem>::Handle>,
    Arc<F>,
    Arc<RequestContext>,
);
pub(crate) struct Writer<F: FileSystem>(Option<WriterState<F>>);

impl<F: FileSystem> Writer<F> {
    fn finish(&mut self) -> Option<tokio::task::JoinHandle<FsResult<()>>> {
        let (reg, fs, ctx) = self.0.take()?;
        Some(tokio::spawn(async move {
            let mut count = reg.count.lock().await;
            *count -= 1;
            if let Some(hooks) = fs.open_lifecycle() {
                hooks.on_close(&ctx, &reg.handle, *count == 0).await?;
            }
            Ok(())
        }))
    }

    pub(crate) async fn close(mut self) -> FsResult<()> {
        if let Some(job) = self.finish() {
            job.await.map_err(|_| embednfs::FsError::ServerFault)??;
        }
        Ok(())
    }
}

impl<F: FileSystem> Drop for Writer<F> {
    fn drop(&mut self) {
        // A cancelled CREATE, failed truncate or dropped CLOSE future releases its writer.
        drop(self.finish());
    }
}
