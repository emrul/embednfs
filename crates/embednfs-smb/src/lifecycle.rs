//! Per-object serialization for backends with publish-on-close behavior.
use embednfs::{FileSystem, FsResult, RequestContext};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Default)]
struct Slot {
    active: Arc<AsyncMutex<usize>>,
    registrations: usize,
}
type Counts<H> = Arc<Mutex<HashMap<H, Slot>>>;

type Pending<F> = Mutex<HashMap<usize, Weak<Close<F>>>>;

pub(crate) struct Writers<F: FileSystem> {
    counts: Counts<F::Handle>,
    pending: Arc<Pending<F>>,
}

impl<F: FileSystem> Default for Writers<F> {
    fn default() -> Self {
        Self {
            counts: Arc::default(),
            pending: Arc::default(),
        }
    }
}

impl<F: FileSystem> Writers<F> {
    /// With new writers fenced, finish every registered writer, including detached closes.
    pub(crate) async fn finish_all(&self) -> FsResult<()> {
        let pending: Vec<_> = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        let mut result = Ok(());
        for close in pending {
            let completed = close.finish().await;
            result = result.and(completed);
        }
        result
    }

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
            let mut map = self.counts.lock().unwrap_or_else(|p| p.into_inner());
            let slot = map.entry(handle.clone()).or_default();
            slot.registrations += 1;
            slot.active.clone()
        };
        let registration = Registration {
            map: self.counts.clone(),
            handle: handle.clone(),
            count,
        };
        {
            let mut active = registration.count.lock().await;
            hooks.on_open(ctx, handle, true).await?;
            *active += 1;
        }
        let close = Arc::new(Close {
            registration,
            fs: fs.clone(),
            context: ctx.clone(),
            result: Default::default(),
            pending: self.pending.clone(),
        });
        let _ = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(Arc::as_ptr(&close) as usize, Arc::downgrade(&close));
        Ok(Some(Writer(Some(close))))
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

struct Close<F: FileSystem> {
    registration: Registration<F::Handle>,
    fs: Arc<F>,
    context: Arc<RequestContext>,
    result: tokio::sync::OnceCell<FsResult<()>>,
    pending: Arc<Pending<F>>,
}

impl<F: FileSystem> Close<F> {
    async fn finish(&self) -> FsResult<()> {
        *self
            .result
            .get_or_init(|| async {
                let mut count = self.registration.count.lock().await;
                *count -= 1;
                if let Some(hooks) = self.fs.open_lifecycle() {
                    hooks
                        .on_close(&self.context, &self.registration.handle, *count == 0)
                        .await?;
                }
                Ok(())
            })
            .await
    }
}

impl<F: FileSystem> Drop for Close<F> {
    fn drop(&mut self) {
        let key = std::ptr::from_ref(self) as usize;
        let _ = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
    }
}

pub(crate) struct Writer<F: FileSystem>(Option<Arc<Close<F>>>);

impl<F: FileSystem> Writer<F> {
    fn finish(&mut self) -> Option<tokio::task::JoinHandle<FsResult<()>>> {
        let close = self.0.take()?;
        Some(tokio::spawn(async move { close.finish().await }))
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
