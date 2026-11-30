//! Storage-object admission for cache grants and publication.
use crate::FsResult;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;

/// Prevents conflicting cache grants on a storage object until the publisher drops this guard.
/// Move it into any background task that can publish after its caller is cancelled.
#[must_use = "keep the reservation until publication is visible or definitively aborted"]
pub struct CacheMutation<H: Eq + Hash> {
    _admission: Option<Admission<H>>,
}

/// Reservation returned by the NFS directory mutation API.
pub type DirectoryMutation<H> = CacheMutation<H>;

impl<H: Eq + Hash> CacheMutation<H> {
    pub(super) fn inactive() -> Self {
        Self { _admission: None }
    }
}

#[derive(Default)]
struct Activity {
    grants: usize,
    mutations: usize,
    // Dropping the sender wakes every publisher waiting for earlier grants.
    drained: Option<watch::Sender<()>>,
}

pub(super) struct ObjectReservations<H>(Mutex<HashMap<H, Activity>>);

impl<H: Eq + Hash + Clone> ObjectReservations<H> {
    pub(super) fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    pub(super) fn try_grant(self: &Arc<Self>, handle: H) -> Option<Admission<H>> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.entry(handle.clone()).or_default();
        if entry.mutations != 0 {
            return None;
        }
        entry.grants += 1;
        Some(Admission {
            table: self.clone(),
            handle,
            kind: Kind::Grant,
        })
    }

    pub(super) async fn reserve(self: &Arc<Self>, handle: H) -> CacheMutation<H> {
        let wait = {
            let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let entry = entries.entry(handle.clone()).or_default();
            entry.mutations += 1;
            (entry.grants != 0).then(|| {
                entry
                    .drained
                    .get_or_insert_with(|| watch::channel(()).0)
                    .subscribe()
            })
        };
        let reservation = CacheMutation {
            _admission: Some(Admission {
                table: self.clone(),
                handle,
                kind: Kind::Mutation,
            }),
        };
        if let Some(mut wait) = wait {
            // All grants that started before the reservation have registered or aborted.
            let _ = wait.changed().await;
        }
        reservation
    }
}

enum Kind {
    Grant,
    Mutation,
}

pub(super) struct Admission<H: Eq + Hash> {
    table: Arc<ObjectReservations<H>>,
    handle: H,
    kind: Kind,
}

impl<H: Eq + Hash> Drop for Admission<H> {
    fn drop(&mut self) {
        let mut entries = self.table.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries.get_mut(&self.handle) {
            match self.kind {
                Kind::Grant => {
                    entry.grants -= 1;
                    if entry.grants == 0 {
                        drop(entry.drained.take());
                    }
                }
                Kind::Mutation => entry.mutations -= 1,
            }
            if entry.grants == 0 && entry.mutations == 0 {
                let _ = entries.remove(&self.handle);
            }
        }
    }
}

/// Storage-owned admission shared by every export of the same mutable objects.
/// Advertise this instance only when every publisher reserves all affected handles
/// before making its changes visible. Handles must include the storage generation.
pub struct CacheDomain<H: Eq + Hash> {
    pub(super) table: Arc<ObjectReservations<H>>,
    directories: Mutex<Vec<Weak<dyn DirectoryRecall<H>>>>,
    readers: Mutex<HashMap<H, Vec<Weak<Subscription<H>>>>>,
}

#[async_trait::async_trait]
pub(super) trait DirectoryRecall<H>: Send + Sync {
    async fn recall(&self, handle: &H) -> FsResult<()>;
}

impl<H: Clone + Eq + Hash> Default for CacheDomain<H> {
    fn default() -> Self {
        Self {
            table: Arc::new(ObjectReservations::new()),
            directories: Mutex::default(),
            readers: Mutex::default(),
        }
    }
}

impl<H: Clone + Eq + Hash> CacheDomain<H> {
    pub(super) fn observe(&self, target: Weak<dyn DirectoryRecall<H>>) {
        let mut observers = self.directories.lock().unwrap_or_else(|e| e.into_inner());
        observers.retain(|entry| entry.strong_count() != 0);
        observers.push(target);
    }

    /// Admit a file read-cache grant before sampling its metadata.
    pub fn try_read_grant(self: &Arc<Self>, handle: H) -> Option<ReadCacheGrant<H>> {
        Some(ReadCacheGrant {
            admission: self.table.try_grant(handle)?,
            domain: self.clone(),
        })
    }

    /// Fence grants and break current cache rights. Hold the guard until the
    /// transaction commits or aborts, including any detached publication.
    /// Acquire before storage locks that grant paths need.
    pub async fn reserve(&self, handle: &H) -> FsResult<CacheMutation<H>> {
        let guard = self.table.reserve(handle.clone()).await;
        let readers: Vec<_> = self
            .readers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(handle)
            .into_iter()
            .flatten()
            .filter_map(Weak::upgrade)
            .collect();
        if !readers.is_empty() {
            for reader in readers {
                reader.sent.call_once(|| (reader.recall)());
            }
            // Admission stays closed until the mutation guard drops. Every
            // subscription in this batch has now completed its break, including
            // one concurrently being broken by an overlapping publisher.
            let _ = self
                .readers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(handle);
        }
        let observers: Vec<_> = self
            .directories
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for observer in observers {
            observer.recall(handle).await?;
        }
        Ok(guard)
    }
}

/// Admission spanning metadata sampling and registration of a protocol read lease.
pub struct ReadCacheGrant<H: Eq + Hash> {
    admission: Admission<H>,
    domain: Arc<CacheDomain<H>>,
}

impl<H: Clone + Eq + Hash + Send + Sync + 'static> ReadCacheGrant<H> {
    /// Attach the original lease instance's break operation before releasing admission.
    /// Keep the returned subscription with the open until it closes.
    pub fn subscribe(self, recall: Arc<dyn Fn() + Send + Sync>) -> impl Send + Sync + 'static {
        let handle = self.admission.handle.clone();
        let subscription = Arc::new(Subscription {
            domain: Arc::downgrade(&self.domain),
            handle: handle.clone(),
            recall,
            sent: Default::default(),
        });
        self.domain
            .readers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(handle)
            .or_default()
            .push(Arc::downgrade(&subscription));
        subscription
    }
}

struct Subscription<H: Eq + Hash> {
    domain: Weak<CacheDomain<H>>,
    handle: H,
    recall: Arc<dyn Fn() + Send + Sync>,
    sent: std::sync::Once,
}
impl<H: Eq + Hash> Drop for Subscription<H> {
    fn drop(&mut self) {
        if let Some(domain) = self.domain.upgrade() {
            let mut all = domain.readers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entries) = all.get_mut(&self.handle) {
                entries.retain(|entry| entry.strong_count() != 0);
                if entries.is_empty() {
                    let _ = all.remove(&self.handle);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn overlapping_reservations_drain_grants_and_release_independently() {
        let table = Arc::new(ObjectReservations::new());
        let grant = table.try_grant(1);
        assert!(grant.is_some());
        let mut first = Box::pin(table.reserve(1));
        let mut cancelled = Box::pin(table.reserve(1));
        tokio::select! {
            biased;
            _ = &mut first => panic!("reservation missed the active grant"),
            _ = &mut cancelled => panic!("second reservation missed the active grant"),
            () = std::future::ready(()) => {}
        }
        assert!(table.try_grant(1).is_none());
        assert!(table.try_grant(2).is_some());
        drop(cancelled);
        assert!(table.try_grant(1).is_none());
        drop(grant);
        let first = first.await;
        let second = table.reserve(1).await;
        drop(first);
        assert!(table.try_grant(1).is_none());
        drop(second);
        assert!(table.try_grant(1).is_some());
        assert!(table.0.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    }
}
