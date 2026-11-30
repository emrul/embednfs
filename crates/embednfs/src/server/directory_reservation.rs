//! Per-directory admission for delegation grants and namespace publication.
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

/// Keeps new directory delegations fenced until the publisher drops this guard.
/// Move it into any background task that can publish after its caller is cancelled.
#[must_use = "keep the reservation until publication is visible or definitively aborted"]
pub struct DirectoryMutation<H: Eq + Hash> {
    _admission: Option<Admission<H>>,
}

impl<H: Eq + Hash> DirectoryMutation<H> {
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

pub(super) struct DirectoryReservations<H>(Mutex<HashMap<H, Activity>>);

impl<H: Eq + Hash + Clone> DirectoryReservations<H> {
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

    pub(super) async fn reserve(self: &Arc<Self>, handle: H) -> DirectoryMutation<H> {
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
        let reservation = DirectoryMutation {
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
    table: Arc<DirectoryReservations<H>>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn overlapping_reservations_drain_grants_and_release_independently() {
        let table = Arc::new(DirectoryReservations::new());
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
