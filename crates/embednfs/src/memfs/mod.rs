//! In-memory reference backend for the filesystem API.

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use tokio::sync::RwLock;

use crate::fs::{Attrs, ObjectType};

mod commit;
mod core;
mod hardlinks;
mod helpers;
mod state;
mod symlinks;
#[cfg(test)]
mod tests;
mod xattrs;

use state::{Inode, InodeData, MemFsInner};

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// In-memory filesystem implementation used by tests and examples.
pub struct MemFs {
    cache: Option<std::sync::Arc<crate::CacheDomain<u64>>>,
    inner: RwLock<MemFsInner>,
    next_id: AtomicU64,
    next_change: AtomicU64,
}

impl MemFs {
    /// Create a filesystem whose storage transactions participate in shared cache invalidation.
    pub fn with_cache_domain() -> Self {
        Self {
            cache: Some(Default::default()),
            ..Self::new()
        }
    }

    async fn reserve(
        &self,
        object: &u64,
    ) -> crate::FsResult<Option<crate::DirectoryMutation<u64>>> {
        match &self.cache {
            Some(cache) => Ok(Some(cache.reserve(object).await?)),
            None => Ok(None),
        }
    }

    // Recheck the names after recall. A concurrent rename may have changed which
    // inodes the transaction will touch while the storage lock was released.
    async fn namespace_write(
        &self,
        names: &[(u64, &str)],
    ) -> crate::FsResult<(
        tokio::sync::RwLockWriteGuard<'_, MemFsInner>,
        Vec<crate::DirectoryMutation<u64>>,
    )> {
        let Some(cache) = &self.cache else {
            return Ok((self.inner.write().await, Vec::new()));
        };
        let affected = |inner: &MemFsInner| {
            let mut ids = Vec::new();
            for &(parent, name) in names {
                ids.push(parent);
                if let Some(Inode {
                    data: InodeData::Directory(entries),
                    ..
                }) = inner.inodes.get(&parent)
                    && let Some(child) = entries.get(name)
                {
                    ids.push(*child);
                }
            }
            ids.sort_unstable();
            ids.dedup();
            ids
        };
        loop {
            let before = {
                let inner = self.inner.read().await;
                affected(&inner)
            };
            let mut guards = Vec::with_capacity(before.len());
            for id in &before {
                guards.push(cache.reserve(id).await?);
            }
            let inner = self.inner.write().await;
            if before == affected(&inner) {
                return Ok((inner, guards));
            }
        }
    }

    /// Creates a new empty in-memory filesystem.
    pub fn new() -> Self {
        let mut inodes = HashMap::new();
        let mut root_attrs = Attrs::new(ObjectType::Directory, 1);
        root_attrs.mode = 0o777;
        let _ = inodes.insert(
            1,
            Inode {
                attrs: root_attrs,
                parent: None,
                data: InodeData::Directory(Default::default()),
                xattrs: HashMap::new(),
            },
        );

        Self {
            cache: None,
            inner: RwLock::new(MemFsInner { inodes }),
            next_id: AtomicU64::new(2),
            next_change: AtomicU64::new(2),
        }
    }
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}
