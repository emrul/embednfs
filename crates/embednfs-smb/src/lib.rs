//! SMB shares backed by embednfs filesystem object handles.
//!
//! A share is rooted at one filesystem and runs with one storage principal.
//! Provision its SMB user on the server before serving it, and build the
//! server with `SmbServer::builder().require_signing(true)`:
//! nothing checks this until [`register_filesystem_share`], which rejects a
//! server that allows unsigned sessions.
//! Delete-on-close requires a nonzero file ID and an implementation of
//! [`FileSystem::remove_if_file_id`] so the identity check and unlink happen
//! in one backend transaction.

mod handle;
mod lifecycle;
mod managed;
mod metadata;
mod pattern;

use async_trait::async_trait;
use embednfs::{
    AccessMask, Attrs, CreateKind, CreateRequest, FileSystem, FsError, FsId, ObjectType,
    RenameMode, RequestContext, SetAttrs,
};
use handle::OpenFile;
use lifecycle::Writers;
use managed::WriteAccess;
pub use managed::{ManagedShare, register_filesystem_share};
use metadata::error;
pub use smb_server::{Access, ConfigHandle, Share, SmbError, SmbResult, SmbServer};
use smb_server::{
    BackendCapabilities, Handle, OpenAction, OpenIntent, OpenOptions, ShareBackend, SmbPath,
    VolumeInfo,
};
use std::sync::Arc;

/// Export one filesystem subtree to one authenticated SMB user. Each open
/// retains a stable backend object handle. Leases and durable reconnects
/// are disabled for this unmanaged share. Use [`register_filesystem_share`]
/// to enable read caching on a participating read-only filesystem export.
///
/// The embedder must retire the share before reassigning its backing tree or
/// identity. Use one adapter per writable tree so writer accounting covers
/// every open of that tree.
pub async fn filesystem_share<F: FileSystem>(
    name: &str,
    user: &str,
    access: Access,
    fs: Arc<F>,
    root: F::Handle,
    context: RequestContext,
) -> SmbResult<Share> {
    Ok(build_share(name, user, access, fs, root, context).await?.0)
}

async fn build_share<F: FileSystem>(
    name: &str,
    user: &str,
    access: Access,
    fs: Arc<F>,
    root: F::Handle,
    context: RequestContext,
) -> SmbResult<(Share, Arc<WriteAccess>, Arc<Writers<F>>)> {
    let attrs = fs.getattr(&context, &root).await.map_err(error)?;
    if attrs.object_type != ObjectType::Directory {
        return Err(SmbError::NotADirectory);
    }
    let writable = Arc::new(WriteAccess::new(access.allows_write()));
    let writers = Arc::new(Writers::default());
    let backend = Backend {
        fs,
        root,
        fsid: attrs.fsid,
        context: Arc::new(context),
        writers: writers.clone(),
        writable: writable.clone(),
        name: name.into(),
    };
    Ok((
        Share::new(name, backend)
            .user(user, access)
            .leases(false)
            .durable_handles(false),
        writable,
        writers,
    ))
}

struct Backend<F: FileSystem> {
    fs: Arc<F>,
    root: F::Handle,
    fsid: FsId,
    context: Arc<RequestContext>,
    writers: Arc<Writers<F>>,
    writable: Arc<WriteAccess>,
    name: String,
}

impl<F: FileSystem> Backend<F> {
    async fn require(&self, h: &F::Handle, mask: AccessMask) -> SmbResult<()> {
        let granted = self
            .fs
            .access(&self.context, h, mask)
            .await
            .map_err(error)?;
        if !granted.contains(mask) {
            return Err(SmbError::AccessDenied);
        }
        Ok(())
    }

    async fn remove_entry(&self, path: &SmbPath, file_id: Option<u64>) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        let (parent, name) = self.parent(path).await?;
        self.require(&parent, AccessMask::MODIFY).await?;
        match file_id {
            Some(0) => Err(SmbError::NotSupported),
            Some(file_id) => self
                .fs
                .remove_if_file_id(&self.context, &parent, name, self.fsid, file_id)
                .await
                .map_err(error),
            None => self
                .fs
                .remove(&self.context, &parent, name)
                .await
                .map_err(error),
        }
    }

    async fn move_entry(
        &self,
        expected_source: Option<&F::Handle>,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
    ) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        let (p, n) = self.parent(from).await?;
        let (dest, target) = to.components().split_last().ok_or(SmbError::NameInvalid)?;
        let dest_parent = if from
            .components()
            .split_last()
            .is_some_and(|(_, parent)| parent == target)
        {
            p.clone()
        } else {
            self.parent(to).await?.0
        };
        self.require(&p, AccessMask::MODIFY).await?;
        if p != dest_parent {
            self.require(&dest_parent, AccessMask::MODIFY | AccessMask::EXTEND)
                .await?;
        }
        self.fs
            .rename(
                &self.context,
                &p,
                n,
                &dest_parent,
                dest,
                embednfs::RenameRequest {
                    expected_source,
                    mode: if replace {
                        RenameMode::ReplaceFile
                    } else {
                        RenameMode::NoReplace
                    },
                },
            )
            .await
            .map_err(error)
    }

    async fn parent<'a>(&self, path: &'a SmbPath) -> SmbResult<(F::Handle, &'a str)> {
        let (name, dirs) = path
            .components()
            .split_last()
            .ok_or(SmbError::NameInvalid)?;
        let mut current = self.root.clone();
        for dir in dirs {
            self.require(&current, AccessMask::LOOKUP).await?;
            current = self
                .fs
                .lookup(&self.context, &current, dir)
                .await
                .map_err(|e| {
                    if e == FsError::NotFound {
                        SmbError::PathNotFound
                    } else {
                        error(e)
                    }
                })?;
            let attrs = self
                .fs
                .getattr(&self.context, &current)
                .await
                .map_err(error)?;
            self.check_volume(&attrs)?;
            if attrs.object_type != ObjectType::Directory {
                return Err(SmbError::NotADirectory);
            }
        }
        self.require(&current, AccessMask::LOOKUP).await?;
        Ok((current, name))
    }

    fn check_volume(&self, a: &Attrs) -> SmbResult<()> {
        if a.fsid != self.fsid {
            return Err(SmbError::NotSameDevice);
        }
        Ok(())
    }

    async fn target(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(F::Handle, Attrs, OpenAction)> {
        if path.is_root() {
            if matches!(opts.intent, OpenIntent::Create) {
                return Err(SmbError::Exists);
            }
            let a = self
                .fs
                .getattr(&self.context, &self.root)
                .await
                .map_err(error)?;
            return Ok((self.root.clone(), a, OpenAction::Opened));
        }
        let (parent, name) = self.parent(path).await?;
        let may_create = matches!(
            opts.intent,
            OpenIntent::Create | OpenIntent::OpenOrCreate | OpenIntent::OverwriteOrCreate
        );
        let found = self.fs.lookup(&self.context, &parent, name).await;
        let h = match found {
            Ok(_) if matches!(opts.intent, OpenIntent::Create) => return Err(SmbError::Exists),
            Ok(h) => h,
            Err(FsError::NotFound) if may_create => {
                if !self.writable.allowed() {
                    return Err(SmbError::AccessDenied);
                }
                self.require(&parent, AccessMask::MODIFY | AccessMask::EXTEND)
                    .await?;
                let kind = if opts.directory {
                    CreateKind::Directory
                } else {
                    CreateKind::File
                };
                match self
                    .fs
                    .create(
                        &self.context,
                        &parent,
                        name,
                        CreateRequest {
                            kind,
                            attrs: SetAttrs::default(),
                        },
                    )
                    .await
                {
                    Ok(created) => return Ok((created.handle, created.attrs, OpenAction::Created)),
                    Err(FsError::AlreadyExists) if !matches!(opts.intent, OpenIntent::Create) => {
                        self.fs
                            .lookup(&self.context, &parent, name)
                            .await
                            .map_err(error)?
                    }
                    Err(e) => return Err(error(e)),
                }
            }
            Err(e) => return Err(error(e)),
        };
        let attrs = self.fs.getattr(&self.context, &h).await.map_err(error)?;
        Ok((h, attrs, OpenAction::Opened))
    }
}

#[async_trait]
impl<F: FileSystem> ShareBackend for Backend<F> {
    async fn open(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        let _admitted = self.writable.operations.read().await;
        let truncate = matches!(
            opts.intent,
            OpenIntent::Truncate | OpenIntent::OverwriteOrCreate
        );
        if !matches!(
            opts.intent,
            OpenIntent::Open
                | OpenIntent::Create
                | OpenIntent::OpenOrCreate
                | OpenIntent::OverwriteOrCreate
                | OpenIntent::Truncate
        ) {
            return Err(SmbError::NotSupported);
        }
        if !self.writable.allowed()
            && (opts.write
                || opts.write_attributes
                || opts.delete_on_close
                || truncate
                || matches!(opts.intent, OpenIntent::Create))
        {
            return Err(SmbError::AccessDenied);
        }
        if opts.directory && (truncate || opts.non_directory) {
            return Err(SmbError::NameInvalid);
        }
        let (h, attrs, mut action) = self.target(path, opts).await?;
        self.check_volume(&attrs)?;
        let directory = attrs.object_type == ObjectType::Directory;
        if directory && (opts.non_directory || truncate) {
            return Err(SmbError::IsDirectory);
        }
        if opts.directory && !directory {
            return Err(SmbError::NotADirectory);
        }
        if attrs.object_type == ObjectType::Symlink {
            return Err(SmbError::NotSupported);
        }
        let mut requested = AccessMask::NONE;
        if opts.read {
            requested |= AccessMask::READ
        }
        if opts.write || truncate {
            requested |= AccessMask::MODIFY | AccessMask::EXTEND
        }
        self.require(&h, requested).await?;
        let writer = if (opts.write || truncate) && !directory {
            self.writers
                .open(&self.fs, &self.context, &h)
                .await
                .map_err(error)?
        } else {
            None
        };
        if truncate && action == OpenAction::Opened {
            let _ = self
                .fs
                .setattr(
                    &self.context,
                    &h,
                    &SetAttrs {
                        size: Some(0),
                        ..SetAttrs::default()
                    },
                )
                .await
                .map_err(error)?;
            action = OpenAction::Overwritten;
        }
        let handle = OpenFile {
            fs: self.fs.clone(),
            context: self.context.clone(),
            h,
            fsid: self.fsid,
            name: path.file_name().unwrap_or(&self.name).into(),
            writer,
            writable: self.writable.clone(),
        };
        Ok((Box::new(handle), action))
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.remove_entry(path, None).await
    }

    async fn unlink_open(&self, path: &SmbPath, file_index: u64) -> SmbResult<()> {
        self.remove_entry(path, Some(file_index)).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
        self.move_entry(None, from, to, replace).await
    }

    async fn rename_open(
        &self,
        handle: &dyn Handle,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
    ) -> SmbResult<()> {
        let open = (handle as &dyn std::any::Any)
            .downcast_ref::<OpenFile<F>>()
            .ok_or(SmbError::AccessDenied)?;
        if !Arc::ptr_eq(&self.context, &open.context) {
            return Err(SmbError::AccessDenied);
        }
        self.move_entry(Some(&open.h), from, to, replace).await
    }

    fn capabilities(&self) -> BackendCapabilities {
        let mut caps = BackendCapabilities::default();
        caps.is_read_only = !self.writable.allowed();
        caps.case_sensitive = self.fs.capabilities().case_sensitive;
        caps
    }

    async fn volume_info(&self) -> SmbResult<VolumeInfo> {
        let s = self
            .fs
            .statfs(&self.context, &self.root)
            .await
            .map_err(error)?;
        let mut v = VolumeInfo::default();
        v.total_allocation_units = s.total_bytes / 4096;
        v.actual_available_allocation_units = s.free_bytes / 4096;
        v.caller_available_allocation_units = s.avail_bytes / 4096;
        v.max_name_length = self.fs.limits().max_name_bytes;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embednfs::MemFs;

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "The assertions check the status and namespace state before and after removal."
    )]
    async fn delete_on_close_requires_the_open_file_id() -> SmbResult<()> {
        let fs = Arc::new(MemFs::with_cache_domain());
        let root = fs.root();
        let context = Arc::new(RequestContext::anonymous());
        let request = CreateRequest {
            kind: CreateKind::File,
            attrs: SetAttrs::default(),
        };
        let first = fs
            .create(&context, &root, "first", request.clone())
            .await
            .map_err(error)?;
        let second = fs
            .create(&context, &root, "second", request)
            .await
            .map_err(error)?;
        let backend = Backend {
            fs: fs.clone(),
            root,
            fsid: first.attrs.fsid,
            context: context.clone(),
            writers: Arc::new(Writers::default()),
            writable: Arc::new(WriteAccess::new(true)),
            name: "share".into(),
        };
        let path: SmbPath = "second".parse()?;

        assert!(matches!(
            backend.unlink_open(&path, first.attrs.fileid).await,
            Err(SmbError::NotFound)
        ));
        assert_eq!(
            fs.lookup(&context, &root, "second").await,
            Ok(second.handle)
        );
        backend.unlink_open(&path, second.attrs.fileid).await?;
        assert_eq!(
            fs.lookup(&context, &root, "second").await,
            Err(FsError::NotFound)
        );
        Ok(())
    }
}
