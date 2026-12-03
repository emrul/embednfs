use crate::{
    lifecycle::Writer,
    metadata::{error, info, timestamp},
    pattern::NamePattern,
};
use async_trait::async_trait;
use bytes::Bytes;
use embednfs::{FileSystem, FsId, RequestContext, SetAttrs, SetTime, WriteStability};
use smb_server::{DirEntry, DirectoryPage, FileInfo, FileTimes, Handle, SmbError, SmbResult};
use std::sync::Arc;

pub(crate) struct OpenFile<F: FileSystem> {
    pub(crate) writable: Arc<crate::WriteAccess>,
    pub(crate) fs: Arc<F>,
    pub(crate) context: Arc<RequestContext>,
    pub(crate) h: F::Handle,
    pub(crate) fsid: FsId,
    pub(crate) name: String,
    pub(crate) writer: Option<Writer<F>>,
}

impl<F: FileSystem> OpenFile<F> {
    async fn write_bytes(&self, offset: u64, mut data: Bytes) -> SmbResult<u32> {
        let _admitted = self.writable.mutation().await?;
        data.truncate(self.fs.limits().max_write as usize);
        let want = if self.fs.commit_support().is_some() {
            WriteStability::Unstable
        } else {
            WriteStability::FileSync
        };
        let result = self
            .fs
            .write(&self.context, &self.h, offset, data, want)
            .await
            .map_err(error)?;
        if want == WriteStability::FileSync && result.stability != WriteStability::FileSync {
            return Err(SmbError::NotSupported);
        }
        Ok(result.written)
    }
}
struct Grant<H: Eq + std::hash::Hash>(embednfs::ReadCacheGrant<H>);

impl<H: Clone + Eq + std::hash::Hash + Send + Sync + 'static> smb_server::ReadLeaseAdmission
    for Grant<H>
{
    fn subscribe(self: Box<Self>, invalidate: Arc<dyn Fn() + Send + Sync>) -> Box<dyn Send + Sync> {
        Box::new(self.0.subscribe(invalidate))
    }
}

#[async_trait]
impl<F: FileSystem> Handle for OpenFile<F> {
    fn cache_admission(&self) -> smb_server::CacheAdmission {
        match self
            .fs
            .cache_domain()
            .and_then(|domain| domain.try_read_grant(self.h.clone()))
        {
            Some(grant) => smb_server::CacheAdmission::Read(Box::new(Grant(grant))),
            None => smb_server::CacheAdmission::Unavailable,
        }
    }

    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        Ok(self
            .fs
            .read(
                &self.context,
                &self.h,
                offset,
                len.min(self.fs.limits().max_read),
            )
            .await
            .map_err(error)?
            .data)
    }
    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        self.write_bytes(offset, Bytes::copy_from_slice(data)).await
    }
    async fn write_owned(&self, offset: u64, data: Vec<u8>) -> SmbResult<u32> {
        self.write_bytes(offset, Bytes::from(data)).await
    }
    async fn flush(&self) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        if let Some(commit) = self.fs.commit_support() {
            commit
                .commit(&self.context, &self.h, 0, 0)
                .await
                .map_err(error)?
        }
        Ok(())
    }
    async fn stat(&self) -> SmbResult<FileInfo> {
        Ok(info(
            self.name.clone(),
            self.fs
                .getattr(&self.context, &self.h)
                .await
                .map_err(error)?,
        ))
    }
    async fn set_times(&self, t: FileTimes) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        let convert = |v: Option<u64>| v.map(|t| SetTime::Client(timestamp(t)));
        let attrs = SetAttrs {
            birthtime: convert(t.creation_time),
            atime: convert(t.last_access_time),
            mtime: convert(t.last_write_time),
            ..Default::default()
        };
        if !attrs.is_empty() {
            let _ = self
                .fs
                .setattr(&self.context, &self.h, &attrs)
                .await
                .map_err(error)?;
        }
        Ok(())
    }
    async fn set_attributes(&self, attributes: u32) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        // SMB 0.8 FileInfo can report only READONLY and DIRECTORY. ARCHIVE
        // is an accepted hint, as it is on the native filesystem backend.
        const READONLY: u32 = 1;
        if attributes & !(READONLY | 0x10 | 0x20 | 0x80) != 0 {
            return Err(SmbError::NotSupported);
        }
        let a = self
            .fs
            .getattr(&self.context, &self.h)
            .await
            .map_err(error)?;
        if a.object_type == embednfs::ObjectType::Directory && attributes & READONLY != 0 {
            return Err(SmbError::NotSupported);
        }
        let mode = if attributes & READONLY != 0 {
            a.mode & !0o222
        } else if a.mode & 0o222 == 0 {
            a.mode | 0o200
        } else {
            a.mode
        };
        if mode != a.mode {
            let _ = self
                .fs
                .setattr(
                    &self.context,
                    &self.h,
                    &SetAttrs {
                        mode: Some(mode),
                        ..Default::default()
                    },
                )
                .await
                .map_err(error)?;
        }
        Ok(())
    }
    async fn truncate(&self, len: u64) -> SmbResult<()> {
        let _admitted = self.writable.mutation().await?;
        let _ = self
            .fs
            .setattr(
                &self.context,
                &self.h,
                &SetAttrs {
                    size: Some(len),
                    ..Default::default()
                },
            )
            .await
            .map_err(error)?;
        Ok(())
    }
    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>> {
        let mut entries = Vec::new();
        let mut cookie = 0;
        loop {
            let page = self.list_dir_page(pattern, cookie, 128).await?;
            entries.extend(page.entries);
            let Some(next) = page.next_cookie else {
                return Ok(entries);
            };
            cookie = next;
        }
    }

    async fn list_dir_page(
        &self,
        pattern: Option<&str>,
        cookie: u64,
        limit: u32,
    ) -> SmbResult<DirectoryPage> {
        let page = self
            .fs
            .readdir(&self.context, &self.h, cookie, limit.clamp(1, 128), true)
            .await
            .map_err(error)?;
        let next_cookie = if page.eof {
            None
        } else {
            Some(
                page.entries
                    .last()
                    .map(|e| e.cookie)
                    .filter(|next| *next != 0 && *next != cookie)
                    .ok_or_else(|| {
                        SmbError::Io(std::io::Error::other("directory cursor failed to advance"))
                    })?,
            )
        };
        let mut matcher = NamePattern::new(pattern, self.fs.capabilities().case_sensitive);
        let mut entries = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            if !matcher.matches(&entry.name) {
                continue;
            }
            let attrs = match entry.attrs {
                Some(attrs) => attrs,
                None => self
                    .fs
                    .getattr(&self.context, &entry.handle)
                    .await
                    .map_err(error)?,
            };
            if attrs.fsid == self.fsid {
                entries.push(DirEntry {
                    info: info(entry.name, attrs),
                });
            }
        }
        Ok(DirectoryPage {
            entries,
            next_cookie,
        })
    }
    async fn dir_is_empty(&self) -> SmbResult<bool> {
        let page = self
            .fs
            .readdir(&self.context, &self.h, 0, 1, false)
            .await
            .map_err(error)?;
        Ok(page.entries.is_empty() && page.eof)
    }
    async fn close(mut self: Box<Self>) -> SmbResult<()> {
        if let Some(writer) = self.writer.take() {
            writer.close().await.map_err(error)?
        }
        Ok(())
    }
    async fn link_count(&self) -> SmbResult<u32> {
        Ok(self
            .fs
            .getattr(&self.context, &self.h)
            .await
            .map_err(error)?
            .link_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embednfs::{CreateKind, CreateRequest, MemFs};

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions check cache admission while setup errors propagate."
    )]
    async fn hard_link_publication_breaks_the_open_once_and_fences_regrant()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let fs = Arc::new(MemFs::with_cache_domain());
        let context = Arc::new(RequestContext::anonymous());
        let root = fs.root();
        let created = fs
            .create(
                &context,
                &root,
                "document",
                CreateRequest {
                    kind: CreateKind::File,
                    attrs: SetAttrs::default(),
                },
            )
            .await?;
        fs.hard_links()
            .ok_or("expected hard links")?
            .link(&context, &created.handle, &root, "alias")
            .await?;
        let open = OpenFile {
            writable: Arc::new(crate::WriteAccess::new(false)),
            fs: fs.clone(),
            context: context.clone(),
            h: created.handle,
            fsid: created.attrs.fsid,
            name: "document".into(),
            writer: None,
        };
        let smb_server::CacheAdmission::Read(grant) = open.cache_admission() else {
            return Err("expected read grant".into());
        };
        let breaks = Arc::new(AtomicUsize::new(0));
        let count = breaks.clone();
        let registration = grant.subscribe(Arc::new(move || {
            let _ = count.fetch_add(1, Ordering::Relaxed);
        }));
        let alias = fs.lookup(&context, &root, "alias").await?;
        let publication = fs
            .cache_domain()
            .ok_or("missing cache domain")?
            .reserve(&alias)
            .await?;
        assert_eq!(breaks.load(Ordering::Relaxed), 1);
        assert!(matches!(
            open.cache_admission(),
            smb_server::CacheAdmission::Unavailable
        ));
        let _ = fs
            .write(
                &context,
                &alias,
                0,
                Bytes::from_static(b"new"),
                WriteStability::FileSync,
            )
            .await?;
        assert_eq!(breaks.load(Ordering::Relaxed), 1);
        assert_eq!(open.read(0, 3).await?.as_ref(), b"new");
        drop(publication);
        assert!(matches!(
            open.cache_admission(),
            smb_server::CacheAdmission::Read(_)
        ));
        drop(registration);
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Test assertions report mismatches, while setup and I/O errors propagate to the test runner."
    )]
    async fn filtered_pages_resume_after_the_last_examined_entry()
    -> Result<(), Box<dyn std::error::Error>> {
        let fs = Arc::new(MemFs::new());
        let context = Arc::new(RequestContext::anonymous());
        let root = fs.root();
        let fsid = fs.getattr(&context, &root).await?.fsid;
        for name in ["a", "b", "c.txt", "d", "e.txt"] {
            let _ = fs
                .create(
                    &context,
                    &root,
                    name,
                    CreateRequest {
                        kind: CreateKind::File,
                        attrs: SetAttrs::default(),
                    },
                )
                .await?;
        }
        let dir = OpenFile {
            writable: Arc::new(crate::WriteAccess::new(true)),
            fs,
            context,
            h: root,
            fsid,
            name: String::new(),
            writer: None,
        };
        let pattern = Some("*.txt");
        let first = dir.list_dir_page(pattern, 0, 2).await?;
        assert!(first.entries.is_empty());
        let cookie = first.next_cookie.ok_or("expected a continuation")?;
        let second = dir.list_dir_page(pattern, cookie, 2).await?;
        assert_eq!(second.entries.len(), 1);
        assert_eq!(
            second.entries.first().map(|e| e.info.name.as_str()),
            Some("c.txt")
        );
        let last = dir
            .list_dir_page(
                pattern,
                second.next_cookie.ok_or("expected another page")?,
                2,
            )
            .await?;
        assert_eq!(
            last.entries.first().map(|e| e.info.name.as_str()),
            Some("e.txt")
        );
        assert!(last.next_cookie.is_none());
        let restarted = dir.list_dir_page(pattern, 0, 2).await?;
        assert_eq!(restarted.next_cookie, Some(cookie));
        Ok(())
    }
}
