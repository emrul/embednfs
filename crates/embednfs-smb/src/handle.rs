use crate::{
    lifecycle::Writer,
    metadata::{error, info, timestamp},
    pattern::NamePattern,
};
use async_trait::async_trait;
use bytes::Bytes;
use embednfs::{FileSystem, FsId, RequestContext, SetAttrs, SetTime, WriteStability};
use smb_server::{DirEntry, FileInfo, FileTimes, Handle, SmbError, SmbResult};
use std::sync::Arc;

pub(crate) struct OpenFile<F: FileSystem> {
    pub(crate) fs: Arc<F>,
    pub(crate) context: Arc<RequestContext>,
    pub(crate) h: F::Handle,
    pub(crate) fsid: FsId,
    pub(crate) name: String,
    pub(crate) writer: Option<Writer<F>>,
}

impl<F: FileSystem> OpenFile<F> {
    async fn write_bytes(&self, offset: u64, mut data: Bytes) -> SmbResult<u32> {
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
#[async_trait]
impl<F: FileSystem> Handle for OpenFile<F> {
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
        let mut matcher = NamePattern::new(pattern, self.fs.capabilities().case_sensitive);
        let mut cookie = 0;
        let mut entries = Vec::new();
        loop {
            let page = self
                .fs
                .readdir(&self.context, &self.h, cookie, 256, true)
                .await
                .map_err(error)?;
            let previous = cookie;
            for entry in page.entries {
                cookie = entry.cookie;
                if !matcher.matches(&entry.name) {
                    continue;
                }
                let a = match entry.attrs {
                    Some(a) => a,
                    None => self
                        .fs
                        .getattr(&self.context, &entry.handle)
                        .await
                        .map_err(error)?,
                };
                if a.fsid == self.fsid {
                    entries.push(DirEntry {
                        info: info(entry.name, a),
                    });
                }
            }
            if page.eof {
                return Ok(entries);
            }
            if previous == cookie {
                return Err(SmbError::Io(std::io::Error::other(
                    "directory cursor failed to advance",
                )));
            }
        }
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
