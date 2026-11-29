use embednfs::{Attrs, FsError, ObjectType, Timestamp};
use smb_server::{FileInfo, SmbError};

pub(crate) fn error(err: FsError) -> SmbError {
    match err {
        FsError::NotFound | FsError::Stale => SmbError::NotFound,
        FsError::PermissionDenied | FsError::AccessDenied | FsError::ReadOnly => {
            SmbError::AccessDenied
        }
        FsError::AlreadyExists => SmbError::Exists,
        FsError::CrossDevice => SmbError::NotSameDevice,
        FsError::NotDirectory => SmbError::NotADirectory,
        FsError::IsDirectory => SmbError::IsDirectory,
        FsError::NotEmpty => SmbError::NotEmpty,
        FsError::NameTooLong | FsError::InvalidInput => SmbError::NameInvalid,
        FsError::NoSpace => SmbError::DiskFull,
        FsError::Unsupported => SmbError::NotSupported,
        other => SmbError::Io(std::io::Error::other(other)),
    }
}

const EPOCH: i128 = 11_644_473_600;
const TICKS: i128 = 10_000_000;

fn filetime(t: Timestamp) -> u64 {
    let ticks = (i128::from(t.seconds) + EPOCH) * TICKS + i128::from(t.nanos) / 100;
    ticks.clamp(0, i128::from(u64::MAX)) as u64
}

pub(crate) fn timestamp(t: u64) -> Timestamp {
    Timestamp {
        seconds: (i128::from(t) / TICKS - EPOCH) as i64,
        nanos: ((i128::from(t) % TICKS) * 100) as u32,
    }
}

pub(crate) fn info(name: String, a: Attrs) -> FileInfo {
    let mut i = FileInfo::new(name);
    i.file_index = a.fileid;
    i.is_directory = a.object_type == ObjectType::Directory;
    i.end_of_file = a.size;
    i.allocation_size = a.space_used;
    i.read_only = a.mode & 0o222 == 0;
    i.creation_time = filetime(a.birthtime);
    i.last_access_time = filetime(a.atime);
    i.last_write_time = filetime(a.mtime);
    i.change_time = filetime(a.ctime);
    i
}
