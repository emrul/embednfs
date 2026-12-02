//! Embeddable NFSv4.1 server library.
//!
//! Provides a complete NFSv4.1 server implementation. Users implement the
//! [`FileSystem`] trait; the library handles the wire protocol, session
//! management, and serves it over TCP.

pub(crate) mod attrs;
pub(crate) mod fs;
mod identity;
pub(crate) mod internal;
pub(crate) mod memfs;
pub(crate) mod server;
pub(crate) mod session;

pub use embednfs_proto::AuthFlavor;
pub use fs::{
    AccessMask, Attrs, AuthContext, CommitSupport, CreateKind, CreateRequest, CreateResult,
    DirEntry, DirPage, FileSystem, FsCapabilities, FsError, FsId, FsLimits, FsResult, FsStats,
    HardLinks, MAX_PERSISTENT_HANDLE_LEN, ObjectType, OpenLifecycle, PersistentHandles, ReadResult,
    RenameMode, RenameRequest, RequestContext, SetAttrs, SetTime, Symlinks, Timestamp, WriteResult,
    WriteStability, XattrSetMode, Xattrs,
};
pub use identity::NfsServerIdentity;
pub use memfs::MemFs;
pub use server::{
    AuthPolicy, CacheDomain, CacheMutation, DelegationConfig, DirectoryMutation, IdMapper,
    NfsServer, NfsServerBuilder, NfsServerControl, NumericIdMapper, ReadCacheGrant,
};
pub use session::{InvalidationCounts, StateLimits};
