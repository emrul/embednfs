/// Bitmap of the attributes the object supports attribute bit.
pub const FATTR4_SUPPORTED_ATTRS: u32 = 0;
/// Object type attribute bit.
pub const FATTR4_TYPE: u32 = 1;
/// Filehandle expiry behavior attribute bit.
pub const FATTR4_FH_EXPIRE_TYPE: u32 = 2;
/// Change identifier used for cache validation attribute bit.
pub const FATTR4_CHANGE: u32 = 3;
/// Logical size of the object in bytes attribute bit.
pub const FATTR4_SIZE: u32 = 4;
/// Whether the filesystem supports hard links attribute bit.
pub const FATTR4_LINK_SUPPORT: u32 = 5;
/// Whether the filesystem supports symbolic links attribute bit.
pub const FATTR4_SYMLINK_SUPPORT: u32 = 6;
/// Whether an object has named attributes attribute bit.
pub const FATTR4_NAMED_ATTR: u32 = 7;
/// Identifier of the object's filesystem attribute bit.
pub const FATTR4_FSID: u32 = 8;
/// Whether two distinct filehandles identify distinct objects attribute bit.
pub const FATTR4_UNIQUE_HANDLES: u32 = 9;
/// Server lease duration in seconds attribute bit.
pub const FATTR4_LEASE_TIME: u32 = 10;
/// Error encountered while obtaining a READDIR entry's attributes attribute bit.
pub const FATTR4_RDATTR_ERROR: u32 = 11;
/// Access control list attribute bit.
pub const FATTR4_ACL: u32 = 12;
/// Supported kinds of access control entries attribute bit.
pub const FATTR4_ACLSUPPORT: u32 = 13;
/// Archive flag attribute bit.
pub const FATTR4_ARCHIVE: u32 = 14;
/// Whether clients can set timestamps attribute bit.
pub const FATTR4_CANSETTIME: u32 = 15;
/// Whether name lookup ignores case attribute bit.
pub const FATTR4_CASE_INSENSITIVE: u32 = 16;
/// Whether the filesystem preserves the supplied case of names attribute bit.
pub const FATTR4_CASE_PRESERVING: u32 = 17;
/// Whether changing file ownership requires privilege attribute bit.
pub const FATTR4_CHOWN_RESTRICTED: u32 = 18;
/// Opaque filehandle attribute bit.
pub const FATTR4_FILEHANDLE: u32 = 19;
/// Filesystem-local file identifier attribute bit.
pub const FATTR4_FILEID: u32 = 20;
/// Number of file slots available to the requester attribute bit.
pub const FATTR4_FILES_AVAIL: u32 = 21;
/// Number of free file slots attribute bit.
pub const FATTR4_FILES_FREE: u32 = 22;
/// Total number of file slots attribute bit.
pub const FATTR4_FILES_TOTAL: u32 = 23;
/// Locations of other copies of this filesystem attribute bit.
pub const FATTR4_FS_LOCATIONS: u32 = 24;
/// Hidden object flag attribute bit.
pub const FATTR4_HIDDEN: u32 = 25;
/// Whether filesystem attributes apply uniformly throughout the filesystem attribute bit.
pub const FATTR4_HOMOGENEOUS: u32 = 26;
/// Maximum file size in bytes attribute bit.
pub const FATTR4_MAXFILESIZE: u32 = 27;
/// Maximum number of hard links to an object attribute bit.
pub const FATTR4_MAXLINK: u32 = 28;
/// Maximum name size in bytes attribute bit.
pub const FATTR4_MAXNAME: u32 = 29;
/// Maximum supported read size in bytes attribute bit.
pub const FATTR4_MAXREAD: u32 = 30;
/// Maximum supported write size in bytes attribute bit.
pub const FATTR4_MAXWRITE: u32 = 31;
/// MIME media type attribute bit.
pub const FATTR4_MIMETYPE: u32 = 32;
/// POSIX file mode bits attribute bit.
pub const FATTR4_MODE: u32 = 33;
/// Whether the server rejects names longer than MAXNAME attribute bit.
pub const FATTR4_NO_TRUNC: u32 = 34;
/// Number of hard links to an object attribute bit.
pub const FATTR4_NUMLINKS: u32 = 35;
/// Owner identity attribute bit.
pub const FATTR4_OWNER: u32 = 36;
/// Owning group identity attribute bit.
pub const FATTR4_OWNER_GROUP: u32 = 37;
/// Space available before the hard quota is reached attribute bit.
pub const FATTR4_QUOTA_AVAIL_HARD: u32 = 38;
/// Space available before the soft quota is reached attribute bit.
pub const FATTR4_QUOTA_AVAIL_SOFT: u32 = 39;
/// Space counted toward the quota attribute bit.
pub const FATTR4_QUOTA_USED: u32 = 40;
/// Major and minor numbers for a device object attribute bit.
pub const FATTR4_RAWDEV: u32 = 41;
/// Number of bytes available to the requester attribute bit.
pub const FATTR4_SPACE_AVAIL: u32 = 42;
/// Number of free bytes on the filesystem attribute bit.
pub const FATTR4_SPACE_FREE: u32 = 43;
/// Total bytes on the filesystem attribute bit.
pub const FATTR4_SPACE_TOTAL: u32 = 44;
/// Number of bytes occupied by this object attribute bit.
pub const FATTR4_SPACE_USED: u32 = 45;
/// System object flag attribute bit.
pub const FATTR4_SYSTEM: u32 = 46;
/// Time of last data access attribute bit.
pub const FATTR4_TIME_ACCESS: u32 = 47;
/// Client-supplied access timestamp or server-time request attribute bit.
pub const FATTR4_TIME_ACCESS_SET: u32 = 48;
/// Time of the last backup attribute bit.
pub const FATTR4_TIME_BACKUP: u32 = 49;
/// Object creation time attribute bit.
pub const FATTR4_TIME_CREATE: u32 = 50;
/// Timestamp resolution attribute bit.
pub const FATTR4_TIME_DELTA: u32 = 51;
/// Time of last metadata change attribute bit.
pub const FATTR4_TIME_METADATA: u32 = 52;
/// Time of last data modification attribute bit.
pub const FATTR4_TIME_MODIFY: u32 = 53;
/// Client-supplied modification timestamp or server-time request attribute bit.
pub const FATTR4_TIME_MODIFY_SET: u32 = 54;
/// File ID of the object on which this filesystem is mounted attribute bit.
pub const FATTR4_MOUNTED_ON_FILEID: u32 = 55;
/// Attributes allowed during EXCLUSIVE4_1 create attribute bit.
pub const FATTR4_SUPPATTR_EXCLCREAT: u32 = 75;
/// Whether this filesystem supports RFC 8276 extended attributes attribute bit.
pub const FATTR4_XATTR_SUPPORT: u32 = 82;

/// Permission to read file data or list directory entries.
pub const ACCESS4_READ: u32 = 0x00000001;
/// Permission to look up names in a directory.
pub const ACCESS4_LOOKUP: u32 = 0x00000002;
/// Permission to modify existing data or directory entries.
pub const ACCESS4_MODIFY: u32 = 0x00000004;
/// Permission to extend a file or add entries to a directory.
pub const ACCESS4_EXTEND: u32 = 0x00000008;
/// Permission to delete an object.
pub const ACCESS4_DELETE: u32 = 0x00000010;
/// Permission to execute a file.
pub const ACCESS4_EXECUTE: u32 = 0x00000020;
/// Permission to read extended attribute values.
pub const ACCESS4_XAREAD: u32 = 0x00000040;
/// Permission to set or remove extended attributes.
pub const ACCESS4_XAWRITE: u32 = 0x00000080;
/// Permission to list extended attribute names.
pub const ACCESS4_XALIST: u32 = 0x00000100;

/// Requests an open for reading.
pub const OPEN4_SHARE_ACCESS_READ: u32 = 0x00000001;
/// Requests an open for writing.
pub const OPEN4_SHARE_ACCESS_WRITE: u32 = 0x00000002;
/// Requests an open for reading and writing.
pub const OPEN4_SHARE_ACCESS_BOTH: u32 = 0x00000003;
/// Places no restrictions on other opens.
pub const OPEN4_SHARE_DENY_NONE: u32 = 0x00000000;
/// Disallows other owners' read opens.
pub const OPEN4_SHARE_DENY_READ: u32 = 0x00000001;
/// Disallows other owners' write opens.
pub const OPEN4_SHARE_DENY_WRITE: u32 = 0x00000002;
/// Disallows other owners' read and write opens.
pub const OPEN4_SHARE_DENY_BOTH: u32 = 0x00000003;
/// Mask for the delegation request within OPEN share access.
pub const OPEN4_SHARE_ACCESS_WANT_DELEG_MASK: u32 = 0xFF00;
/// Expresses no preference for a delegation type.
pub const OPEN4_SHARE_ACCESS_WANT_NO_PREFERENCE: u32 = 0x0000;
/// Requests a read delegation if available.
pub const OPEN4_SHARE_ACCESS_WANT_READ_DELEG: u32 = 0x0100;
/// Requests a write delegation if available.
pub const OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG: u32 = 0x0200;
/// Requests a read or write delegation if available.
pub const OPEN4_SHARE_ACCESS_WANT_ANY_DELEG: u32 = 0x0300;
/// Requests an open without a delegation.
pub const OPEN4_SHARE_ACCESS_WANT_NO_DELEG: u32 = 0x0400;
/// Cancels a previous delegation preference.
pub const OPEN4_SHARE_ACCESS_WANT_CANCEL: u32 = 0x0500;
/// Requests notification when resources for delegation become available.
pub const OPEN4_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL: u32 = 0x0001_0000;
/// Requests a delegation once there is no conflicting access.
pub const OPEN4_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED: u32 = 0x0002_0000;

/// Forechannel operation number for `ACCESS`.
pub const OP_ACCESS: u32 = 3;
/// Forechannel operation number for `CLOSE`.
pub const OP_CLOSE: u32 = 4;
/// Forechannel operation number for `COMMIT`.
pub const OP_COMMIT: u32 = 5;
/// Forechannel operation number for `CREATE`.
pub const OP_CREATE: u32 = 6;
/// Forechannel operation number for `DELEGPURGE`.
pub const OP_DELEGPURGE: u32 = 7;
/// Forechannel operation number for `DELEGRETURN`.
pub const OP_DELEGRETURN: u32 = 8;
/// Forechannel operation number for `GETATTR`.
pub const OP_GETATTR: u32 = 9;
/// Forechannel operation number for `GETFH`.
pub const OP_GETFH: u32 = 10;
/// Forechannel operation number for `LINK`.
pub const OP_LINK: u32 = 11;
/// Forechannel operation number for `LOCK`.
pub const OP_LOCK: u32 = 12;
/// Forechannel operation number for `LOCKT`.
pub const OP_LOCKT: u32 = 13;
/// Forechannel operation number for `LOCKU`.
pub const OP_LOCKU: u32 = 14;
/// Forechannel operation number for `LOOKUP`.
pub const OP_LOOKUP: u32 = 15;
/// Forechannel operation number for `LOOKUPP`.
pub const OP_LOOKUPP: u32 = 16;
/// Forechannel operation number for `NVERIFY`.
pub const OP_NVERIFY: u32 = 17;
/// Forechannel operation number for `OPEN`.
pub const OP_OPEN: u32 = 18;
/// Forechannel operation number for `OPENATTR`.
pub const OP_OPENATTR: u32 = 19;
/// Forechannel operation number for `OPEN_CONFIRM`.
pub const OP_OPEN_CONFIRM: u32 = 20;
/// Forechannel operation number for `OPEN_DOWNGRADE`.
pub const OP_OPEN_DOWNGRADE: u32 = 21;
/// Forechannel operation number for `PUTFH`.
pub const OP_PUTFH: u32 = 22;
/// Forechannel operation number for `PUTPUBFH`.
pub const OP_PUTPUBFH: u32 = 23;
/// Forechannel operation number for `PUTROOTFH`.
pub const OP_PUTROOTFH: u32 = 24;
/// Forechannel operation number for `READ`.
pub const OP_READ: u32 = 25;
/// Forechannel operation number for `READDIR`.
pub const OP_READDIR: u32 = 26;
/// Forechannel operation number for `READLINK`.
pub const OP_READLINK: u32 = 27;
/// Forechannel operation number for `REMOVE`.
pub const OP_REMOVE: u32 = 28;
/// Forechannel operation number for `RENAME`.
pub const OP_RENAME: u32 = 29;
/// Forechannel operation number for `RENEW`.
pub const OP_RENEW: u32 = 30;
/// Forechannel operation number for `RESTOREFH`.
pub const OP_RESTOREFH: u32 = 31;
/// Forechannel operation number for `SAVEFH`.
pub const OP_SAVEFH: u32 = 32;
/// Forechannel operation number for `SECINFO`.
pub const OP_SECINFO: u32 = 33;
/// Forechannel operation number for `SETATTR`.
pub const OP_SETATTR: u32 = 34;
/// Forechannel operation number for `SETCLIENTID`.
pub const OP_SETCLIENTID: u32 = 35;
/// Forechannel operation number for `SETCLIENTID_CONFIRM`.
pub const OP_SETCLIENTID_CONFIRM: u32 = 36;
/// Forechannel operation number for `VERIFY`.
pub const OP_VERIFY: u32 = 37;
/// Forechannel operation number for `WRITE`.
pub const OP_WRITE: u32 = 38;
/// Forechannel operation number for `RELEASE_LOCKOWNER`.
pub const OP_RELEASE_LOCKOWNER: u32 = 39;
/// Forechannel operation number for `BACKCHANNEL_CTL`.
pub const OP_BACKCHANNEL_CTL: u32 = 40;
/// Forechannel operation number for `BIND_CONN_TO_SESSION`.
pub const OP_BIND_CONN_TO_SESSION: u32 = 41;
/// Forechannel operation number for `EXCHANGE_ID`.
pub const OP_EXCHANGE_ID: u32 = 42;
/// Forechannel operation number for `CREATE_SESSION`.
pub const OP_CREATE_SESSION: u32 = 43;
/// Forechannel operation number for `DESTROY_SESSION`.
pub const OP_DESTROY_SESSION: u32 = 44;
/// Forechannel operation number for `FREE_STATEID`.
pub const OP_FREE_STATEID: u32 = 45;
/// Forechannel operation number for `GET_DIR_DELEGATION`.
pub const OP_GET_DIR_DELEGATION: u32 = 46;
/// Forechannel operation number for `GETDEVICEINFO`.
pub const OP_GETDEVICEINFO: u32 = 47;
/// Forechannel operation number for `GETDEVICELIST`.
pub const OP_GETDEVICELIST: u32 = 48;
/// Forechannel operation number for `LAYOUTCOMMIT`.
pub const OP_LAYOUTCOMMIT: u32 = 49;
/// Forechannel operation number for `LAYOUTGET`.
pub const OP_LAYOUTGET: u32 = 50;
/// Forechannel operation number for `LAYOUTRETURN`.
pub const OP_LAYOUTRETURN: u32 = 51;
/// Forechannel operation number for `SECINFO_NO_NAME`.
pub const OP_SECINFO_NO_NAME: u32 = 52;
/// Forechannel operation number for `SEQUENCE`.
pub const OP_SEQUENCE: u32 = 53;
/// Forechannel operation number for `SET_SSV`.
pub const OP_SET_SSV: u32 = 54;
/// Forechannel operation number for `TEST_STATEID`.
pub const OP_TEST_STATEID: u32 = 55;
/// Forechannel operation number for `WANT_DELEGATION`.
pub const OP_WANT_DELEGATION: u32 = 56;
/// Forechannel operation number for `DESTROY_CLIENTID`.
pub const OP_DESTROY_CLIENTID: u32 = 57;
/// Forechannel operation number for `RECLAIM_COMPLETE`.
pub const OP_RECLAIM_COMPLETE: u32 = 58;
/// Forechannel operation number for `ALLOCATE`.
pub const OP_ALLOCATE: u32 = 59;
/// Forechannel operation number for `COPY`.
pub const OP_COPY: u32 = 60;
/// Forechannel operation number for `COPY_NOTIFY`.
pub const OP_COPY_NOTIFY: u32 = 61;
/// Forechannel operation number for `DEALLOCATE`.
pub const OP_DEALLOCATE: u32 = 62;
/// Forechannel operation number for `IO_ADVISE`.
pub const OP_IO_ADVISE: u32 = 63;
/// Forechannel operation number for `LAYOUTERROR`.
pub const OP_LAYOUTERROR: u32 = 64;
/// Forechannel operation number for `LAYOUTSTATS`.
pub const OP_LAYOUTSTATS: u32 = 65;
/// Forechannel operation number for `OFFLOAD_CANCEL`.
pub const OP_OFFLOAD_CANCEL: u32 = 66;
/// Forechannel operation number for `OFFLOAD_STATUS`.
pub const OP_OFFLOAD_STATUS: u32 = 67;
/// Forechannel operation number for `READ_PLUS`.
pub const OP_READ_PLUS: u32 = 68;
/// Forechannel operation number for `SEEK`.
pub const OP_SEEK: u32 = 69;
/// Forechannel operation number for `WRITE_SAME`.
pub const OP_WRITE_SAME: u32 = 70;
/// Forechannel operation number for `CLONE`.
pub const OP_CLONE: u32 = 71;
/// Forechannel operation number for `GETXATTR`.
pub const OP_GETXATTR: u32 = 72;
/// Forechannel operation number for `SETXATTR`.
pub const OP_SETXATTR: u32 = 73;
/// Forechannel operation number for `LISTXATTRS`.
pub const OP_LISTXATTRS: u32 = 74;
/// Forechannel operation number for `REMOVEXATTR`.
pub const OP_REMOVEXATTR: u32 = 75;
/// Forechannel operation number for `ILLEGAL`.
pub const OP_ILLEGAL: u32 = 10044;

/// Callback operation number for `CB_GETATTR`.
pub const OP_CB_GETATTR: u32 = 3;
/// Callback operation number for `CB_RECALL`.
pub const OP_CB_RECALL: u32 = 4;
/// Callback operation number for `CB_SEQUENCE`.
pub const OP_CB_SEQUENCE: u32 = 11;
/// Callback operation number for `CB_ILLEGAL`.
pub const OP_CB_ILLEGAL: u32 = 10044;

/// Advertises support for moved-filesystem referrals.
pub const EXCHGID4_FLAG_SUPP_MOVED_REFER: u32 = 0x00000001;
/// Advertises support for filesystem migration.
pub const EXCHGID4_FLAG_SUPP_MOVED_MIGR: u32 = 0x00000002;
/// Binds stateids to authenticated principals.
pub const EXCHGID4_FLAG_BIND_PRINC_STATEID: u32 = 0x00000100;
/// Advertises service without parallel NFS.
pub const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x00010000;
/// Advertises parallel NFS metadata-server service.
pub const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x00020000;
/// Advertises parallel NFS data-server service.
pub const EXCHGID4_FLAG_USE_PNFS_DS: u32 = 0x00040000;
/// Mask covering the parallel NFS and non-parallel NFS service roles.
pub const EXCHGID4_FLAG_MASK_PNFS: u32 = 0x00070000;
/// Requests an update to an existing confirmed client record.
pub const EXCHGID4_FLAG_UPD_CONFIRMED_REC_A: u32 = 0x40000000;
/// Indicates the server found an existing confirmed client record.
pub const EXCHGID4_FLAG_CONFIRMED_R: u32 = 0x80000000;

/// Requests or indicates a persistent session and reply cache.
pub const CREATE_SESSION4_FLAG_PERSIST: u32 = 0x00000001;
/// Requests or indicates a backchannel on this connection.
pub const CREATE_SESSION4_FLAG_CONN_BACK_CHAN: u32 = 0x00000002;
/// Requests or indicates use of RPC over RDMA.
pub const CREATE_SESSION4_FLAG_CONN_RDMA: u32 = 0x00000004;

/// Client requests a forechannel connection.
pub const CDFC4_FORE: u32 = 0x00000001;
/// Client requests a backchannel connection.
pub const CDFC4_BACK: u32 = 0x00000002;
/// Client requests a forechannel or a connection carrying both channels.
pub const CDFC4_FORE_OR_BOTH: u32 = 0x00000003;
/// Client requests a backchannel or a connection carrying both channels.
pub const CDFC4_BACK_OR_BOTH: u32 = 0x00000007;
/// Server bound the connection to the forechannel.
pub const CDFS4_FORE: u32 = 0x00000001;
/// Server bound the connection to the backchannel.
pub const CDFS4_BACK: u32 = 0x00000002;
/// Server bound the connection to both channels.
pub const CDFS4_BOTH: u32 = 0x00000003;

/// The server has no working callback path for the client.
pub const SEQ4_STATUS_CB_PATH_DOWN: u32 = 0x00000001;
/// One or more callback RPCSEC_GSS contexts will expire soon.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRING: u32 = 0x00000002;
/// One or more callback RPCSEC_GSS contexts have expired.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED: u32 = 0x00000004;
/// Lease expiration caused the server to revoke all client state.
pub const SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED: u32 = 0x00000008;
/// Lease expiration caused the server to revoke some client state.
pub const SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED: u32 = 0x00000010;
/// An administrator revoked client state.
pub const SEQ4_STATUS_ADMIN_STATE_REVOKED: u32 = 0x00000020;
/// The server revoked one or more recallable stateids.
pub const SEQ4_STATUS_RECALLABLE_STATE_REVOKED: u32 = 0x00000040;
/// A filesystem and its lease state have moved.
pub const SEQ4_STATUS_LEASE_MOVED: u32 = 0x00000080;
/// The client should reclaim state after a server restart.
pub const SEQ4_STATUS_RESTART_RECLAIM_NEEDED: u32 = 0x00000100;
/// The current session has no working callback path.
pub const SEQ4_STATUS_CB_PATH_DOWN_SESSION: u32 = 0x00000200;
/// The session backchannel encountered a fault.
pub const SEQ4_STATUS_BACKCHANNEL_FAULT: u32 = 0x00000400;
/// A device identifier's address information changed.
pub const SEQ4_STATUS_DEVID_CHANGED: u32 = 0x00000800;
/// A device identifier was deleted.
pub const SEQ4_STATUS_DEVID_DELETED: u32 = 0x00001000;

/// The client must confirm this open with OPEN_CONFIRM.
pub const OPEN4_RESULT_CONFIRM: u32 = 0x00000002;
/// The server provides POSIX-style byte-range locking semantics.
pub const OPEN4_RESULT_LOCKTYPE_POSIX: u32 = 0x00000004;
/// The server retains unlinked files while they are open.
pub const OPEN4_RESULT_PRESERVE_UNLINKED: u32 = 0x00000008;
/// The server may notify the client when a denied lock becomes available.
pub const OPEN4_RESULT_MAY_NOTIFY_LOCK: u32 = 0x00000020;

/// The write may remain in volatile storage until a subsequent COMMIT.
pub const UNSTABLE4: u32 = 0;
/// The file data and the metadata needed to retrieve it are on stable storage.
pub const DATA_SYNC4: u32 = 1;
/// The file data and all associated file metadata are on stable storage.
pub const FILE_SYNC4: u32 = 2;
