# embednfs

[![release](https://img.shields.io/github/v/tag/emrul/embednfs?label=release)](https://github.com/emrul/embednfs/tags)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Serve an application-defined filesystem over localhost from Rust. Implement
`FileSystem` once and choose a frontend for your client. The NFS server serves
macOS and Linux kernel clients. The optional SMB adapter exposes a subtree
directly to Windows applications through a UNC path.

## How this fork differs from upstream

[Peron’s original embednfs](https://github.com/PeronGH/embednfs) provides the
NFSv4.1 server and handle-based filesystem design. This fork adds client and
export-management features for applications that embed the server.

| Client | Frontend | When to use it |
| --- | --- | --- |
| macOS | NFSv4.0 | Mount with the built-in `mount_nfs` client, which negotiates minor version 0. |
| Linux | NFSv4.1 or v4.2 | Use v4.1 for sessions and optional read-only directory delegations. Mount with v4.2 for the RFC 8276 extended-attribute operations. |
| Windows | SMB | Expose a subtree to one authenticated user. The signed SMB path has been exercised with WordCraft opening, saving, replacing and reopening a document. |

The deployment target is localhost. On NFS, an embedder can recall delegations,
retire an export’s handles, or supply a persistent handle encoding across
server restarts. On SMB, it can register a share, downgrade it to read-only
while readers stay open, and retire it before reassigning the tree.
[Windows validation and deployment details](design/smb-filesystem-adapter.md#portalvfs-acceptance-result-29-november-2026)

## Architecture

The workspace contains four crates.

- **`embednfs-proto`** — XDR encoding/decoding and NFSv4.0 / NFSv4.1 protocol types
- **`embednfs`** — Embeddable server library with the filesystem traits and COMPOUND handler
- **`embednfsd`** — NFSv4 server daemon powered by embednfs
- **`embednfs-smb`** — optional SMB frontend for a single-user filesystem subtree. The embedder can register, downgrade, and retire each share independently. [Managed SMB integration](design/smb-filesystem-adapter.md#managed-share-handoff)

## Use this fork

The crates.io packages belong to the upstream project. To use this fork’s
v0.7.0 API, select the crate you need from the Git tag.

```bash
cargo add embednfs --git https://github.com/emrul/embednfs --tag v0.7.0
# For Windows shares, also add the SMB adapter.
cargo add embednfs-smb --git https://github.com/emrul/embednfs --tag v0.7.0
```

The checkout pins the development compiler in [rust-toolchain.toml](rust-toolchain.toml).
For applications using these crates as dependencies, the declared minimum Rust
versions are 1.88 for NFS and 1.95 for the optional SMB adapter.
[Release notes](https://github.com/emrul/embednfs/releases/tag/v0.7.0)

## NFS quick start

```rust
use embednfs::{MemFs, NfsServer};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let fs = MemFs::new();
    let server = NfsServer::new(fs);
    server.listen("127.0.0.1:2049").await
}
```

Then mount:

```bash
# macOS — vers=4 (the only value mount_nfs(8) accepts).
mkdir -p /tmp/embednfs
mount_nfs -o vers=4,tcp,port=2049 127.0.0.1:/ /tmp/embednfs

# Linux — vers=4.1 to opt into sessions and delegation-capable clients.
mkdir -p /mnt/embednfs
mount -t nfs4 -o vers=4.1,proto=tcp,port=2049 127.0.0.1:/ /mnt/embednfs

# Linux xattrs — use the NFSv4.2 path for RFC 8276 xattr ops.
mount -t nfs4 -o vers=4.2,proto=tcp,port=2049 127.0.0.1:/ /mnt/embednfs
```

## Serve a Windows share

Starting with v0.7.0, managed SMB share registration requires server-side signing.
Start the SMB server on loopback with `SmbServer::builder().require_signing(true)`
and provision its SMB user. Pass the subtree’s
root handle and that user’s storage request context to
`register_filesystem_share`. Windows applications can then open a path such as
`\\localhost\home\report.docx` directly over SMB. Keep the returned
`ManagedShare` to call `downgrade().await` or `retire().await` as access changes.

Use one writable adapter per tree so it can track the last writer. In v0.7.0,
managed read-only shares can grant SMB file read leases when every
writer participates in the filesystem’s shared `CacheDomain`. Writable SMB
shares continue to serve uncached I/O. The embedding application owns
storage persistence, Windows account mapping and any registry-hive checkpoint
or restore workflow. [Registration example and handoff contract](design/smb-filesystem-adapter.md#managed-share-handoff)

## NFSv4.1 Directory Delegations

embednfs supports opt-in read-only NFSv4.1 directory delegations. A Linux
kernel client that requests `GET_DIR_DELEGATION` can cache directory and
negative-lookup state while the server recalls the delegation before external
namespace mutations.

Client requirement: Linux kernel 6.19 or higher, mounted with `vers=4.1`. Older
Linux kernels may mount and pass normal NFSv4.1 workflows, but can skip
`GET_DIR_DELEGATION`; use the smoke harness with `REQUIRE_DELEGATIONS=1` when
claiming real delegation interop.

Library usage:

```rust
let server = NfsServer::builder(fs)
    .directory_delegations(true)
    .build();
```

Daemon usage:

```bash
EMBEDNFS_DIRECTORY_DELEGATIONS=1 \
EMBEDNFS_RECALL_TIMEOUT_MS=1000 \
cargo run -p embednfsd --release
```

Directory delegations are disabled by default. Embedders that mutate the backing
namespace outside the NFS request path should keep an `NfsServerControl` handle
and reserve each affected parent before applying a change.

```rust
let reservation = control.reserve_directory_mutation(&parent).await?;
publish_namespace_change().await?;
drop(reservation);
```

With a shared `CacheDomain`, the same reservation covers every NFS server
attached to the filesystem. For SMB file read caching, also reserve affected
file handles on every write path. See the [storage integration contract](design/smb-filesystem-adapter.md#sharing-cache-invalidation-across-nfs-and-smb).

The publisher holds the guard until the change is visible or definitively
aborted. For a cross-directory rename, reserve both parents. If a background
task can continue after its caller is cancelled, that task owns the guard.

The Linux product gate measures visibility after a parent-directory
namespace refresh; path-only `test -e` loops can still observe Linux dentry-cache
state after external unlink or rename. See
[`docs/linux-client-compatibility.md`](docs/linux-client-compatibility.md) for
validated kernel behavior and harness controls.

## Server Lifecycle Control

`NfsServer::control_handle()` returns an `NfsServerControl` the embedder keeps
before moving the server into `listen`/`serve`. It is the ownership boundary
for runtime lifecycle operations on a running server:

- **`retire_handles(pred)`** retires every backend object whose handle
  satisfies the predicate, dropping filehandle mappings, OPEN and lock state,
  delegations, and synthetic metadata. Retirement is **permanent and
  idempotent**: the predicate is kept as a standing fence, so a handle matching
  it can never be re-registered — a client racing the withdrawal sees
  `NFS4ERR_STALE`, not a fresh mapping. Because fences are never removed, scope
  the predicate to a generation rather than to individual objects if you retire
  repeatedly. Directory delegations are recalled first, best-effort; retirement
  never blocks on a client answering.
- **`recall_write_delegations(scope)`** recalls every write delegation held
  for objects matching the scope and reports how many. The answer is a query
  over live delegation state, not an assumption about server policy: `Ok(0)`
  means no scoped client holds write authority, verified. Deadlines belong to
  the caller. Use it before narrowing an export from writable to read-only.
- **`reserve_directory_mutation(handle)`** recalls directory delegations and
  prevents new grants through publication. **`recall_directory(handle)`**
  remains available for a one-time recall of current holders.

Filehandles are boot-scoped by default: each server start mints a random boot
nonce that prefixes every filehandle, so a handle from a previous boot is
unrepresentable in the current one and fails with `NFS4ERR_STALE` instead of
silently resolving to an unrelated object.

A backend that can name its objects durably implements `PersistentHandles`
(returned from `FileSystem::persistent_handles`). Its objects then get tagged
filehandles carrying the backend's encoding, and a handle this boot has not
seen is passed to `decode_handle`, which decides whether it still names a live
object (`Stale` if not, `Delay` if it cannot tell yet). That lets a client ride
out a server restart through ordinary NFSv4.1 recovery — reconnect, new
session, `CLAIM_PREVIOUS` reclaim — instead of remounting. Retirement fences
still apply to decoded handles.

```rust
let server = NfsServer::new(fs);
let control = server.control_handle();
tokio::spawn(async move { server.listen("127.0.0.1:2049").await });

// Later: permanently withdraw a retired generation.
let counts = control.retire_handles(|h| backend.is_retired(h)).await;
```

## NFSv4.1 Server Identity

NFSv4.1 clients use the `EXCHANGE_ID` `server_owner` and `server_scope` fields
to decide whether multiple connections can be treated as the same trunkable
server. The library default is unique per `NfsServer` instance to avoid
accidental trunking between independent localhost servers. Configure a stable
shared identity when one logical server is intentionally exposed through
multiple listeners:

```rust
let identity = embednfs::NfsServerIdentity::new("my-embednfs-server", 0, "my-embednfs-scope");
let server = NfsServer::builder(fs)
    .server_identity(identity)
    .build();
```

`embednfsd` derives a stable default identity from its canonical root and listen
address, so restarts of the same daemon keep the same identity while independent
ports/exports differ. Override it with `EMBEDNFS_SERVER_OWNER_MAJOR_ID`,
`EMBEDNFS_SERVER_OWNER_MINOR_ID`, and `EMBEDNFS_SERVER_SCOPE`.

## Authentication Flavors

By default the server accepts and advertises AUTH_SYS and AUTH_NONE. Restrict
the accepted RPC authentication flavors with an `AuthPolicy`; a non-NULL RPC
request whose credential flavor is not allowed is rejected at the RPC layer with
`AUTH_TOOWEAK`, before any filesystem call, and `SECINFO` / `SECINFO_NO_NAME`
advertise exactly the configured flavors. RPC NULL is always accepted because it
is the standard no-op round-trip probe:

```rust
use embednfs::{AuthPolicy, NfsServer};

// Require AUTH_SYS on every non-NULL request.
let server = NfsServer::builder(fs)
    .auth_policy(AuthPolicy::sys_only())
    .build();
```

`AuthPolicy::new([AuthFlavor::Sys, AuthFlavor::None])` sets an explicit list (the
order is the `SECINFO` preference order). Only AUTH_SYS and AUTH_NONE are
meaningfully authenticated; a malformed AUTH_SYS credential still fails with
`AUTH_BADCRED`. The `RequestContext` passed to the filesystem still distinguishes
`AuthContext::Sys` from `AuthContext::None`, so a backend can additionally treat
a missing AUTH_SYS identity as unprivileged.

The builder's `.id_mapper(...)` controls how numeric AUTH_SYS uids/gids are
rendered as NFSv4 `owner`/`owner_group` strings; the default `NumericIdMapper`
renders the numeric ids directly, which is what the localhost use case wants.

## NFS state limits

`NfsServer::builder(fs).state_limits(...)` sets the bounds on retained NFS state.
The defaults allow 16,384 open states, 8,192 lock states, and 256 ranges per lock
state. Open capacity becomes available on close, lease expiry, or object
retirement. The backend and named-attribute handle registries are unlimited by
default so long-running exports can keep issuing handles. An explicitly
configured registry limit counts distinct objects over the export's lifetime.
Use `NfsServerControl::retire_handles` when withdrawing backend handles to
release their registry entries and associated named-attribute state.

COMPOUND requests carry at most 64 operations. NFSv4.1 and v4.2 sessions may
negotiate lower operation counts and reply sizes. NFSv4.0 replies have a 4 MiB
budget across RPC fragments.

## Filesystem API

The filesystem API is handle-based and models the exported filesystem rather than the raw backing store. Weak backends such as exFAT- or S3-style adapters are expected to provide stable handles, exported attrs, and any overlay metadata they need behind the trait.

### Core Trait

The [`FileSystem` trait](crates/embednfs/src/fs.rs) defines lookup, metadata,
paged directory reads, file I/O and namespace mutations. [`MemFs`](crates/embednfs/src/memfs/core.rs)
is a working implementation.

When migrating a backend to v0.6.0, forward the full `RenameRequest`. Check
the destination replacement policy and any expected source handle atomically
with the rename. An SMB client can hold a file open after another actor moves
it and reuses its old name. In that case, return `FsError::Stale` so the open
client cannot rename the replacement. [Filesystem migration](design/smb-filesystem-adapter.md#filesystem-migration)

- `Handle` is opaque backend identity. It is not the NFS wire handle and not the exported `fileid`.
- `Attrs` carries the exported metadata view. The stable NFS identity is the `(fsid, fileid)` pair; `fileid` only needs to be unique within its `fsid`.
- `RequestContext` is passed to every op so adapters can make explicit policy decisions.
- `readdir()` is paged and cookie-driven, with optional inline attrs for `READDIR` hot paths.
- `FsError::Delay` maps exactly to `NFS4ERR_DELAY`: a transient refusal where the current filehandle stays valid and the client is expected to retry. Use it for a backend whose admission is temporarily paused; when an operation has actually failed, `FsError::Io` or another specific error is the honest answer.

### Extension Traits

The server will use these when present:

- `Xattrs` for macOS named attributes / xattrs / named streams, and the Linux NFSv4.2 xattr ops
- `Symlinks` for `CREATE symlink` and `READLINK`
- `HardLinks` for `LINK`
- `CommitSupport` for explicit `COMMIT`
- `OpenLifecycle` for write-open and final-writer notifications
- `PersistentHandles` for backend-defined NFS filehandles that survive server restart

If an extension trait is absent, the server returns the appropriate NFS unsupported/type errors and does not advertise the feature where that matters.

## Apple-Focused Operation Support

Implemented for normal Apple/macOS client flows:

- `EXCHANGE_ID`, `CREATE_SESSION`, `SEQUENCE`, `DESTROY_SESSION`, `DESTROY_CLIENTID`
- `PUTROOTFH`, `PUTFH`, `GETFH`, `LOOKUP`, `LOOKUPP`, `SAVEFH`, `RESTOREFH`
- `GETATTR`, `ACCESS`, `OPEN`, `CLOSE`, `OPEN_DOWNGRADE`
- `READ`, `WRITE`, `COMMIT`, `READDIR`, `SETATTR`
- `CREATE` for directories and symlinks
- `REMOVE`, `RENAME`
- `LOCK`, `LOCKT`, `LOCKU`
- `SECINFO_NO_NAME`
- `OPENATTR`
- `NVERIFY`
- `RECLAIM_COMPLETE`, `FREE_STATEID`

Supported through extensions:

- `READLINK`
- `LINK`
- macOS named-attribute and xattr flows behind `OPENATTR`

The server limits named-attribute file values written through `OPENATTR` to
16 MiB. A larger create, resize, or write returns `NFS4ERR_FBIG`. Backends can
enforce smaller limits.

Linux xattr ops on the NFSv4.2 path (RFC 8276), served through the `Xattrs`
extension trait:

- `GETXATTR`, `SETXATTR`, `LISTXATTRS`, `REMOVEXATTR`

The NFS server admits up to 256 TCP connections and 256 outstanding RPC
requests, with at most 64 requests per connection. It closes new connections
beyond that limit. When request capacity is exhausted, the server stops reading
from the connection until a request completes, so replies already in progress
are still delivered. A connection that is carrying delegation recalls keeps
reading; its NFSv4.1 and v4.2 requests receive `NFS4ERR_DELAY`, except
DELEGRETURN requests, which use reserved capacity. NFSv4.1 and v4.2 sessions enforce
the negotiated request, reply, and cached reply sizes and COMPOUND operation
count. The server supports up to 1,024 client records and 512 sessions, with
up to eight sessions per client.

Opt-in Linux NFSv4.1 directory-delegation support:

- `GET_DIR_DELEGATION`
- callback `CB_SEQUENCE` and `CB_RECALL`
- state-aware `DELEGRETURN`, `TEST_STATEID`, and `FREE_STATEID` for directory delegations

Kept as cheap compatibility ops:

- `SECINFO`
- `PUTPUBFH`
- `VERIFY`
- `DELEGPURGE`
- `BIND_CONN_TO_SESSION`

Explicitly unsupported:

- `BACKCHANNEL_CTL`
- `GETDEVICEINFO`, `GETDEVICELIST`
- `LAYOUTGET`, `LAYOUTRETURN`, `LAYOUTCOMMIT`
- `SET_SSV`
- `WANT_DELEGATION`

Implemented for NFSv4.0 mount paths (returned `NFS4ERR_NOTSUPP` if a v4.1 client sends them, per RFC 8881):

- `SETCLIENTID`, `SETCLIENTID_CONFIRM`
- `RENEW`
- `OPEN_CONFIRM`
- `RELEASE_LOCKOWNER`

## Testing

```bash
cargo clippy --workspace
cargo test --workspace
bash scripts/ensure-nfs4j-client.sh
cargo test -p embednfs --test nfs4j_smoke -- --ignored --nocapture
cargo test -p embednfs --test nfs4j_stress -- --ignored --nocapture
./scripts/smoke-macos-nfs41.sh
./scripts/smoke-linux-nfs41.sh
```

The integration suite exercises the full RPC path over TCP and includes raw `OPENATTR`/named-attribute flows for macOS-style clients.

`cargo test --workspace` also runs the small default foreign-client interoperability smoke lane through `nfs-rs`.

The ignored `nfs4j` smoke and stress tests use the pinned harness from `https://github.com/PeronGH/nfs4j.git` at commit `9d433b98bf56ea6d5cf791388c9d75ad32d5d0f2`. `scripts/ensure-nfs4j-client.sh` caches the harness and its Maven dependencies under `${XDG_CACHE_HOME:-$HOME/.cache}/embednfs/nfs4j`. Set `NFS4J_CACHE_DIR` to change that location. The script reuses the jar while the pinned source and the test patch stay the same.

For a genuine localhost/macOS smoke test, `scripts/smoke-macos-nfs41.sh` starts `embednfsd`, mounts it with `mount_nfs` using NFSv4.0, and exercises basic create/write/read/rename/remove/rmdir behavior through the kernel client. `scripts/smoke-linux-nfs41.sh` is the Linux-client counterpart, covering the NFSv4.1 session path and the directory-delegation gate (`REQUIRE_DELEGATIONS=1`).

Many of the protocol conformance tests are adapted from the maintained `pynfs` tree at `git://git.linux-nfs.org/projects/cdmackay/pynfs.git`.

## Attribution

[Peron (PeronGH)](https://github.com/PeronGH) created embednfs and published
the original NFS server, protocol crate and daemon. [Emrul Islam](https://github.com/emrul)
maintains this fork. [Original repository](https://github.com/PeronGH/embednfs)

## License

MIT — Copyright (c) 2026 Peron. See [LICENSE](LICENSE).
