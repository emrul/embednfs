# Serving Portal files over localhost SMB

## Workload and ownership

A signed Windows client opens a temporary sibling, writes a complete document,
closes it, and renames it onto an existing name. Explorer also enumerates
directories while applications hold files open. The Windows editor traces are
in [the profile spike results](smb-windows-profile-spike-results.md).

Use the SMB server for negotiation, authentication, share modes, byte-range
locks, durable handles, signing and transport. Put storage translation in a
separate adapter crate so NFS users keep their existing dependencies and Rust
toolchain requirements. The tested SMB revision requires Rust 1.95. The NFS
workspace declares 1.88.

Bind each share to one admitted Portal tree, one authenticated user and the
corresponding filesystem request context. SMB 0.8 passes paths and open
options to its backend and supplies no per-call session identity. A share
configured for multiple independent storage principals needs an upstream
context-bearing interface. Keep the export root pinned and verify parent
traversal permissions. Grant withdrawal must stop new opens, invalidate cached
handles and quiesce outstanding operations before it acknowledges retirement.

## Namespace operations

Pass the destination policy to the filesystem as part of rename. RFC 8881
section 18.26 permits compatible replacement, including an empty directory.
SMB requests either a vacant destination or replacement of a non-directory.
A same-name rename of an existing object succeeds. A second hard link is a
distinct destination entry for SMB collision checks. NFS retains both names
when both already refer to the same object.

Check the destination inside the backend's namespace transaction. PortalVfs
already holds a per-tree namespace write guard and reads the target inode.
Reuse that read before changing manifest links, local entries or accounting.
A lookup followed by an unconditional rename in the adapter would race with
another creator. An unsupported policy must fail before the first mutation.

## Open handles and the data path

Resolve components relative to the share root on open. Retain the backend
object handle in each SMB open, including across renames and durable reconnect.
Reads and writes then need one data operation on that handle. Return the
backend's Bytes directly and transfer an owned write buffer into Bytes.
Preserve short-read and short-write counts. Serialize writer transitions for
the affected object. Capture Portal's pre-edit state before truncation or the
first write. The final writer close drives publication. Reconnect keeps the same
writer alive until close or expiry. The first adapter disables leases and durable
reconnects pending invalidation and retirement support. Flush must provide
the requested durability.

The tested SMB 0.8 read handler converts Bytes to a Vec before encoding. Its
directory cursor collects the complete listing at first query. The adapter can
request attributes in readdir pages to avoid one stat per entry, but bounded
first-page memory requires a paged cursor in the SMB server itself. These are
specific upstream performance costs. Cache invalidation and case-folded lookup
belong with the backend's namespace changes. A path cache without generation or
invalidation guarantees can resolve a renamed or revoked object incorrectly.

## Verification and performance measurements

1. Race two distinct sources to one vacant name. Exactly one rename succeeds
   and the losing source remains. Exercise hard-link aliases and directory
   replacement under both protocols' policies.
2. Repeat the measured WordCraft save with PortalVfs. Check both document
   revisions, the final namespace and the published contents after frontend
   restart. Exercise overlapping writers, disconnected clients, grant withdrawal
   and publication failures independently of the editor.
3. Compare the native SMB filesystem backend, the adapter over an in-memory
   backend, and PortalVfs on the same host with the same signing and cache
   settings. Measure large sequential read/write throughput and CPU, small-file
   open/rename/close latency (median and p95), and time and peak memory to
   return the first page of a 10,000-entry directory. Record operation counts
   per request. Keep publication latency separate from transfer throughput.

[SMB backend contract](https://github.com/emrul/rust-smb-server/blob/c57fe2c/src/backend.rs)
and [NFS RENAME](https://www.rfc-editor.org/rfc/rfc8881#section-18.26) define
the protocol-facing semantics.

## PortalVfs acceptance result, 29 November 2026

WordCraft 0.19.1 on n5 saved an original document to redirected Documents on
a signed UNC share, reopened it, replaced it with a revised document and
reopened the revision. After shutdown and restart of the Portal server with
the same data directory, a fresh WordCraft process reopened the revised text.
The client copy was 6,933 bytes. Its BLAKE3 digest matched the final inode's
stored blob hash, and Documents contained only `portal.docx`.

The client ran on Windows and the server on macOS through an SSH tunnel.
This run establishes editor and persistence behavior. Throughput, CPU and
directory memory measurements require the same-host comparison above. The
tested SMB server also discards the backend error on explicit CLOSE. A failed
Portal publication must reach the client before this path is production-ready.

A separate local smoke measurement used the debug Portal server and a Python
smbprotocol client on macOS loopback, with signing required. A single stream
wrote 16 MiB in 1 MiB application blocks at 4.5 MiB/s including final close,
and read it at 2.6 MiB/s including byte comparison. Thirty 4 KiB temporary
file writes, closes and replacement renames took 60.3 ms median and 66.6 ms
p95 after one warmup. The writer requested generic write. SMB 0.8 denied
growth with the Python client's default write mask, which omitted append
access. The server and client shared the build host during the measurement.
Use release builds, controlled host load and the three backends above for
capacity decisions.

## Acceptance criteria from the initial spike

The example exports a standalone tree. The managed Portal coordinator still
needs to fence withdrawn generations, drain active operations, preserve
readability on downgrade and prevent an old handle or directory cursor from
surviving regrant of the same share name. Acquire admission for the duration
of each operation so an idle open cannot keep a grant alive.

The adapter currently receives source and destination paths for rename. Carry
the expected open-object identity into the namespace transaction and reject a
source name that has since been reused. Test replacement of an open destination,
including the lifetime of the displaced inode. The managed-share results below give the Windows rule for an open SMB destination.

Inject a final-writer publication failure after successful WRITE and FLUSH.
Explicit CLOSE must return the mapped error after retiring the file ID and
releasing locks. Check the previous published bytes and recoverable draft, then
exercise the editor's response. Disconnect and expiry must record failures
through server diagnostics.

## Publication failure verified, 29 November 2026

The adapter pins the local SMB fork at `8d75c3a`. Its signed dispatcher
regression injects disk-full on backend CLOSE after successful WRITE and
FLUSH. The client verifies the error signature, a repeated CLOSE observes
a retired file ID, and the path can be reopened.

A separate signed loopback test used two SMB writers on a real Portal tree.
After writing and flushing a revision, the fixture rejected enqueue and
refresh operations on the disposable SQLite publication queue. The first
writer closed successfully. Final-writer CLOSE returned
`STATUS_UNEXPECTED_IO_ERROR` and the inode still referred to the prior
published digest. After removing the fault, opening and closing a writer
published the previously saved draft. A fresh read and the stored BLAKE3
digest both matched the revised bytes. Editor behavior on this failure and
managed-grant retirement remain separate acceptance cases.

## Signed loopback release baseline, 29 November 2026

All three backends ran on the same Apple M3 Max with release optimization,
the same SMB fork, Python smbprotocol 1.17.0, one signed connection and one
outstanding operation. Leases and durable handles were disabled. Each run
used a fresh tree, one warmup and three measured 16 MiB transfers using
1 MiB application blocks. Writes exclude FLUSH and CLOSE. Reads include a
byte comparison. The small save includes create, 4 KiB write, close and
replacement rename, with 30 samples after warmup.

| Backend | Write MiB/s | Read MiB/s | Final close after flush, median ms | Small save median / p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Native filesystem | 63.83 | 33.45 | 0.28 | 2.0 / 2.4 |
| Adapter with MemFs | 64.08 | 33.73 | 0.27 | 1.9 / 2.2 |
| Adapter with PortalVfs | 60.72 | 32.52 | 35.02 | 51.6 / 78.5 |

Server CPU time over the full run was 2.78, 2.75 and 3.35 seconds respectively.
Peak resident memory was 56, 87 and 99 MiB. The close result points to
Portal publication as the next place to profile for editor latency. The
workstation was shared, and the single-client run leaves concurrent capacity,
large-directory memory and first-page latency unmeasured.

## Signed reads with the Windows SMB client

The transport benchmark compares the native filesystem example on Windows with
the same server after streamlining READ responses. For a standalone READ, the
server now copies the backend buffer directly into the SMB response and signs
the assembled message once. TCP framing still copies the response. Compound
responses include padding in each command's signature.

Run the [DiskSpd harness](../scripts/bench-smb-reads.ps1) in a dedicated
directory on a Windows machine with alternate SMB port support. Build
`minimal-smb-example` in release mode from each server revision with the same
compiler and Cargo.lock. Place the binaries in that directory as `baseline.exe`
and `candidate.exe`, and extract Microsoft DiskSpd so its executable is at
`DiskSpd/amd64/diskspd.exe`. Run `pwsh -File <path-to-bench-smb-reads.ps1>`
from that directory. The harness starts one loopback server at a time, requires
integrity on the client mapping, and records throughput and server process CPU
time for each sample. Each server and its mapping stop after its run.
[Microsoft DiskSpd releases](https://github.com/microsoft/diskspd/releases)

On 30 November 2026, n5 ran Windows 11 Pro for Workstations build 26300 on a
six-core Xeon W-1250P. Both binaries used Rust 1.96.0 MSVC and the same
dependency lockfile. We compared [the v0.6.0 server revision](https://github.com/emrul/rust-smb-server/commit/316be42)
with [the optimized revision](https://github.com/emrul/rust-smb-server/commit/3966b37).
Windows negotiated signed, unencrypted SMB 3.1.1 over loopback for all six
server starts. DiskSpd 2.3 used one worker, sequential reads and unbuffered
client I/O on a 256 MiB file. Each build ran each cell for six seconds in
three pairs, alternating build order between pairs. The table reports medians.
CPU seconds per GiB measures the SMB server process over the sample divided
by the bytes the client read.

| Read size | Outstanding reads requested | Baseline MiB/s | New MiB/s | Baseline CPU s/GiB | New CPU s/GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | 1 | 128.2 | 159.4 | 7.84 | 6.30 |
| 64 KiB | 4 | 225.3 | 231.2 | 7.08 | 5.53 |
| 64 KiB | 16 | 224.2 | 230.1 | 7.03 | 5.67 |
| 1 MiB | 1 | 53.1 | 60.7 | 6.43 | 3.83 |
| 1 MiB | 4 | 192.2 | 250.8 | 5.47 | 3.09 |
| 1 MiB | 16 | 232.3 | 308.7 | 5.16 | 2.41 |

At 1 MiB and depth 4, throughput improved by 30.5% and server CPU per GiB
fell by 43.5%. At 64 KiB and depths 4 and 16, the roughly 3% throughput
differences are small for three runs, though server CPU per GiB fell at both
depths. These figures cover the native filesystem backend and the shared SMB
response path. Portal publication and Windows application save times were
outside the measurement. The published harness also passed a separate smoke
run. Some repeat smoke runs returned Windows system error 53 while creating
the alternate-port mapping, before SMB negotiation. All 36 timed samples
completed successfully.

## Paged directory enumeration

The SMB adapter asks the filesystem for at most 128 entries per page, including
attributes. Each directory open retains its pattern, a continuation cookie and
unconsumed entries from the current page. The cookie advances over filtered
entries, and an overflowing first record stays pending for the client's retry.
A restart discards the cursor and begins at the start. The in-memory reference
filesystem maintains names in lexical order so the first page requires no
directory-wide sort. Its positional cookies still require skipping earlier
entries on later pages. Backends implementing only the original SMB listing
method retain snapshot enumeration.

Two release builds used the same signed Python smbprotocol client and a MemFs
directory prepopulated with 10,000 files on macOS loopback. A 4 KiB first query
returned 103 records on both builds. Median first-query latency across five
warm directory opens fell from 35.66 ms to 1.25 ms with SMB fork revision
`50bc6c4`. A complete scan returned
each file and each dot entry exactly once.

In a separate run, 32 directory handles on one connection each read their
first page and stayed open. Process resident memory rose by 34,544 KiB with
snapshots and 624 KiB with paging, measured from just before the opens. Peak
server resident memory for those runs was 57.94 MiB and 22.16 MiB respectively.
Signed queries also verified a sparse match near the end, single-entry
continuation, restart with and without a new pattern, and retry after the
first entry exceeded the response buffer. These measurements cover the
adapter over MemFs. Native snapshot backends and Portal have different
storage costs.

## Managed share handoff

Portal owns the grant, the Windows account mapping, the share name and the
storage principal. Start the SMB server on loopback with
`SmbServer::builder().require_signing(true)` and provision the SMB user.
Managed registration checks this setting before looking up the root. The
setting applies to every authenticated session on that server.
When the coordinator admits a tree, resolve its root handle under that user's
request context and register it. Keep the returned controller in the same
generation record as the tree. Exactly one writable adapter may own a given
tree at a time.

~~~rust
let export = embednfs_smb::register_filesystem_share(
    &server.config_handle(), "home", "editor", embednfs_smb::Access::ReadWrite,
    fs.clone(), tree_root, request_context,
).await?;
~~~

- **Downgrade** — call `export.downgrade().await` while the old storage grant
  can still finish admitted writes and publish. The adapter fences fresh
  mutations, waits for admitted ones, and finishes each writer once, including
  idle file handles. Retained handles can still read. A final publication error
  reaches the coordinator and a repeated downgrade returns the recorded result.
- **Withdraw** — call `export.retire().await` before releasing or reassigning
  the storage grant. New operations on that binding are refused. Retirement
  drains writer callbacks, disconnects trees, invalidates buffered directory
  cursors and waits for outstanding references to the retired binding.
  Cancelling a waiter leaves cleanup running. Keep the controller to rejoin it.
  A failed publication leaves writes fenced and the backend's draft recovery
  policy in effect. Surface that failure before reporting a clean transition.
- **Regrant** — register a new export after retirement, even for the same SMB
  user and share name. The client makes a fresh tree connection. Retrying
  retirement on the old controller cannot withdraw the replacement. Use the
  generation controller for these transitions and serialize Portal's grant
  changes for a given tree. The filesystem and protocol handles are scoped to
  the generation admitted at registration.
- **Registry** — profile checkpoints, SID translation and restoration before
  Windows sign-in belong to the profile component. Register the filesystem tree
  here to serve redirected files.

### Filesystem migration

`FileSystem::rename` takes `RenameRequest<'_, Self::Handle>`. A wrapper forwards
the full request. NFS sends `RenameMode::ReplaceCompatible.into()`. SMB sends
the destination policy plus the original open object's filesystem handle.
PortalVfs should compare that handle's tree slot and inode with the source
entry **under its existing namespace write guard**, before handling a same-name
rename, removing links or updating accounting. Return `FsError::Stale` on a
mismatch. Backends that cannot check the condition atomically return
`FsError::Unsupported` before any mutation.

For a distinct destination already open over SMB, the ordinary Windows rename
used by WordCraft returns `STATUS_ACCESS_DENIED`. After that handle closes,
the same replacement can succeed. [Microsoft FileRenameInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/87f86c9b-6c2a-4803-84b7-131a74a434fa)

### Handoff validation

A disposable build of the standalone PortalVfs fixture used the managed
registration API and the source-identity check under Portal's namespace
lock. A signed SMB client on macOS loopback exercised these cases:

- An open source was moved and its old name reused through the backend. SMB
  rename on the old file ID failed. The moved file, replacement source and
  existing destination all retained their expected contents.
- Replacing an open SMB destination failed. Closing the destination permitted
  the temporary-file replacement and a fresh open returned the revised bytes.
- Downgrading with a writer open published its last bytes, verified against
  Portal's SQLite blob digest. The same file handle could read and further
  mutations were refused.
- With a SQLite write transaction deliberately holding up publication, downgrade
  stayed pending. Directory enumeration continued, a fresh write was refused,
  and releasing the transaction allowed downgrade to finish.
- A publication fault returned an error on downgrade, repeated downgrade,
  explicit final close and retirement. The previous published digest survived.
  Removing the fault and reopening a writer on a new grant recovered the draft.
- Withdrawal followed by same-name regrant rejected the original file ID and
  a directory continuation with buffered entries. A new tree connection could
  write, including after a repeated withdrawal on the old controller.

The handoff uses a standalone Portal tree. The managed coordinator must
sequence these calls with its own admission, publication, and storage-lease
transitions. Windows desktop checkpoint timing and profile restoration have
separate validation in the profile spike results.

## Sharing cache invalidation across NFS and SMB

On main after v0.6.0, a filesystem can expose one `Arc<CacheDomain<Handle>>`
through `FileSystem::cache_domain`. Every adapter for the same live storage
objects must share that instance and identify each object by the same stable
handle, including through hard links. For an in-memory example, pass an
`Arc::new(MemFs::with_cache_domain())` to both `NfsServer::builder_shared`
and `register_filesystem_share`.

Opting in is a storage contract. Before changing bytes, metadata, or directory
entries, each publisher reserves the affected handles. This includes writes
from background sync and any other path that can publish to the tree. Acquire
reservations before taking storage locks. A rename covers the source, any
displaced object and both parents. If path resolution can race another writer,
recheck the identities under the namespace lock and retry if they changed.
Hold all guards until publication succeeds or definitively aborts. When a
caller can be cancelled while the write continues, the publishing task owns
the guards. Independent processes need coordination with the same publisher
before they can change the storage behind a cacheable export.

The shared reservation fences new grants through publication. Each frontend
still owns its protocol state. A signed, managed, read-only SMB share can
grant file read caching. A conflicting reservation schedules a break to zero
rights, which requires no client acknowledgement for a read-only lease.
Share retirement also breaks outstanding read leases. Writable and unmanaged
SMB shares keep caching disabled. Durable reconnects and handle or write
caching are outside this implementation. NFS recalls directory delegations
on affected directories across attached servers. If a recall races the grant
reply, the NFS callback identifies the originating session, slot and sequence.
[RFC 8881 callback ordering](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.3)
and [SMB lease breaks](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/c367fad4-c00f-4778-913d-c0560ead1360)

On n5, Windows negotiated signed SMB 3.1.1 and read a 64 KiB file. After
warming the handle, 32 more reads generated zero SMB READ requests with a
read lease, versus 32 with leasing disabled. An NFSv4.1 write through a hard
link triggered an SMB break. The same Windows handle then read the replacement
bytes. After a fresh lease grant, retiring the share triggered another break
and the old handle could no longer read. This measures wire requests on the
repeated-read workload, not throughput.
