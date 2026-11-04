# Spike: Windows Profiles Over a Localhost SMB Server

Status: plan, not yet run
Host: n5 (Windows 11 Pro for Workstations 25H2, NTFS), native MSVC toolchain
Consumer: portal-sync (`~/dev/emrul/portal-sync`)

## Why This Spike Exists

Before writing an `embednfs-smb` frontend, find out whether Windows will run
a portal-sync profile when the user-data half of that profile is served from a
localhost SMB share. Find out, too, which SMB features that workload actually
uses. Both answers come from real Windows behaviour, not from reading specs, so
this spike uses an existing SMB server and writes no embednfs code.

### The design under test (option C, file-level hybrid)

| Part of the profile | Where it lives | Synced by |
|---|---|---|
| Profile core: `NTUSER.DAT`, `UsrClass.dat`, `AppData\Local`, anything that requires a local path | Real local NTFS under `C:\Users\<user>` | portal-sync local-path sync. The hive is restored before logon and captured after logoff, because it is locked during the session. |
| User data: Documents, Desktop, Pictures, Downloads and possibly `AppData\Roaming` | Redirected to `\\<loopback>\<share>\<user>\...` | `embednfs-smb` over `PortalVfs` in the real build. In this spike, a stand-in server. |

### Options this rules in or out

- **A:** the whole profile on SMB. Expected to fail on app compatibility, and
  not tested beyond what the `AppData\Roaming` track shows.
- **B:** a VHDX image attached over SMB. This is FSLogix's model, with no
  file-level policy, restore or conflict handling. It is the fallback if C fails
  for user data.
- **C:** this design.

### Constraints that shape it

- Machines are not domain-joined.
- Each machine gets ephemeral local user accounts, so the same person has a
  different SID on every machine.
- NFS and SMB never serve the same tree.

## Stand-in Server

Use rust-smb-server (`github.com/emrul/rust-smb-server`, MIT), built natively
on n5. It has the following, which is enough for this spike:

- SMB 2.0.2 to 3.1.1;
- NTLMv2;
- HMAC and AES-CMAC signing;
- leases;
- durable handles;
- byte-range locks;
- a local-filesystem backend that serves a directory.

Known gaps are listed below. Hitting one is a finding, not a blocker.

| Gap | Where it shows up | What it means |
|---|---|---|
| Security descriptors | `handlers/query_info.rs:76` returns `STATUS_INVALID_DEVICE_REQUEST` | No Windows permissions on files or folders |
| Alternate data streams and extended attributes | Not implemented | Edge's `Zone.Identifier` stream cannot be stored |
| FSCTLs beyond negotiate validation | Not implemented | No server-side copy, sparse files or reparse points |
| AES-GMAC signing | Only the constant is defined | Windows falls back to the slower AES-CMAC |
| Host-side change notify on Windows | Not implemented | Changes made outside the server are not reported to the client |

Before starting, turn on its request tracing. The spike needs, for every
request it answered with `STATUS_NOT_SUPPORTED`, `STATUS_INVALID_*` or
`STATUS_NOT_IMPLEMENTED`, a record of:

- the command;
- the info class, FSCTL or create context involved.

That list becomes the feature list for `embednfs-smb` (see Deliverables). If the
tracing cannot record this, add a small local patch that logs it.

## Step 0: Getting Windows to Reach the Server

None of the later steps can run until a plain UNC path reaches the stand-in
server, so settle this first.

1. **Port 445.** It is held by Windows' own file server (`LanmanServer`).
   Try these in order:
   1. **Alternative-port client mapping.** Windows 11 24H2 and later, and Server
      2025, can reach SMB on a non-default port. Check that the mapping applies
      to a *bare UNC path*, which is what folder redirection uses, and not only
      to `net use` drive mappings. Record the exact command or policy that made
      it work. This is unverified: confirm the syntax and whether it covers bare
      UNC paths.
   2. **Disable `LanmanServer`** and bind the stand-in server to
      `127.0.0.1:445`. This is acceptable on provisioned machines. Record any
      side effects, such as a loss of admin shares or print sharing.
2. **Signing.** Leave the client defaults alone, with signing required. Record
   the negotiated dialect and signing algorithm from the server log. Do not
   change machine-wide signing policy, because the product cannot ship with it
   relaxed.
3. **Credentials.** Create the local test account, then register its share
   credentials (`cmdkey /add:<host> /user:<smbuser> /pass:<generated>`) from a
   logon-time script running as that user. Confirm Explorer reaches the share
   without a prompt, and that guest access is not needed.

**Exit:** with only the account's own credentials, `dir \\<host>\<share>\` works
from a fresh logon session.

## Step 1: Redirecting the User-Data Folders

Without a domain there is no Group Policy folder redirection. Redirect folders
through the user's shell folder values instead
(`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`):

| Folder | Value name |
|---|---|
| Documents | `Personal` |
| Desktop | `Desktop` |
| Pictures | `My Pictures` |
| Downloads | `{374DE290-123F-4565-9164-39C4925E467B}` |
| `AppData\Roaming` | `AppData`. Leave this for Step 3. |

Steps:

- Find out *when* the values must be written for the shell to use them at first
  logon. Candidates are the Default User hive, a pre-logon load of the user's
  hive, or a logon script followed by an Explorer restart. Record what works.
- Disable Offline Files (`CscService`) for the spike. It intercepts UNC paths
  and would hide the server's real behaviour. Record whether leaving it on
  changes anything.

**Exit:** after logon, Explorer's Documents, Desktop, Pictures and Downloads
resolve to the share, and new files appear in the served directory.

## Step 2: App and Shell Matrix (User Data)

Run each row on a fresh logon. Record:

- pass, degraded or fail;
- what the user saw;
- any unsupported requests in the server log;
- the time taken where a timing is listed.

| # | Test | What to watch for |
|---|---|---|
| 2.1 | Explorer: open a folder with 10,000 small files; sort it; search it | Time to first paint and to a full listing; how many directory queries hit the server |
| 2.2 | Explorer: copy 1 GB in and out; copy a 5,000-file tree within the share | Throughput, and whether Explorer tries server-side copy (copychunk) and falls back |
| 2.3 | Explorer: delete, then look at the Recycle Bin | Redirected folders delete permanently, with a different prompt; record the UX |
| 2.4 | Thumbnails and preview pane for images and PDFs | Extra reads; stalls |
| 2.5 | Word and Excel: create, save, autosave, reopen, keep two documents open | Save-to-temp-then-rename sequences, lock files (`~$*`), share modes, leases, errors |
| 2.6 | Edge: download a file into Downloads, then open it | The `Zone.Identifier` stream write fails; does the download fail, warn or quietly drop the Mark of the Web? |
| 2.7 | Windows Search: search Documents from Start and from Explorer | Whether redirected folders are indexed or searched slowly; record either way |
| 2.8 | OneDrive: sign in and attempt Known Folder Move | Expected to refuse network folders; record the exact message, since customers will see it |
| 2.9 | Developer workload: `git clone` a medium repo into Documents, `git status`, a build in VS Code | Small-file metadata cost; any file-watcher errors (change notify) |
| 2.10 | Notepad, Paint, the Photos app and a Store app saving to Documents | Store and modern apps rejecting UNC-backed known folders |
| 2.11 | Sleep and resume, then stop and restart the server mid-session | Durable-handle reconnect; what open apps show |
| 2.12 | Microsoft Defender real-time scanning during 2.2 and 2.9 | Extra reads, and the share of time spent in them |

**Baseline:** repeat 2.1, 2.2 and 2.9 with the folders on local NTFS. The
results doc should give each SMB result as a multiple of the local result.

## Step 3: `AppData\Roaming` (Decide Which Half It Lives In)

Redirect `AppData` to the share as well. Then test:

- Edge profile, history and extensions;
- Teams, if installed;
- VS Code settings;
- any Electron app;
- Office settings.

This step only decides whether `AppData\Roaming` belongs on the share or in the
local profile core. If it degrades, it goes in the core.

## Step 4: Local Profile Core With Ephemeral SIDs

This step uses no SMB. It checks the other half of option C.

1. On machine state 1, log on as account `alice` (SID S1). Customise wallpaper,
   Explorer options and an app's registry settings. Log off.
2. Capture `C:\Users\alice`, including `NTUSER.DAT` and
   `AppData\Local\Microsoft\Windows\UsrClass.dat`, after logoff. Confirm the
   hive is unlocked at that point, and record how long after logoff it becomes
   readable.
3. Delete the account and its `ProfileList` entry. Create a new `alice` (SID
   S2).
4. Restore the captured directory as S2's profile before first logon. Either:
   - pre-create the `ProfileList\<S2>` entry pointing at it; or
   - let Windows create the profile, then swap the contents in before the next
     logon.

   Record which approach works.
5. Log on as S2. Record whether Windows:
   - loads the profile;
   - falls back to a temporary profile;
   - loads it with settings missing or broken.
6. If it fails, re-permission the hive offline (load it, rewrite the S1
   permissions to S2) and repeat. Record exactly what had to be rewritten:
   - file permissions on the profile directory;
   - permissions on keys inside `NTUSER.DAT` and `UsrClass.dat`;
   - SID-named keys or values;
   - per-SID entries elsewhere, such as the Store app registry under
     `HKLM\...\Appx`.

**Exit:** a restored profile loads for a new SID with settings intact, and the
re-mapping steps are known and scriptable. Or the step shows this is not
achievable without a different design.

## Deliverables

1. **Results doc** (`design/smb-windows-profile-spike-results.md`), with one
   section per step:
   - each Step 2 row's result and evidence (server log excerpts, timings);
   - the port, credential and redirection recipes from Steps 0 and 1;
   - the `AppData\Roaming` decision from Step 3;
   - the SID re-mapping recipe or blocker from Step 4.
2. **Feature list for `embednfs-smb`.** Turn the unsupported-request trace into
   a table with these columns:
   - command, info class, FSCTL or create context;
   - which test triggered it;
   - the effect when unsupported;
   - priority: must, should or ignore.

   This replaces guesswork in the `embednfs-smb` design doc. Known candidates to
   confirm or drop:
   - security descriptors generated with the session's user as owner;
   - `Zone.Identifier` streams;
   - copychunk;
   - AES-GMAC signing;
   - case-insensitive lookup cost;
   - change notify for files changed by peers.
3. **Go/no-go recommendation:**
   - **C proceeds** if Steps 2 and 3 are pass or degraded-but-acceptable for
     Explorer, Office, Edge and the developer workload, and Step 4 has a
     scriptable recipe.
   - **B is reconsidered** if user data fails fundamentally on a UNC path. That
     means hard failures in Office, the shell or Store apps, not missing
     features the frontend can add.
   - **Step 4 needs its own design** if it is blocked, whichever of B or C is
     chosen.

## Out of Scope

- Any `embednfs` or `PortalVfs` code.
- P2P sync and on-demand fetch. The stand-in serves a plain local directory, so
  latency from `FsError::Delay` is not measured here. Plan that as a follow-up
  once `embednfs-smb` exists: test the server holding a request with
  `STATUS_PENDING` against Windows client timeouts.
- Option B. Run a short attach-a-VHDX-from-the-share test only if the go/no-go
  points to it.

## Reverting n5 Afterwards

Undo all of the following and confirm in the results doc that it was done:

- re-enable `LanmanServer` if it was disabled;
- remove the test accounts and their `ProfileList` entries;
- remove the `cmdkey` entries;
- restore the `User Shell Folders` values;
- re-enable Offline Files if it was disabled.
