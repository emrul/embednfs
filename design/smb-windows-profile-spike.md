# Spike: Windows Profiles Over a Localhost SMB Server

Status: [Initial n5 results, 29 November 2026](smb-windows-profile-spike-results.md). Signed UNC access, interactive Documents redirection and synthetic different-SID DPAPI migration passed. WordCraft passed the DOCX save and reopen test on redirected Documents. LibreOffice Writer passed on a mapped drive and failed on the bare UNC path. Microsoft Word still needs an activated test account. The two-machine registry spike passed for a stable domain SID and for different local SIDs after offline permission translation. Step 5 of the results records the tested conditions.
Host: n5 (Windows 11 Pro for Workstations 25H2, NTFS), native MSVC toolchain;
Hyper-V VMs on n5 for the steps that move a profile between machines (4 to 7)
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
| Profile core: `NTUSER.DAT`, `UsrClass.dat`, `AppData\Local`, anything that requires a local path | Real local NTFS under `C:\Users\<user>` | portal-sync local-path sync. Restore both hives before logon. Publish checkpoints during the session and take a final capture after the hives unload (Step 7). |
| User data: Documents, Desktop, Pictures, Downloads and possibly `AppData\Roaming` | Redirected to `\\<loopback>\<share>\<user>\...` | `embednfs-smb` over `PortalVfs` in the real build. In this spike, a stand-in server. |

### Options this rules in or out

- **A:** the whole profile on SMB. Expected to fail on app compatibility, and
  not tested beyond what the `AppData\Roaming` track shows.
- **B:** a VHDX image attached over SMB. This is FSLogix's model, with no
  file-level policy, restore or conflict handling. The owner excluded this fallback on 29 November 2026.
- **C:** this design.

### Constraints that shape it

- Machines are not domain-joined.
- Each machine gets ephemeral local user accounts. By default the same person
  would have a different SID on every machine. Each person does have a stable
  OIDC identity, and Step 4 looks for a way to turn it into a stable SID.
- One writer per profile at a time, enforced by Aster's fenced leases. The
  registry hive therefore never needs merging, and last-writer-wins is correct.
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

## Step 4: A Stable SID Per Person

The Windows account can be ephemeral, but the person behind it is not: each user
has an OIDC identity (`iss`, `sub`). This step finds a way to map that identity
to the *same* SID on every machine. If one exists:

- the profile directory's permissions are right without rewriting;
- the hive's internal key permissions are right without rewriting;
- DPAPI master keys can still be unwrapped (Step 6).

That makes Steps 5 and 6 far simpler.

### Background (check each point during the spike)

- **What a local account's SID is made of:** the machine SID plus a relative ID
  (RID), which Windows assigns in sequence from 1000. Each installation, or each
  sysprep, gets a fresh machine SID. Supported APIs (`NetUserAdd`, `net user`)
  cannot choose the RID.
- **Duplicate machine SIDs on non-domain machines are harmless in themselves**
  (Russinovich, "The Machine SID Duplication Myth", 2009). However, Microsoft
  supports only sysprepped images, and machines with the same SID cannot share a
  domain later.
- **Entra ID users get stable SIDs.** On Entra-joined devices, an Entra user's
  SID has the form `S-1-12-1-a-b-c-d`, derived from the user's Entra object ID,
  so it is the same on every device.
- **A custom LSA authentication package** can put any user SID it likes into the
  logon token. But:
  - it runs inside LSASS;
  - under LSA protection, which is on by default for new Windows 11 installs, it
    must be Microsoft-signed;
  - Windows looks up unknown SID authorities by name, and those lookups fail.

### Options to evaluate

| # | Option | How the OIDC identity maps | Supported by Microsoft? | Cost |
|---|---|---|---|---|
| S1 | **Entra join, with the customer's IdP federated into Entra** | The IdP's identity becomes an Entra user, which gets an `S-1-12-1-...` SID | Yes | Every customer needs an Entra tenant. Windows web sign-in with a federated IdP is unverified. Ties the product to Entra. |
| S2 | **Same machine SID per tenant, and a fixed RID per person** | The portal control plane allocates `(iss, sub) → RID` once and never reuses it. Every machine in the tenant shares one machine SID. The account is created with that RID. | No | Choosing the RID means unsupported edits to the SAM's next-RID counter (`HKLM\SAM\SAM\Domains\Account`, value `F`) or similar. It needs either an image that is not sysprepped or a tool that sets the machine SID, and NewSID is retired. |
| S3 | **A domain run by portal** (Samba AD DC on portal infrastructure) | One domain account per OIDC identity, with a stable domain SID. DPAPI backup keys come from the DC. | Yes, as a domain | It brings back domain join, which this product is meant to avoid. Offline logon relies on cached credentials. It is heavy to run. |
| S4 | **Custom LSA authentication package** | The token's user SID is derived from `(iss, sub)` | Partly (signed LSA plug-ins) | Code that runs inside LSASS; Microsoft signing; SID-to-name lookups for the new authority. Research only, not built in the spike. |
| S5 | **Accept a new SID at logon** | Bind file access to the Portal identity, restore local permissions for the destination account, and migrate user-scope DPAPI keys under that account. | Microsoft documents the DPAPI migration API. Whole-profile migration still needs validation. | Requires access to the old password or a matching current password and a staged copy of the source keys. |

### Tests

Use two Hyper-V VMs on n5 (VM-A and VM-B) rather than deleting and recreating
accounts on n5 itself.

1. **S2, the cheap direct test.**
   1. Build VM-A and VM-B from one image that has *not* been sysprepped.
   2. Confirm they report the same machine SID.
   3. Create `alice` on both, so she gets the same RID, and set the same
      password.
   4. Confirm `whoami /user` matches on both.
   5. Then try to make the RID deliberate rather than an accident of creation
      order. On a third VM, set the SAM's next-RID value, then create the
      account. Record whether it works, what it needed (SYSTEM-level access, an
      offline edit), and whether Windows or the SAM complains afterwards.
2. **S1, the supported path.**
   1. Entra-join both VMs to a test tenant, then sign in as the same Entra user
      on each.
   2. Confirm the SID is identical and has the `S-1-12-1-` form.
   3. If a test IdP can be federated into the tenant, repeat with a federated
      user signing in through web sign-in. Record whether that works with no
      Microsoft password.
3. **S3 and S4.** Desk research only. Record the requirements, the signing
   process, and how the operational burden compares with S1 and S2.

**Exit:** a ranked recommendation of S1 to S5, with a recipe for each one that
works. Steps 5 and 6 then run in two modes:
- **same-SID**, using the best working option from S1 or S2;
- **new-SID**, the S5 baseline.

## Step 5: The Profile Core Moving Between Machines

This step uses no SMB. It checks the other half of option C, in both modes
from Step 4.

1. On VM-A, log on as `alice`. Customise wallpaper, Explorer options and an
   app's registry settings. Log off.
2. Capture `C:\Users\alice`, including `NTUSER.DAT` and
   `AppData\Local\Microsoft\Windows\UsrClass.dat`, after logoff.
   - Confirm the hive is unlocked at that point, and record how long after
     logoff it becomes readable.
   - Capture the hive transaction logs (`*.LOG1`, `*.LOG2`) with the hive.
3. Restore the capture onto VM-B before `alice`'s first logon there. Either:
   - pre-create the `ProfileList\<SID>` entry pointing at it; or
   - let Windows create the profile, then swap the contents in before the next
     logon.

   Record which approach works.
4. Log on as `alice` on VM-B. Record whether Windows:
   - loads the profile;
   - falls back to a temporary profile;
   - loads it with settings missing or broken.
5. **New-SID mode only:** if step 4 fails, re-permission the hive offline (load
   it, rewrite the old SID's permissions to the new one) and repeat. Record
   exactly what had to be rewritten:
   - file permissions on the profile directory;
   - permissions on keys inside `NTUSER.DAT` and `UsrClass.dat`;
   - SID-named keys or values;
   - per-SID entries elsewhere, such as the Store app registry under
     `HKLM\...\Appx`.

**Exit:** in same-SID mode, the profile loads with no rewriting. In new-SID
mode, the rewriting steps are known and scriptable, or are shown to be
impractical.

## Step 6: DPAPI Secrets Moving Between Machines

As far as is known (to confirm here):

- DPAPI master keys live in `AppData\Roaming\Microsoft\Protect\<SID>`.
- Each master key is protected by a key derived from the user's password and
  SID.
- **A password change made through Windows is safe.** Windows re-protects the
  master keys under the new password and appends the old one to the profile's
  `CREDHIST` file (`AppData\Roaming\Microsoft\Protect\CREDHIST`). That file
  roams with the profile, so older secrets still decrypt.
- **An admin password reset is not safe.** For example, `net user alice
  <newpw>` or the Local Users and Groups snap-in. A reset skips that path, so
  the master keys stay protected under the old password.
- Creating the account fresh on another machine with a password counts as a
  reset as far as DPAPI is concerned.
- Local accounts have no recovery key on a domain controller.

If a secret does not decrypt on the next machine, the user loses:
- Credential Manager entries;
- browser saved passwords and cookies;
- Wi-Fi and VPN credentials;
- app sign-in tokens.

1. As `alice` on VM-A:
   - store a Credential Manager entry (`cmdkey /generic:...`);
   - save a site password in Edge and sign into a site;
   - protect a test blob with `ProtectedData.Protect` (`CurrentUser` scope).
2. Move the profile to VM-B as in Step 5, then check each secret:

   | Mode | How `alice` is set up on VM-B | Expected |
   |---|---|---|
   | Same SID | Created with her current password | Decrypts |
   | Same SID, after a change | On VM-A she first changes her password with Ctrl+Alt+Del → Change a password, adds a new secret, and logs off. VM-B gets the *new* password. | Old and new secrets both decrypt, via `CREDHIST` |
   | Same SID, stale password | Created with her password from *before* the change above | Fails. This is what an outdated password in portal looks like. |
   | Same SID, after a reset | On VM-A an admin resets her password before logoff. VM-B gets the reset password. | Fails. This confirms that a reset loses secrets. |
   | New SID, before migration | Any password | Synthetic marker failed to decrypt in all tested controls |
3. **New-SID mode:** use the documented `CryptUpdateProtectedState` API as the
   destination user on a staging copy. Record successful and failed key counts,
   then verify each test secret by using it. Preserve the source snapshot.
   The same-machine and cross-machine synthetic results are in the linked results above.
4. Record what must never roam because it is bound to the machine by design:
   - Windows Hello and PIN keys;
   - TPM-protected keys;
   - Entra sign-in tokens (the Primary Refresh Token);
   - Chrome and Edge app-bound encryption, if present.

   These become profile exclusions.

**Design consequence to confirm:** a stable SID alone is probably not enough.

- On each new machine, the account must be created with the user's *current*
  password. The password does not have to stay fixed. Users can change it as
  often as they like, provided:
  - it is changed, not reset;
  - the new value reaches whatever provisions the next machine.
- Portal therefore has to know each user's current Windows password. Two
  possible ways to do that:
  - Portal manages it as a secret the user never sees, which is the likely case
    with OIDC sign-in. Changes then happen only through portal.
  - Users change it themselves. Portal then learns the new value either from a
    password-change notification package in LSASS (Microsoft-signed under LSA
    protection, as with S4 in Step 4) or by routing changes through portal.

  Record which of these the spike's findings favour. This is a product decision,
  not a spike result.

**Exit:** a table of each secret type against each row above, showing whether it
survives the move. Also the provisioning rules (SID, current password, change
versus reset) that roaming DPAPI requires.

## Step 7: Registry checkpoints during an active session

A replacement desktop restores the newest complete checkpoint published by the
authorized profile writer. Its recovery point is the snapshot time. Standard
FSLogix also persists profile changes during a session, through a mounted
container. A periodic capture has its own interval and upload delay.

1. The Windows profile service component resolves the signed-in user's two
   mounted hive paths by SID. For a supported single local volume, flush both
   hive roots with `RegFlushKey`, then take one Volume Shadow Copy Service
   (VSS) snapshot. The flushes can block registry writers. Serialize captures
   per host, coalesce timer ticks, and keep this work outside SMB requests.
2. Copy both hive files and their matching transaction files from that shadow
   into a new, private directory for this generation. Release the shadow as
   soon as the copy ends. The VSS Registry Writer excludes user hives. The
   common snapshot captures one on-disk instant and may include an application
   partway through updating several keys.
3. Load each staged family privately with Windows to allow log recovery. Save
   standalone hives from the loaded roots. Verify both outputs before publishing.
   A retry always gets a fresh staging directory. Reusing a directory lets a
   size-and-timestamp copy optimization retain files from an older capture.
4. Portal-sync uploads both immutable outputs and their checksums, then advances
   a single manifest under the current profile lease, conditional on its expected
   predecessor. Include source SID, capture time, session and generation. The
   replacement must be able to fetch both outputs from durable storage before
   the manifest becomes current. Reject stale writers and older captures that
   finish late. A failed capture or upload leaves the preceding manifest current.
5. At sign-out, serialize the final capture of the unloaded hives with any live
   capture. Before the next logon, verify and stage both files, translate the
   local SID if necessary, and install one generation. Persist installation
   progress so a retry finishes the pair before admitting the user.

Checkpoint age is measured from capture, including time spent waiting for upload.
Choose the interval using representative hive sizes, foreground registry-write
latency, shadow storage growth and end-to-end publication time. Record the age
of the last successful checkpoint during errors. In the [n5 sizing test](smb-windows-profile-spike-results.md#checkpoint-cost-with-larger-hives), a 60-second interval produced a 74.63-second age just before the second publication. Use that interval for comparison when validating incremental transfers. This work belongs to the
Windows profile and synchronization components. Existing embednfs file and SMB
operations suffice for redirected documents.

[Microsoft registry flushing](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regflushkey)
and [VSS Registry Writer coverage](https://learn.microsoft.com/en-us/windows/win32/vss/in-box-vss-writers).

## Deliverables

1. **Results doc** (`design/smb-windows-profile-spike-results.md`), with one
   section per step:
   - each Step 2 row's result and evidence (server log excerpts, timings);
   - the port, credential and redirection recipes from Steps 0 and 1;
   - the `AppData\Roaming` decision from Step 3;
   - the ranked stable-SID options and recipes from Step 4;
   - the profile-core results for each mode from Step 5;
   - the DPAPI survival table and provisioning rules from Step 6;
   - the live-checkpoint results from Step 7.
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
   - **C proceeds** if all of these hold:
     - Steps 2 and 3 are pass or degraded-but-acceptable for Explorer, Office,
       Edge and the developer workload;
     - Step 4 gives a shippable identity path, including migration to a fresh SID;
     - Steps 5 and 6 pass in that option's mode.
   - If a required app fails on a UNC path, record which folders need local
     NTFS and evaluate local file-level sync for those folders.
   - **Identity needs its own design** if no stable-SID option is shippable and
     new-SID mode loses DPAPI secrets. This applies whether B or C is chosen,
     because FSLogix-style images carry the same SID and DPAPI problems.

## Out of Scope

- Any `embednfs` or `PortalVfs` code.
- P2P sync and on-demand fetch. The stand-in serves a plain local directory, so
  latency from `FsError::Delay` is not measured here. Plan that as a follow-up
  once `embednfs-smb` exists: test the server holding a request with
  `STATUS_PENDING` against Windows client timeouts.
- Aster fenced-lease behaviour (Step 7 only supplies its inputs).
- Building S3 or S4 from Step 4.
- Option B (VHDX).

## Reverting n5 Afterwards

Undo all of the following and confirm in the results doc that it was done:

- re-enable `LanmanServer` if it was disabled;
- remove the test accounts and their `ProfileList` entries;
- remove the `cmdkey` entries;
- restore the `User Shell Folders` values;
- re-enable Offline Files if it was disabled;
- delete the spike VMs and leave the Entra test tenant, if one was used.
