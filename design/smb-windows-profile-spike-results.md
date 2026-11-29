# Windows profile spike results, 29 November 2026

## Step 0. Signed access on n5

A newly created standard local user on the workgroup machine MAV-WIN-001
signed in through Windows OpenSSH with its own password. The native Windows
build of emrul/rust-smb-server at `c57fe2c` served the authenticated home
share over loopback. In that user's session the following command succeeded,
using a generated SMB password supplied by the test harness.

~~~powershell
net use \\127.0.0.1\home $sharePassword /user:alice /requireintegrity /tcpport:24447 /persistent:no
~~~

Windows read a marker from the bare UNC path, wrote a second file whose
contents matched on the server's local disk, and enumerated the original file
through Windows Shell. The server logged `NEGOTIATE complete dialect=Smb311`.
The log did not identify the signing algorithm. The client required integrity
on the mapping. Windows file sharing kept port 445.

A separate existing-user session also passed with a drive-letter-free
`New-SmbMapping` on 127.0.0.1. Use the standard-user net use recipe above
when reproducing. Credential Manager refused to save a credential in the SSH
logon session. The interactive follow-up below succeeded with Credential Manager.

## Steps 1 and 2. Interactive Documents redirection and Word on n5

A new standard local account signed in through Remote Desktop. Explorer and
the probe ran in the same interactive session. The account saved generated
share credentials for `127.0.0.1` with `cmdkey`, then established the signed
mapping without supplying a password to `net use`. The stand-in at
`c57fe2c` negotiated SMB 3.1.1 on port 24449.

After Explorer started, the probe called `SHSetKnownFolderPath` for Documents.
Windows Shell resolved `shell:Personal` to `\\127.0.0.1\home\Documents`.
Using the Documents path that Windows returned, the probe created a marker
file, renamed it, and reopened it. A separate server-side read confirmed
the renamed file contained the expected text. Persistence across another
logon and redirection before Explorer starts remain untested.

Desktop Word 16.0.20625.20108 launched in the test account. Its window showed
“Sign in to set up Office”, followed by “Word (Unlicensed Product)” and
“Accept the license agreement”. The save did not complete and the server
directory contained only the marker file. The Word create, edit, save and
reopen test needs a licensed test account. This run provides no Word rename
trace from which to change the backend contract.

The test account, profile, scheduled tasks, share and server were removed.
The original Portal Desktop session was active on the console after the test.

### Step 2.5 follow-up with WordCraft and LibreOffice Writer

On 29 November 2026 a fresh standard local user signed in to n5 through
Remote Desktop. Explorer resolved Documents to `\\127.0.0.1\home\Documents`.
The account mapped the share with signing required on TCP port 24449. The
stand-in server used revision `c57fe2c` with extra logging for create
dispositions, writes and rename replacement flags.

Each editor created a DOCX, closed and reopened it, verified the original text,
edited and saved the same file, then closed and reopened it to verify the revised
text. WordCraft used the running desktop application's control API. Writer used
its UNO desktop API and file URLs derived from the Windows paths.

| Editor | Local NTFS | Redirected Documents (bare UNC) | Same share mapped to W: |
|---|---|---|---|
| WordCraft 0.19.1 portable | Passed | Passed | Not run |
| LibreOffice Writer 26.8.3 | Passed | First Save As failed with I/O access error `0x507` | Passed |

WordCraft issued two complete temporary-file writes. On initial save it wrote
6,935 bytes to `.wordcraft-save-32348-2.tmp`, then renamed that file to
`wc.docx` with `replace=true`. On edit it wrote 6,934 bytes to a new sibling
temporary file and made the same rename over the existing document. Independent
inspection of `word/document.xml` confirmed the revised marker in both the NTFS
and server-side copies.

Writer's UNC Save As failed on two attempts. A separately seeded, valid DOCX
also failed to open through the UNC file URL with “type detection failed”.
The controlled NTFS and drive-letter runs used hidden document windows after
the first visible NTFS attempt encountered a close veto. On the drive-letter
edit, Writer wrote a lock file and a temporary document, renamed the old
document to a backup name, and renamed the new file into place. Both renames
requested replacement. The server-side DOCX contained the revised marker.
The mechanism behind the bare-UNC failure remains open.

For an SMB adapter, preserve replacement of an existing destination during
rename. A separate delete followed by rename would expose a gap in the save
sequence. Both editors requested replacement in the recorded renames. The
SMB backend contract also exposes a no-replace option, which needs a separate
collision test. These runs used the stand-in's NTFS backend. Validation against
PortalVfs and the Microsoft Word workload remain open.

## Steps 4 and 6. Moving a synthetic secret to a different SID

Two newly created standard local accounts on n5 had different SIDs and
different passwords. Account A protected a known marker with current-user
DPAPI. Account B failed to decrypt it before migration. The fixture staged
only the master key identified by that synthetic blob under the old SID in
B's profile. B invoked CryptUpdateProtectedState with A's SID and previous
password. Windows reported one key migrated and zero failures. B then
decrypted the original blob and recovered the exact marker.

Use Portal's verified identity to select the user's files. Let Windows assign
each local account its SID. This experiment establishes a documented migration
path for the tested user-scope secret. Preserve the source snapshot because
Windows removes successfully migrated keys from the staged old directory.
[Microsoft API reference](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptupdateprotectedstate)

### Across machines

The source was a standard local account on non-joined n5. The destination
was a different local account on RDP01, a domain member in the rdpAuth lab.
Both the domain controller and broker were stopped. Each run created fresh
accounts and a fresh marker. The destination failed to decrypt before migration
in all three runs.

| Local account passwords | Destination store before migration | Password supplied to API | Migrated / failed | Original marker |
|---|---|---|---|---|
| Different | Fresh profile | Explicit previous password | 0 / 1 | No successful migration |
| Same | Initialized by protecting a disposable value | Null, to use current password | 1 / 0 | Recovered exactly |
| Different | Initialized the same way | Explicit previous password | 0 / 1 | No successful migration |

The API returned true in all three cases. Check the counts and the actual
decryption result. The working recipe is to provision the same current local
password, initialize the destination user's DPAPI store, stage the synthetic
key under the old SID and migrate as the new user with the old SID and a null
password argument. These runs leave the cause of the distinct-password
failures open. They also leave password rotation and resets untested.

A stable Windows SID is unnecessary for this marker. Whole-profile continuity
still requires testing file and registry permissions, app sign-ins, exclusions
and isolation between users. A second non-domain-joined destination and an
interactive desktop logon would match the intended deployment more closely.

### Stand-down

The Windows test accounts, temporary SMB mapping, server and fixture directories
were removed. Windows held several disposable profiles loaded on n5 after SSH
logout. The startup task `embednfs-1129-remove-test-profiles` targets those
profiles by their recorded SIDs and removes itself after cleanup. Final profile
removal awaits a normal restart. Only RDP01 was started for this experiment.

## Step 5. Registry hives across two Windows desktops

RDP01 and a temporary second domain member both ran Windows Server 2022
(build 20348). Each test account was a standard user. The destination account
signed in once to initialize its own local profile and signed out before the
restore. RDP sign-in ran the marker checks under the user's token. The harness
checked the SID, the interactive session ID, and the profile path against the
path registered by Windows.

The source user stored distinct phase markers under
`HKCU\Software\EmbedHiveProbe` and the directly mounted
`HKEY_USERS\<SID>_Classes\EmbedHiveProbe`. The latter exercises
`UsrClass.dat` without relying on the merged classes view. Each move required
the destination to read the preceding phase's marker in both keys and replace
both. The return sign-in verified the second machine's edits.

| Identity and restore method | Interactive result |
| --- | --- |
| Same domain user on both machines, original hive family | Both markers survived A → B → A and were writable at each sign-in. |
| Different machine-local SIDs, original hive family | Both local accounts passed on their own fresh profile. After restore, RDP connected on B, but the interactive marker probe did not complete. The source marker keys granted user write access to A's SID. The exact sign-in component that failed was not isolated. |
| Same two local accounts, offline translation of registry permissions | B read and changed both markers, and A read B's changes after reverse translation. |

### Capturing a consistent copy

After each sign-out the harness required the Windows profile to be unloaded,
both per-user registry mounts to be absent, and every captured file to open
exclusively. It copied both hive files, LOG1/LOG2, and their associated
transaction-manager files into one archive. It compared the archive's SHA-256
after transfer and each restored file's hash before sign-in. Backup-mode file
copy preserved the initialized destination's file permissions. A truncated
transfer failed digest validation while the previous complete archive remained
available. The fixture covered interruption during transfer. A host disappearing
before capture and a crash halfway through installing a restore still need
recovery tests.

### Translating the local user SID

On a staged copy with matching hive sequence numbers, the harness used the
Windows Offline Registry Library to walk each key. It substituted the exact
source user SID in the owner, primary group and discretionary access entries
where present. Other principals, access masks, key names and value data were
preserved. It saved a new clean hive and discarded the source generation's log
files when installing the transformed hive. On this build the regenerated
`UsrClass.dat` changed from hive format 1.3 to 1.5.

The first translation passed the marker test but cleared the discretionary
ACL auto-inherited control bit on 116 keys in NTUSER and 144 in UsrClass.
For each altered discretionary ACL with
`SE_DACL_AUTO_INHERITED` already set, the harness also set
`SE_DACL_AUTO_INHERIT_REQ` on the input to `ORSetKeySecurity`. This preserved
the original control flags in the saved output. The forward comparison covered 1,482 keys
and 2,564 values in NTUSER, and 612 keys and 1,052 values in UsrClass.
After substituting the expected SID, an independent offline reader compared
key paths, value names, types and bytes, owner, group, control flags, and the
discretionary and system ACLs. All compared fields matched. On the return
leg the same comparison passed for 1,520 NTUSER keys with 2,593 values and
694 UsrClass keys with 1,209 values. The original local user then signed into
RDP01, read the revision written on the temporary member, and changed both
markers again.

This validates two-hive continuity across clean, sequential desktop sessions.
The fixture did not transfer the rest of AppData or exercise application
sign-ins, SID-bearing registry value data, Windows client builds, or recovery
from an abrupt loss of the active desktop. The work was confined to a lab
harness and required no change to embednfs or Portal-sync.

[Microsoft Offline Registry Library](https://learn.microsoft.com/en-us/windows/win32/devnotes/orsetkeysecurity)
and [security descriptor control flags](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control).

The test accounts, profiles and staging directories were removed. The three
existing rdpAuth hosts were verified stopped. The temporary member and its
boot volume were both verified terminated. The run used no n5 desktop session.

### Abrupt loss with WordCraft open

Two disposable Windows Server 2025 workgroup desktops used standard local
accounts with different SIDs. On the source, the user redirected Documents to
`\\127.0.0.1\home\Documents` over a signing-required SMB connection, saved a
baseline DOCX with WordCraft 0.19.1, and signed out. The harness captured
both unloaded registry hives and their logs. It translated the source SID on
a staged copy and installed the hives into the initialized replacement profile
before its recovery sign-in. The SMB server and its PortalVfs store stayed up
throughout the test.

After signing back in, the source user changed markers in both hives, set
Explorer to show file extensions, and saved a new document revision. WordCraft
closed and reopened the document, then replaced its text with a third, unsaved
revision. The harness checked the live editor text, verified the saved DOCX
against the blob hash in the Portal store, and confirmed WordCraft was running
in the interactive session. OCI then hard-stopped the source guest. The
replacement user signed in after OCI reported the source stopped.

| What the replacement read | Observed recovery point |
| --- | --- |
| WordCraft document in the restored Documents folder | The revision saved during the interrupted session. The DOCX bytes matched the source copy and the published blob. |
| Registry markers in NTUSER.DAT and UsrClass.dat | Both held the values from the previous sign-out. The replacement user could write both keys. |
| Explorer file-extension preference | The previous sign-out value, `HideFileExt=1`. The live session had changed it to `0`. |
| WordCraft appearance | The replacement used its default system theme. The source editor had shown dark. The fixture kept WordCraft's application directory under local AppData and transferred only the hives. |
| Unsaved editor text | Absent from the reopened DOCX. Neither desktop had a WordCraft recovery file at the time sampled. A later autosave or application recovery snapshot would be a separate test. |

The restored shell Documents path resolved directly to the share without
reapplying redirection on the replacement. The saved file's SHA-256 was
`2d4ffe999210a89786c853bf896267b934bccb18411dec2d7fd4bc68d4531eda` on
both machines. This establishes separate recovery points for a published
document and a cleanly captured registry. Remote object-store replication,
interruption during hive installation, and a crash of the SMB server itself
remain outside this result.

OCI reported both disposable instances and their boot volumes terminated.
The three existing rdpAuth instances were stopped. The shared n5 desktop was
unused.

### Publishing both hives while the user is active

On n5 (Windows build 26300.10075), a disposable standard user ran a Windows
OpenSSH session with both profile hives loaded. It wrote a marker into each
hive and continued updating a registry value approximately every 100 ms. An
administrator flushed the two loaded roots, took one local volume snapshot,
copied both families into fresh staging, and released the snapshot. Windows
loaded the staged families under temporary registry keys. The harness checked
the markers and exported standalone hives from those keys.

A second machine received the resulting archive, verified its SHA-256, flushed
it to local storage, and atomically renamed it before the live writer was
released. The source user then overwrote both markers. The harness transferred
the published archive back and applied the previously tested SID translation
to a fresh destination profile. The second standard user signed in over SSH,
read the captured value from both hives, and wrote a new value to each.

| Final successful run | Measurement |
| --- | ---: |
| Flush both hive roots | 14 ms |
| Create snapshot | 1,186 ms |
| Snapshot creation plus staging 2,646,016 bytes | 1,314 ms |
| Elapsed from start of snapshot creation through validation and export | 1,552 ms |
| Capture invocation through publication on the second machine | 3.68 s |
| Published archive | 194,560 bytes |
| Interval between foreground writes, including the 100 ms sleep | 111 ms median, 335 ms maximum across 85 intervals |

An initial unflushed snapshot lacked an expected marker. A retry that reused
the staging directory also failed validation. The successful final run used
explicit flushes, fresh staging, and no preliminary registry export. These
measurements cover one small profile and include scheduling overhead in the
foreground intervals. They do not establish a production cadence, tail latency
under load, or replay of a demonstrably dirty hive. The separate-machine
publication used a filesystem fixture. Production object-store publication and
lease enforcement remain Portal-sync responsibilities.

The run used no OCI hosts. The harness released the shadows and removed both
disposable accounts, their SSH keys, and the staged archives. Windows retained
the two test profiles after their sessions exited. A cleanup task scoped to
their recorded SIDs is scheduled for n5's next normal startup.

### Checkpoint cost with larger hives

On n5, two private, loaded registry hives held 16 or 64 MiB of synthetic
8 KiB binary values, split 3:1 between the hives. Three runs at each size
alternated on the same machine. A separate process updated one value in each
hive throughout a three-second baseline and the local checkpoint. Each capture
flushed both roots, staged their files from a single VSS snapshot, released
the snapshot, loaded both staged hives, checked a marker and the last payload
in each, and exported standalone hives. A second machine received the
uncompressed archive over SCP, verified its SHA-256, synced it to disk,
atomically renamed it and synced the containing directory.

| Total registry value payload | Archive transferred | Flush both hives | Local capture through archive hash | Transfer through durable publication |
| --- | ---: | ---: | ---: | ---: |
| 16 MiB | 24.4 MiB | 52–107 ms | 1.87–2.70 s | 3.04–4.44 s |
| 64 MiB | 97.5 MiB | 13–29 ms | 2.54–2.65 s | 10.45–11.30 s |

The writer timed each pair of registry writes, excluding its requested 5 ms
sleep. For the 16 MiB payload, the per-run 99th percentile was 0.43–0.45 ms
at baseline and 0.26–4.84 ms during capture. For the 64 MiB payload it was
16.87–22.46 ms at baseline and 0.19–0.31 ms during capture. Baselines
started shortly after populating the hives. The large variation, short samples
and closed-loop writer limit conclusions about foreground responsiveness.
These runs measure fixture cost on one Windows machine and one network path.

A separate run kept the same 64 MiB payload and writer active across two
captures scheduled 60 seconds apart. Each generation carried a distinct marker
in each hive. The receiver verified each complete archive before replacing the
previous one. Measured from the receiver's observation of each capture-start
signal, publication took 13.70 and 14.61 seconds. Immediately before the
second publication, the first capture was 74.63 seconds old by that clock.
Timing from the start of the capture includes the short period before VSS
takes the shadow. Failed uploads would extend this window.

Only 3 of 1,561 aligned 64 KiB blocks differed between the two archives. Both
archives were transferred in full. This supports testing reuse of unchanged
data on the Portal-sync publication path with real user hives. It gives no
measured incremental transfer time. Sixty seconds remains a benchmark interval.
All synthetic hives were unloaded, the test shadows released, and the sizing
fixture removed from n5. No user accounts or OCI instances were needed.
