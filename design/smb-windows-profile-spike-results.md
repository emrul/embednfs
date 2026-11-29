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
