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
logon session. Interactive desktop sign-in, saved-credential provisioning and
actual known-folder redirection still need testing.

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

The next identity test is a restore onto a second non-domain-joined machine.
Verify file and registry permissions, settings, credential and app behavior,
including which apps require sign-in again. This run used a single machine.
The AD lab stayed idle from this experiment's perspective. Steps 1–3, 5 and 7
have no results in this run.
