# Copies outside the machine, and the check of the directory

## The server

Settings, page Backup, "Copies outside the machine". Only an owner changes them, after confirming it is them. Every change is kept with before
and after; where changes of settings need a second person, this one waits for that person too.

1. Give host, port, user and directory. An empty directory is where the account begins.
2. Sign-in: a password, or "Sign in with the key of the vault". For the key press "Make the key of the vault" and put the line
   shown into `authorized_keys` of the account. The private key never leaves the vault.
3. Press "Ask the server for its key". Compare the value with the one on the server itself, for example
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, and only then confirm it. Save. A server with another key gets no
   password, no signature and no byte of a file.
4. Press "Test". It writes a file of 1 KiB, reads it back and compares it. The test file stays there: the vault never deletes.

The vault refuses its own address as a target.

## What is sent

- After each daily backup the file, named `sr-vault-<time, UTC>-<first 12 signs of its SHA-256>.svbak`.
- After a month ends, the audit records of that month, named `sr-vault-audit-<year>-<month>-<first 12 signs>.jsonl`.
  Months that the server missed are sent later, oldest first. A month without records gets no file.

Backups leave encrypted. **The month files leave readable:** they are signed, not encrypted, and hold names, addresses and
targets. Whoever runs the outside server can read who did what.

A file is written as `.part`, renamed without overwrite, and then its size and content are read back. Where the account may
not read, only the size is compared, and the list says so. A `.part` file that was left by a broken connection stays; it can
be removed on the server.

A failure never touches the local backup. The vault tries again after 1, 2, 4, ... minutes, at most a day apart. After two
failures in a row the overview shows a warning; every failure is in the audit.

A backup that cannot be sent is noted in the audit and the others go on; the failure is counted once for the run, and the
count ends with the first run without a failure. A month file that cannot be sent holds back the later months.

Another host, port, user or directory, or switching the copies off, ends a run before its next file. A new target gets all
files again.

## Sites that need a validated module

The sign-in with the key of the vault and the SSH connection itself lie outside a validated module
(docs/fips.md, ADR 0011). A site that needs a validated module keeps outside copies off.

## "Nobody can delete it"

The vault itself never deletes and never overwrites. It cannot stop anybody else: whoever has the account of the vault, or
administers that server, can remove files. If the copies must survive that, set it **on that server**: an append-only
directory, snapshots that the account cannot reach, or object lock of the storage behind it. Give the account no shell.

## Checking a monthly file

A monthly file is a signed export of the audit records, in the same form as the export on the Audit page. The first line
names the public key that signed it; the file is checked with `sv_core::verify_archive(file, public_key)`, which checks the
chain of the records, the SHA-256 and the Ed25519 signature. Take the public key from a trusted place (an earlier export
that you kept), not only from the file that is checked. There is no command of the console for this check yet.

## Groups of the directory

Every 4 hours (set on the page People of Access, 1 to 24, 0 is off) and by the button "Ask the directory now" the vault asks the LDAP
directory about each linked account that has a session or a grant through a group.

- Gone or disabled: its sessions and waiting tokens end, the account is marked, rights through groups end at once.
- Fewer or other groups: the rights change at once, and the sessions end.
- Nothing is changed, with one warning, when the directory cannot be asked, answers about another account, gives no group
  for anybody, or more than half of the accounts (at least two) would be gone at once.
- After such a check the vault asks again after 5, 10, 20, ... minutes, at most the set hours apart. The page keeps the
  time of the last good check.
- The last owner is never marked.
- A locked account or an ended password is left as it is.

Accounts of Microsoft and SAML cannot be asked. Their sessions end with the longest session time.
