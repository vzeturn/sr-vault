# Copies outside the machine, and groups kept fresh

Listed before the code.

## SFTP client (sv-rotate, sftp_tests.rs; fake server in memory)
- O1 a new file arrives whole; sent again nothing changes
- O2 a name that is taken is never written over; nothing is removed
- O3 a symlink at the target or at the part is not followed
- O4 "../" in a name or directory is refused
- O5 a full disk says so and leaves no file of the final name
- O6 endless data and silence end
- O7 a server that lets nothing be read: size checked, said as unchecked
- O8 the test writes and compares 1 KiB under a new name
- O9 a new key has its public line
- O10 without a confirmed host key nobody signs in

## Server (sv-server, tests/it/outside.rs)
- S1 only the owner, with step-up, sets the target; secrets are never returned
- S2 "../", control characters and the vault itself as host are refused
- S3 backups not yet copied go oldest first; a failure keeps the local backup, waits longer each time (at most a day); warning after two
- S4 the archive of a month holds its records, verifies, and does not move what counts as exported
- S5 months are closed in order; a month is sent once

## Groups (sv-server, tests/it/directory_check.rs; fake directory)
- G1 gone or disabled: sessions and tokens end, account marked, group rights end
- G2 fewer groups: rights shrink at once; more groups: recorded only
- G3 directory away, an answer of another person, nobody with a group, more than half gone: nothing changes, one warning
- G4 the last owner is never marked
- G5 locked or unknown state: the account stays as it is
- G6 case in a DN is no change
- G7 a slow directory ends in time and blocks nothing; two checks at once: one
- G8 hours 1 to 24 or off
