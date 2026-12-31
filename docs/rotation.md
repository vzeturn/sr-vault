# Automatic rotation of passwords

State of this document: the server side is in place and has run against a real SQL Server 2022 in a throw-away container (results below). No other SQL Server version or edition was run. The screens are not switched on.

## Kinds of service

| Kind | Ran against a real server | Offered by the API |
|------|---------------------------|--------------------|
| SQL Server, changed by a separate admin login | yes: SQL Server 2022, container | yes |
| SQL Server, account changes its own password | no | no |
| PostgreSQL, MySQL, directory, Linux account, webhook | no | no |

## How it is set up

1. An administrator stores two logins as secrets: the admin login, which changes passwords, and a trial login, whose password the trial run may change.
2. The administrator registers the service (address, certificate) and names both secrets. This needs the right to reveal both. Then: probe, trust the certificate, check, trial. A service is ready only after the check and the trial passed.
3. A person with the Rotate right on a secret attaches the service, sets period, allowed hours and way (one account, or two accounts in turn), and can switch it off at the same place.

The certificate of the server is always checked, against the trusted fingerprint or CA. There is no switch that turns the check off. Allowed hours are stored and applied in UTC.

## Accounts that are never rotated

`sa` and every name that starts with `smile` are fixed; nobody can remove them. Administrators can add names (`GET/PUT /api/v1/rotation/denied`). Names are compared without regard to case, spaces, brackets, quotes or a domain. The list is checked when a service or a secret is attached, when rotation is switched on and before every change. The admin login of a service is not held against the list: its password is used to sign in and is never changed.

## Faults

A new password is stored as `AWSPENDING` before it is set at the server, and becomes `AWSCURRENT` only after it signed in. The old one stays as `AWSPREVIOUS`. A run that was stopped with the vault process is said on the page and in the audit (`rotation.run`, failure, `interrupted`) once the vault is open again, and is then finished by itself.

## Proof against a real SQL Server

Cases of `crates/sv-server/tests/it/rotation_sql.rs`, with made-up logins. Times are of one run on one machine.

| Case | What happened | Figures |
|------|---------------|---------|
| Rotate now, one account | the new password signs in, the old one is refused at once | 454 ms |
| Rotate now, two accounts in turn | the old one still signs in until the next round; a second round within 12 h is refused (`too_recent`) | 470 and 479 ms |
| Two at once | while the server holds the change, a second request is refused (`rotation_running`) and the timer starts none | one run |
| Schedule | a due secret runs once; outside the allowed hours it waits; a time missed while the vault was stopped runs once | 1 run each |
| Network lost midway (TCP proxy) | password in use still accepted, the new one kept as `AWSPENDING`; warning and audit (`no_answer`); the retry succeeds | 60.7 s with the settle time |
| Vault process killed midway | password in use still accepted, the new one kept; warning and audit (`interrupted`); the timer finishes the run | new accepted, old refused |
| Server refuses (right revoked; statement rolled back) | password in use still accepted, nothing left pending; warning and audit (`missing_right`, `refused`); the retry succeeds | 484 ms |
| Wrong certificate (another server at the same address) | refused before the sign-in (certificate not trusted), the other server unchanged; the retry succeeds | 589 ms |
| Client that reads the secret through the vault during two rotations | two accounts in turn: 0 of 25 sign-ins failed, and 0 of 30 with each change held 3 s at the server. One account: 2 of 22, and 4 of 24 | |

With one account a client can meet the moment in which the server already has the new password and the vault still hands out the old one. It must read the secret again and retry, or use two accounts in turn.

## Running these cases

They are ignored by default and need Docker and two containers with exactly these names. The second one stands for a server with another certificate. The password of `sa` is made up and stays inside the containers.

```sh
export MSSQL_SA_PASSWORD="Aa1!$(openssl rand -hex 16)"
for n in 1 2; do
  docker run -d --name sv-rot-sql-$n -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD \
    -p 127.0.0.1::1433 mcr.microsoft.com/mssql/server:2022-latest
done
cargo test -p sv-server --test it rotation_sql:: -- --ignored --test-threads=1
docker rm -f sv-rot-sql-1 sv-rot-sql-2
```
