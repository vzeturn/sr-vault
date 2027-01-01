# Automatic rotation of passwords

State of this document: the server side is in place and has run against a real SQL Server 2022 against PostgreSQL 14, 17 and 18, against MySQL 8.0 and 8.4, against MariaDB 10.11 and 11.4 and against a Samba AD domain controller 4.22, each in a throw-away container (results below). No other version or edition was run, and no Windows Server domain controller. The screens are part of the release: the page of automatic rotation with its services, and the panel of a secret.

## Kinds of service

| Kind | Ran against a real server | Offered by the API |
|------|---------------------------|--------------------|
| SQL Server, changed by a separate admin login | yes: SQL Server 2022, container | yes |
| SQL Server, account changes its own password | no | no |
| PostgreSQL, changed by a separate rotation role | yes: PostgreSQL 17 (all cases), 14 and 18 (check, trial, rotate now), containers | yes |
| PostgreSQL, account changes its own password | no | no |
| Active Directory, changed by a separate rotation account | yes: **Samba AD DC 4.22.11**, container. **Windows Server was not run** | yes |
| Active Directory, account changes its own password | no | no |
| MySQL and MariaDB, changed by a separate rotation account | yes: MySQL 8.0.46 and 8.4.13, MariaDB 10.11.20 and 11.4.14, containers (driver and engine, not through the API) | yes |
| MySQL and MariaDB, account changes its own password | no | no |
| Linux accounts over SSH, changed by a separate rotation account | yes: Debian 13 and AlmaLinux 9.9, containers (driver and engine, not through the API) | yes |
| Linux account changes its own password; webhook | no | no |

## How it is set up

1. An administrator stores two logins as secrets: the admin login, which changes passwords, and a trial login, whose password the trial run may change.
2. The administrator registers the service (address, certificate) and names both secrets. This needs the right to reveal both. Then: probe, trust the certificate, check, trial. A service is ready only after the check and the trial passed.
3. A person with the Rotate right on a secret attaches the service, sets period, allowed hours and way (one account, or two accounts in turn), and can switch it off at the same place.

The certificate of the server is always checked, against the trusted fingerprint or CA. There is no switch that turns the check off. Allowed hours are stored and applied in UTC.

## When a password changes

There are two ways to say it, at the secret or by `rotate-secret` of an AWS client. Both set the same thing: the later one counts. The AWS protocol knows no allowed hours: `rotate-secret` with a number of days alone drops the hours that a person set, so they have to be set at the secret again.

- **Every N days** (1 to 1000) with allowed hours.
- **An expression** as AWS writes it: `rate(4 hours)`, `rate(30 days)` or `cron(0 2 ? * SUN#1 *)` in UTC, with a window of 1 to 24 hours. The page shows the next three times before it is saved. Rules that AWS refuses are refused here too: less than 4 hours apart, minutes other than 0, a day of the month together with a day of the week.

In one window there is one change. A window that was missed (vault sealed, machine off) is not made up for one by one: the next window runs once. A failed change is tried again inside its window, then in the next one. A change that already began is finished at any time, because a server may have its new value.

`cancel-rotate-secret` pauses the timer. The service and the schedule stay at the secret, "rotate now" stays possible, and a change that runs is ended. Saving the schedule at the secret or `rotate-secret` starts the timer again.

**An older version** (0.2701.9 and before) does not know expressions and pauses. It goes by the number of days that is stored beside the expression, the one nearest to it, without the window; and it goes on with a paused secret. When it stores the settings of such a secret, expression and pause are lost. So after going back to such a version, switch rotation off at the secrets that must not change.

## Accounts that are never rotated

`sa` and every name that starts with `smile` are fixed; nobody can remove them. Administrators can add names (`GET/PUT /api/v1/rotation/denied`). Names are compared without regard to case, spaces, brackets, quotes or a domain. The list is checked when a service or a secret is attached, when rotation is switched on and before every change. The admin login of a service is not held against the list: its password is used to sign in and is never changed.

On PostgreSQL the server is also asked before every change, and these are refused as well: superusers and members of a superuser role, members of `pg_execute_server_program`, `pg_write_server_files` or `pg_read_server_files`, every name that starts with `pg_`, roles that cannot sign in or have expired, and the rotation role itself (its password changes only in its own rotation).

## What an application notices

- **One account.** The server takes the new password a moment before the vault gives it out: the vault signs in with it first. In that moment a new sign-in with either value read from the vault is refused. Measured with the AWS CLI: 1 refused sign-in in each of 3 changes, signed in again after at most 1.8 s, 466 good sign-ins. So on a refused sign-in an application waits 2 seconds, reads the secret again and signs in once more; the code of the tab "Use in code" does that. Connections that are open stay open.
- **Two accounts in turn.** The vault changes the account that is not in use and then gives that one out. The one before stays valid until the next change, at least 12 hours. Measured with the AWS CLI in a test machine whose clock was moved on by 12 h 5 min before each of 4 changes: 2237 sign-ins, none refused. The application has to read the secret again at least every 12 hours (the code of the tab keeps it for one minute), and the two accounts need the same rights. The secret needs the field `alternate_username`.

A second change within 12 hours is refused with two accounts (`too_recent`), and nothing is changed. There is no switch for it.

## Faults

A new password is stored as `AWSPENDING` before it is set at the server, and becomes `AWSCURRENT` only after it signed in. The old one stays as `AWSPREVIOUS`. A run that was stopped with the vault process is said on the page and in the audit (`rotation.run`, failure, `interrupted`) once the vault is open again, and is then finished by itself.

A run that failed while a server may have its new value stays open. The timer goes on with it, also when the period is 0; until its end rotation cannot be switched off and the service cannot be unbound (`rotation_running`). A new check of the login tries the waiting values too, so the run can go on after a person wrote another version, or after the service got a new address and was trusted, checked and tried again. The run ends when the new value is current, or when it was seen that no server has it and it is dropped. So that no account is locked, the vault stops asking after one value was refused twice, or after the admin login was refused or got no answer; the run then stays open with a warning and waits for a person.

Try again: once the cause is repaired, a person with the right to rotate the secret goes on with that run from its page, or with `RotateSecret` of the AWS API. No second run starts, and no value is dropped that a server may have. It counts against the limits of a check (below) for the account of the secret and for the admin login; over them it is refused (`check_limited`) and nothing is sent. Tries that were not needed are given back.

Set a new password: when the server refuses the stored password, an administrator can have the vault set a new one with the admin login of the service (`{"repair": true}`), without typing one. It needs a fresh second factor and a last run that failed (else `nothing_to_repair`). Applications that use another password than the vault then lose their connection. It is in the audit as `rotation.request` with `way` = `repair`; an ordinary new try has `again`.

Deletion by the page or by the AWS API switches rotation off; it stays off after a restore. When a new secret is created together with a service and the attaching fails, the secret exists without a service: attach it again on its page.

## Limits of a check

- The name of a service is resolved once for each connection. An address that leads back to the vault itself (loopback, link-local, unspecified, multicast) is refused, and the connection goes to the address that was looked at. The address of the vault in its own network is not recognised.
- One account can be tried 3 times in 15 minutes, 2 of them by the same person.
- A new check of the same account at the same service keeps the time at which a person last saw the password. A read through the AWS API does not count as seeing it.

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

## PostgreSQL

Versions 14 to 18 are accepted; 14, 17 and 18 have run. The rotation role needs `LOGIN CREATEROLE`, and from 16 on the `ADMIN` option on every role it changes. The guide on the service form shows the statements.

- **TLS only, checked.** The certificate is held against the trusted fingerprint or CA before any sign-in message. There is no unencrypted and no "prefer" connection.
- **SCRAM with channel binding only** (`SCRAM-SHA-256-PLUS`). A server that asks for a clear-text or MD5 password, trusts the connection or offers no binding gets nothing of the password and the run fails (`password_not_checked`). So a role needs a `scram-sha-256` password, and the certificate a signature that has a binding (not Ed25519). A pooler between the vault and the server was not tried.
- **The password is never in a statement.** The vault makes the SCRAM verifier itself and sends `ALTER ROLE "name" PASSWORD 'SCRAM-SHA-256$...'`, so the log of the server can hold only the verifier.
- The sign-in goes to the database `postgres`, or to the one in the option `database`.
- Role names are case-sensitive. A name longer than 63 bytes is refused, as the server would cut it and could reach another role.

### Proof against a real PostgreSQL

Cases of `crates/sv-server/tests/it/rotation_pg.rs`, with made-up roles, `log_statement=all`. Times are of one run on one machine.

| Case | What happened | Figures |
|------|---------------|---------|
| Check, trial, rotate now twice (14.25, 17.12, 18.7) | the new password signs in, the old one is refused at once | 759 to 777 ms |
| Rotate now, two accounts in turn (17) | the old one still signs in until the next round; a second round within 12 h is refused (`too_recent`) | 760 and 1009 ms |
| Two at once (17) | while the server holds the change, a second request is refused (`rotation_running`) | one run |
| Network lost after the statement (17, TCP proxy) | the server committed: the new password is accepted and kept as `AWSPENDING`, warning and audit (`no_answer`); the retry succeeds | |
| Wrong certificate (17, another server at the same address) | run refused (`unreachable`), no sign-in reached the other server and it is unchanged; the probe says the certificate changed | |
| Right missing and protected roles (17) | no `ADMIN` option or no `CREATEROLE` (`missing_right`); superuser or member of `pg_execute_server_program` (`privileged_account`); the password is untouched | |
| Role name with quotes, `;`, `--`, a backslash and letters beyond ASCII (17) | changed; no other role touched | |
| Log of the server (17) | holds the statement with the verifier, also of a cancelled change; none of the 6 passwords of the run is in it | |

A run by schedule, a killed vault process and a client that reads during a rotation were not run against PostgreSQL: that part of the vault is the same for every kind and ran against SQL Server.

### Running the PostgreSQL cases

Four containers with exactly these names, each with its own throw-away certificate made inside it; `hostssl` with `scram-sha-256` is the only way in over the network.

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
for c in 1:17 2:17 14:14 18:18; do
  name=sv-rot-pg-${c%:*}
  docker run -d --name $name -e POSTGRES_PASSWORD -p 127.0.0.1::5432 postgres:${c#*:}
  until docker exec $name pg_isready -q -h 127.0.0.1; do sleep 1; done
  docker exec -u postgres $name sh -ec '
    cd "$PGDATA"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=sv-rot-pg -keyout server.key -out server.crt
    chmod 600 server.key
    printf "local all all trust\nhostssl all all all scram-sha-256\n" > pg_hba.conf
    psql -U postgres -v ON_ERROR_STOP=1 -c "ALTER SYSTEM SET ssl = on" \
      -c "ALTER SYSTEM SET log_statement = '\''all'\''" -c "ALTER SYSTEM SET log_connections = on" \
      -c "SELECT pg_reload_conf()"'
done
cargo test -p sv-server --test it rotation_pg:: -- --ignored --test-threads=1
for v in 14 18; do
  SV_ROT_PG_SERVER=sv-rot-pg-$v cargo test -p sv-server --test it \
    rotation_pg::check_trial_and_rotate -- --ignored
done
docker rm -f -v sv-rot-pg-1 sv-rot-pg-2 sv-rot-pg-14 sv-rot-pg-18
```

## Active Directory

What ran is a **Samba AD DC 4.22.11** (Debian 13 packages) in a throw-away container with a made-up domain at functional level 4 (2008 R2). **Windows Server was not run**, and no other version of Samba. The commands of the guide on the service form (`New-ADUser`, `dsacls`) were not run either. On Windows Server, the trial of the service is the first proof.

- **LDAPS only, checked.** TLS from the first byte, the certificate held against the trusted fingerprint or CA before anything is sent. No StartTLS, no unencrypted LDAP, no referral is followed. The port is free to choose (636 by default).
- **The change** is one modify: replace of `unicodePwd`, by a separate rotation account that needs only the right "Reset password" on the users it changes. The account is found by `sAMAccountName` or `userPrincipalName` under `defaultNamingContext`; exactly one entry must match. One account has one name: a domain before a backslash, and a `userPrincipalName` whose first part is not the account name, are refused.
- **One service per domain, with the name of one domain controller.** The vault knows an account by the host of its service and the account name (without the domain, without case). Two services for two controllers of one domain would let two secrets own one account. The bare name of the domain may lead each connection to another controller, where the new password has not arrived yet.
- **The right cannot be read beforehand.** The check says so (`right_by_trial`, the checklist shows the right as not visible); the trial proves it for the place of the trial account, the first rotation for each account.
- **Never changed:** `krbtgt`, Administrator and Guest (RID 500, 501, 502), computer, trust and managed service accounts, accounts with `adminCount`, members (also through other groups) of Domain, Enterprise and Schema Admins, Key and Enterprise Key Admins, Group Policy Creator Owners, Administrators, Account, Backup, Server and Print Operators, Replicator, Domain Controllers and Read-only Domain Controllers (by SID), the names of the deny list, and the rotation account. The vault cannot rotate its own rotation account here: change that password by hand. An account whose groups, flags or SID cannot be read is refused. `adminCount` is the exception: a directory shows a missing one and one that may not be read in the same way, so the groups decide then.
- **The previous password keeps working for a while.** A domain controller may accept it after a change (`OldPasswordAllowedPeriod`, 60 minutes by default, for network sign-in), and other domain controllers get the new one by replication. So a passed change does not mean that the old value is dead. The trial notes this (`old_password_lingers`). In the real run the password just replaced was still accepted, and the one from two changes back was not.
- A connection lost after the modify was sent leaves the outcome unknown: both values may be live, and a domain controller cannot be told to give the change up.
- A hardened domain may limit who reads `tokenGroups`; the rotation account then gets `missing_right`. Membership of "Windows Authorization Access Group" is the usual repair; it was not tried.

### Proof against a real domain controller

Lines of `crates/sv-rotate/examples/real_ad.rs`, which drives the driver, the checklist, the trial and the rotation engine with a store in memory. Made-up accounts.

| Case | What happened |
|------|---------------|
| Check | TLS 1.3, sign-in, version and level, account, policy and clock green; right "not visible" |
| Trial | all six steps; the old password still accepted (noted) |
| Rotate now | the new password signs in, the old one **still accepted** |
| Two accounts in turn | `app-b`, then `app-a`; both sign in |
| Wrong certificate (another TLS server at that port) | check, change and sign-in refused (`tls_not_trusted` or unreachable); 0 bytes inside TLS, so no bind |
| No connection | not applied (`unreachable`) |
| Rotation account without the right | `missing_right` (code 50), the password stays |
| Administrator, `krbtgt`, a computer, a member of a group inside Domain Admins, the rotation account | refused, their sign-ins unchanged |
| `*`, `app*`, `app)(objectClass=*`, a backslash, NUL, a foreign `userPrincipalName`, an unknown name | nothing changed |
| A name with spaces, brackets and letters beyond ASCII; the `userPrincipalName` of an account | changed, signs in |
| Connection cut after the modify (TCP proxy) | outcome unknown; the server had made the change |
| Output of the program and log of the server | none of the passwords of the run in them |

Not run against the domain controller: the vault server and its pages in front of it, a CA certificate instead of the fingerprint, disabled, locked, expired and smart card accounts and fine-grained password policies (unit tests only), a second domain controller and replication, a run by schedule, two requests at once, a killed vault process and a client that reads during a rotation (that part of the vault is the same for every kind and ran against SQL Server).

### Running the Active Directory cases

A container with made-up passwords, made fresh for each run; the program changes passwords, so never point it at anything else.

```sh
dir=$(mktemp -d)
for n in Administrator svc-rotate svc-norights app app-a app-b app-nested "app (kế toán)" jsmith; do
  printf '%s=Aa1!%s\n' "$n" "$(openssl rand -hex 16)"
done > "$dir/logins.txt"
cat > "$dir/setup.sh" <<'SETUP'
set -eu
pass() { sed -n "s/^$1=//p" /setup/logins.txt; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq samba samba-ad-dc winbind ldb-tools >/dev/null
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc \
  --dns-backend=SAMBA_INTERNAL --host-name=dc1 --adminpass="$(pass Administrator)" \
  --option="vfs objects = dfs_samba4 acl_xattr" \
  --option="acl_xattr:security_acl_name = user.NTACL" >/dev/null 2>&1
base="DC=example,DC=test"
samba-tool ou add "OU=Apps,$base"
for name in svc-rotate svc-norights app app-a app-b app-nested "app (kế toán)" jsmith; do
  samba-tool user create "$name" "$(pass "$name")" --userou=OU=Apps
done
printf 'dn: CN=jsmith,OU=Apps,%s\nchangetype: modify\nreplace: userPrincipalName\nuserPrincipalName: john.smith@example.test\n' \
  "$base" > /tmp/upn.ldif
ldbmodify -H /var/lib/samba/private/sam.ldb /tmp/upn.ldif
samba-tool group add ops-team
samba-tool group addmembers ops-team app-nested
samba-tool group addmembers "Domain Admins" ops-team
samba-tool computer create pc1 --computerou=OU=Apps
# "Reset password" on the users of one organizational unit, and nothing else.
sid=$(ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=svc-rotate)" objectSid \
  | sed -n 's/^objectSid: //p')
samba-tool dsacl set --objectdn="OU=Apps,$base" --action=allow \
  --sddl="(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;$sid)"
samba --version
echo "SETUP DONE"
exec samba --foreground --no-process-group --debug-stdout --option="log level = 1 auth_audit:3"
SETUP
docker create --name sv-rot-ad-1 --hostname dc1.example.test -p 127.0.0.1::636 debian:13-slim bash /setup/setup.sh
docker cp "$dir/." sv-rot-ad-1:/setup
docker start sv-rot-ad-1
until docker logs sv-rot-ad-1 2>&1 | grep -q "SETUP DONE"; do sleep 5; done
export SV_AD_ADDR="$(docker port sv-rot-ad-1 636/tcp)"
# The exit code of s_client differs between OpenSSL and LibreSSL: wait for the fingerprint itself.
until SV_AD_FINGERPRINT="$(openssl s_client -connect "$SV_AD_ADDR" </dev/null 2>/dev/null \
  | openssl x509 -fingerprint -sha256 -noout 2>/dev/null | cut -d= -f2)"; [ -n "$SV_AD_FINGERPRINT" ]; do
  sleep 1
done
export SV_AD_FINGERPRINT
export SV_AD_LOGINS="$dir/logins.txt" SV_AD_CONTAINER=sv-rot-ad-1
cargo run -p sv-rotate --example real_ad --locked
docker rm -f -v sv-rot-ad-1
rm -rf "$dir"
```

## MySQL and MariaDB

MySQL 8.0.22 and later and MariaDB 10.4 and later are accepted (older 8.0 servers do not know `SHOW REPLICA STATUS`). A separate rotation account changes the passwords; an account that changes its own password is not offered. The guide on the service form shows the statements.

**Why an own protocol client.** `mysql_async` 0.37 builds its own TLS configuration: it takes no `rustls` configuration or verifier of ours, no fingerprint to hold the certificate against, and no stream on which TLS is already done. Using it would have meant a second, weaker way of trusting a server. So `drivers/mysql_wire.rs` speaks the small part of the protocol that is needed: greeting, request for TLS, `mysql_native_password` and `caching_sha2_password` (the full exchange only inside TLS), and `COM_QUERY` with OK, ERR and text rows. Packets, columns, rows and the whole answer are bounded. The digests come from `aws-lc-rs`.

- **TLS only, checked.** A server that does not offer TLS gets not one byte. The certificate is held against the trusted fingerprint or CA before any sign-in data is sent.
- **One statement, one account.** `ALTER USER 'user'@'host'`. An account is written as `user` or `user@host` (split at the last `@`). A name that exists with several hosts must be given with its host. The session sets its own character set and `sql_mode` before it quotes anything.
- **Least right of the rotation account:** `CREATE USER ON *.*` plus `SELECT ON mysql.*`. `CREATE USER` is the smaller of the two ways; `UPDATE` on `mysql.*` would also allow to write the grant tables. `CREATE USER` is still much: it can change, create and drop accounts. The driver refuses to touch high accounts, the server itself does not everywhere. `SELECT` on `mysql.*` shows the password hashes of all accounts.
- **Never changed:** `root` at any host, the accounts the server ships with, anonymous accounts, the deny list, the rotation account itself, accounts with high rights (`SUPER`, `SYSTEM_USER`, `CREATE USER`, `ROLE_ADMIN`, grant option or writing on `*.*`, writing in the `mysql` database; also through roles), locked accounts, accounts that hold a second password (MySQL `RETAIN CURRENT PASSWORD`: the old one would stay valid after a rotation), and accounts whose sign-in is not `mysql_native_password` or `caching_sha2_password` (socket, LDAP, PAM, `ed25519`, a second way of signing in).
- **One owner per user name.** The vault holds `user@host1` and `user@host2` as one account, so two secrets cannot own them.
- **The password in the logs of the server.**
  - MariaDB writes a statement as it came, so the vault sends the hash only (`IDENTIFIED BY PASSWORD '*...'`). With a password check plugin and `strict_password_validation=ON` MariaDB takes no hash: the clear password is sent only if `general_log`, `slow_query_log` and `log_bin` are all off, else the change is refused (`password_policy`).
  - MySQL takes the password in the statement and removes it from the general log and the binary log itself. With `log_raw=ON` and the general log on it would not, and the change is refused.
  - A statement kept elsewhere (an audit plugin, a proxy between the vault and the server) is outside of what the vault can see.
- **Replica and read-only.** A server with `read_only` on is refused, and one that names a source in `SHOW REPLICA STATUS` if the rotation account may ask that. Without that right a replica that is not read-only is not recognised.
- **Time.** Everything before the `ALTER` has 20 s in all; over it nothing was sent and the rotation is "not applied". A connection whose answer was late or lost is never used again, so a late answer is not taken for the next one.
- **A lost answer.** After the `ALTER` was sent, a lost connection or a time-out means unknown: both passwords are kept. MariaDB is told to give up after 25 s. MySQL has no such limit for `ALTER USER`; only the wait for a lock is limited (20 s).

### Proof against real servers

`crates/sv-rotate/examples/real_mysql.rs` on 2027-01-01 against MySQL 8.0.46 and 8.4.13 and MariaDB 10.11.20 and 11.4.14, made-up accounts, each server in a throw-away container with its general log and binary log on. All lines passed on all four servers.

| Line of the run | What it shows |
|---|---|
| check, trial, change, new accepted, old refused | the checklist has no failed line; the password changes and the old one is refused |
| two accounts in turn | the one of the turn before still signs in |
| wrong certificate; no TLS offered; no TLS on the server | refused; the client sends at most the 36 bytes that ask for TLS and nothing of the sign-in |
| no connection; right missing; read-only server | refused (`unreachable`, `missing_right`, `read_only`), the password stays |
| protected account refused | `root`, built-in accounts, `SUPER` also through a role, grant option, the rotation account, deny list, locked, unix socket (MariaDB) |
| strange names; same name with two hosts | quotes, backslash, `@`, unicode; a bare name with two hosts is refused |
| connection cut after the ALTER | reported as unknown; the server had made the change |
| no password in logs | none of the passwords, old or new, in own output, container log, general log or binary log |

### Running the MySQL and MariaDB cases

The program changes passwords, so never point it at anything else. It needs:

- a server with TLS (`--ssl-cert`, `--ssl-key`), `--general-log=1 --general-log-file=/var/lib/mysql/general.log` and `--log-bin=binlog`, published on 127.0.0.1 only; MySQL 8.4 also needs `--mysql-native-password=ON`;
- `SV_MY_ADDR`, `SV_MY_FINGERPRINT` (SHA-256 of the certificate), `SV_MY_CONTAINER`, and `SV_MY_PLAIN_ADDR` for a second server without TLS;
- `SV_MY_LOGINS`, a file with `name=password` lines, and these accounts at `%`: `sv-rotate` (`CREATE USER ON *.*`, `SELECT ON mysql.*`), `sv-weak` (`SELECT ON mysql.*`), `sv-trial`, `app`, `app_a`, `app_b`, `payroll`, `dba` (`SUPER`), `viarole` (a role with `SUPER`), `granter` (grant option), `locked` (`ACCOUNT LOCK`), `o'brien (kế toán)`, `back\slash`, `a@b`, ``semi;--"` ``, `twin` (also `twin@192.0.2.7`), on MySQL `native` (`mysql_native_password`), on MariaDB `sock` (`unix_socket`). The name of the line for `a@b` is `a@b@%`, for the second `twin` it is `twin-other`.

```sh
cargo run -p sv-rotate --example real_mysql --locked
```

### Not run

Every version not named above; a managed cloud server; a replication pair; a proxy such as ProxySQL; `ed25519`; a server with an audit plugin or a password check plugin; a certificate trusted by a given CA (the code is shared with the other drivers); the server side of the vault (`sv-server`) against a real MySQL or MariaDB: the real run drives the driver and the engine.

## Linux over SSH

The vault changes the password of a **local** account of a Linux server. A separate rotation account signs in over SSH and runs one fixed command, `sudo -n /usr/sbin/chpasswd`; name and password go in on standard input only. Register **one service per server**: the same account reached under two host names would count as two.

- **Host key, pinned.** The check shows kind and SHA-256 fingerprint of the host key, an administrator confirms it, as with the certificate of the other kinds. Before the key is accepted nothing of the sign-in is sent. A changed key stops the run.
- **Modern algorithms only:** ed25519, ecdsa P-256/P-384, RSA with SHA-2; curve25519 and NIST key exchange; AES-GCM and ChaCha20-Poly1305. No `ssh-rsa` with SHA-1, no group1 or group14-sha1, no CBC, no SHA-1 MAC. The key exchange is not post-quantum.
- **Where the cryptography runs.** Only the ciphers run in AWS-LC; key exchange, host key check and hashes are Rust libraries (see `docs/fips.md`).
- **Sign-in** by password, or keyboard-interactive with exactly one hidden question that contains the word "password" (a question for a code never gets the password; a server that asks in another language is not supported). Key sign-in is not offered. The account under test signs in on a fresh connection; the sign-in alone is the proof.
- **Never changed:** `root` and every account with uid 0, system accounts (below `UID_MIN`, and `nobody`), the rotation account outside its own rotation, members of `sudo`, `wheel`, `admin`, `root`, `docker`, `lxd`, `incus`, `incus-admin`, `libvirt`, `disk`, `kmem`, `shadow` and `staff`, accounts with a sudo rule, accounts that share their user id with another one, the deny list, accounts that are not in `/etc/passwd` (directory accounts), locked and expired accounts. What cannot be read counts as refused. A rotation account that is root itself is refused.
- **Not covered by this list:** groups of your own that give much, for example by a rule of polkit. Put such accounts on the deny list.

### The rights of the rotation account

`/etc/sudoers.d/sv-rotate` (check it with `visudo -c`):

```
Defaults!/usr/sbin/chpasswd !log_input
sv-rotate ALL=(root) NOPASSWD: /usr/sbin/chpasswd "", /usr/bin/passwd -S *, \
    /usr/bin/chage -i -l *, /usr/bin/sudo -n -l -U *
```

**Say it plainly: this account is as strong as root.** `chpasswd` can set every password, that of `root` too. The refusals above are made by the vault, not by the server: whoever holds the password of the rotation account is not bound by them. The `*` in the three reading rules matches spaces, so those rules are no boundary either. Guard this password like the root password, and keep the account out of any other use. All three reading rules are needed: state, expiry or sudo rules that cannot be read refuse the change.

A narrower form, a root-owned helper that only accepts permitted names, was not built or run, so none is shipped.

### Server settings

The rotation account and the rotated accounts need password or keyboard-interactive sign-in over SSH. From OpenSSH 9.8 the server can shut out an address after failed sign-ins (`PerSourcePenalties`); exempt the vault's address (`PerSourcePenaltyExemptList`). On Debian `pwquality` binds root, and so `chpasswd`, only with `enforce_for_root`; a refused password is reported in plain words and the old one stays. On AlmaLinux 9 `chpasswd` is built without PAM, so no password rule of the server is applied to it; expect the same on the rest of the Red Hat family (not run there). The vault generates the passwords itself.

A connection that is lost after name and password were sent leaves the outcome unknown: both passwords may be valid until the next run has settled it.

### Proof against real servers

Run on 1 January 2027 with `crates/sv-rotate/examples/real_ssh.rs`, against throw-away containers on the loopback address: Debian 13 (OpenSSH 10.0p2) and AlmaLinux 9.9 (OpenSSH 9.9p1). The program drives the driver and the engine, not the API of the server.

| Case | What it showed |
|------|----------------|
| host key shown, check, trial, change | the fingerprint is the one `ssh-keygen -lf` prints; new password accepted, old refused, a password full of shell characters taken literally |
| two accounts in turn; keyboard-interactive; clock | passed on both |
| wrong host key | check, change and sign-in refused; 0 bytes of sign-in left the client, no line about a sign-in on the server |
| SHA-1 only server (Debian only) | `ssh-rsa` only, and group14-sha1 with CBC and hmac-sha1 only: refused |
| no connection; sudo right missing | not applied; `missing_right`, the password stays |
| protected accounts | `root`, a system account, a member of `sudo`/`wheel`, an account with a sudo rule, the rotation account, `nobody`, deny list, locked, expired, unknown: refused, `/etc/shadow` unchanged |
| strange names | refused before a connection is made |
| refused by the password rule (Debian only) | `password_policy`, the password stays |
| connection cut after the password was sent | reported as unknown; the server had made the change |
| no password in logs | none of the passwords, old or new, in own output, container log, auth log or process list while the command ran |

### Running the Linux cases

The program changes passwords, so run it against the containers it makes itself, and never at anything else. The logins file gets made-up passwords and is readable by the owner only.

```sh
export SV_SSH_CONTAINER=sv-rot-ssh-deb SV_SSH_LOGINS="$PWD/target/sv-rot-ssh-deb.logins"
cargo run -p sv-rotate --example real_ssh --locked -- setup debian:13-slim
cargo run -p sv-rotate --example real_ssh --locked
docker rm -f "$SV_SSH_CONTAINER"
```

For the second system use `sv-rot-ssh-el` and `almalinux:9`.

### Not run

Ubuntu, Rocky Linux, RHEL and every version not named above; a real or a virtual machine (containers only, so no SELinux in force and no systemd); a server with sssd or winbind; a read-only root file system; the ECDSA and RSA host keys against a real server; the server side of the vault (`sv-server`) and the pages against a real Linux server.
