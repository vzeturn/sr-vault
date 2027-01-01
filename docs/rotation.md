# Automatic rotation of passwords

State of this document: the server side is in place and has run against a real SQL Server 2022 against PostgreSQL 14, 17 and 18 and against a Samba AD domain controller 4.22, each in a throw-away container (results below). No other version or edition was run, and no Windows Server domain controller. The screens are part of the release: the page of automatic rotation with its services, and the panel of a secret.

## Kinds of service

| Kind | Ran against a real server | Offered by the API |
|------|---------------------------|--------------------|
| SQL Server, changed by a separate admin login | yes: SQL Server 2022, container | yes |
| SQL Server, account changes its own password | no | no |
| PostgreSQL, changed by a separate rotation role | yes: PostgreSQL 17 (all cases), 14 and 18 (check, trial, rotate now), containers | yes |
| PostgreSQL, account changes its own password | no | no |
| Active Directory, changed by a separate rotation account | yes: **Samba AD DC 4.22.11**, container. **Windows Server was not run** | yes |
| Active Directory, account changes its own password | no | no |
| MySQL, Linux account, webhook | no | no |

## How it is set up

1. An administrator stores two logins as secrets: the admin login, which changes passwords, and a trial login, whose password the trial run may change.
2. The administrator registers the service (address, certificate) and names both secrets. This needs the right to reveal both. Then: probe, trust the certificate, check, trial. A service is ready only after the check and the trial passed.
3. A person with the Rotate right on a secret attaches the service, sets period, allowed hours and way (one account, or two accounts in turn), and can switch it off at the same place.

The certificate of the server is always checked, against the trusted fingerprint or CA. There is no switch that turns the check off. Allowed hours are stored and applied in UTC.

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
