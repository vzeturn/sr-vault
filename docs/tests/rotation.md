# Rotation: test cases

Cases 1 to 5 are in `crates/sv-server/tests/it/rotation.rs`, cases 6 to 9 in `rotation_sql.rs` (ignored by default, see `docs/rotation.md`). Status says what is a test now.

| # | Case | Status |
|---|------|--------|
| 1 | A person with List, Reveal and Write but without Rotate: switch on, switch off, rotate now, attach and list readers answer 403, each with a denied audit record | test `rights_and_refusals` |
| 2 | A kind that never ran against a real server, and a way that never ran, are refused with `kind_not_available` | test `rights_and_refusals` |
| 3 | With Rotate but no service: 409 `no_service`; a login that the person may not reveal is not accepted for a service | test `rights_and_refusals` |
| 4 | Names added to the deny list are kept (the fixed names are in code, not in the stored list) | test `rights_and_refusals` |
| 5 | A fixed name (`sa`) written with case, spaces and brackets is refused as the login of a trial; the other names and the comparison rule | test `rights_and_refusals` and unit test in `sv-rotate` |
| 6 | Real SQL Server: check, trial, rotate by hand, one account and two in turn, schedule | tests `rotate_now`, `by_schedule`, `client_during_rotations` |
| 7 | Twice and two at once: a second run of one secret is refused; a missed time runs once after a restart | tests `rotate_now`, `by_schedule` |
| 8 | Stopped half way: network lost, vault stopped, SQL Server refuses; the password in use is never lost, with a warning and an audit record | tests `network_lost`, `vault_killed`, `server_refuses` |
| 9 | Wrong certificate, and a certificate that changed, are refused | test `wrong_certificate`; a wrong fingerprint at set-up is refused in the test bench |
| 10 | Switch off, or unbind, right after the vault was killed in a run: refused with `rotation_running`, and the stopped run is said at once (warning and audit record), once | test `stopped_work_is_said` |
| 11 | A trial that was stopped with the vault is said in its report and in the audit, once; a trial that runs is not called stopped | test `stopped_work_is_said` |
| 12 | A failed rotation is sent to the page as a reason code, never as text of the engine or an address; an unknown or old value gets one general sentence | unit test in `sv-ui` |
| 13 | The page of a secret gets what happened to its rotation (newest first) only for a person who may rotate; others get an empty list | tests `rights_and_refusals`, `stopped_work_is_said` |
| 14 | A run failed and a server may have its new value: switch off, unbind and attach are refused, the timer goes on after its waiting time, also with period 0; once the engine has dropped the value the run is over. Rows of an older version, a run without such a value and a run that cannot be read | `rotation_open.rs`: `failed_with_a_value_that_may_be_live`, `failed_in_an_older_version`, `failed_without_a_value`, `a_run_that_cannot_be_read` |
| 15 | An open run is proven by any of its values: the current, the waiting and the kept ones | unit test `an_open_run_is_proven_by_any_of_its_values` |
| 16 | The mark of a stopped run is not taken for a change by a person | `rotation_open.rs`: `a_mark_is_no_edit` |
| 17 | Deleted by the AWS API or the page and restored by either: rotation is off; a restore of a secret that was not deleted changes nothing | `aws.rs`: `deleted_and_restored_is_not_rotated` |
| 18 | A host name that leads back to the vault is refused after it was resolved | unit test `attack_a_name_that_leads_back_to_the_vault` |
| 19 | One person cannot use up the tries of an account | unit test `attack_one_person_uses_up_the_tries_of_an_account` |
| 20 | A new check of the same account keeps the time of the last reveal; another account starts without one | unit test `a_new_check_does_not_forget_who_saw_the_password` |
| 21 | Random faults, killed runs and edits by people: the rules of the engine hold, and the timer alone ends every open run | `crates/sv-rotate/tests/invariants.rs` |
| 22 | A run that waits for a person: the page gets the reason as a code; a run that the vault goes on with alone has none | `rotation_again.rs`: `the_page_is_told_why_it_waits` |
| 23 | Try again without the right to rotate, set a new password without being an administrator, and a body that is not right: refused, nothing sent | `rotation_again.rs`: `who_may_start_it_again` |
| 24 | Try again over the limits of a person or an account is refused; tries that were not used are given back | `rotation_again.rs`: `it_keeps_to_the_limits` |
| 25 | The server refuses until the limit; try again while it still refuses keeps every value; repaired, it ends with the right password | `rotation_again.rs`: `again_after_the_limit` (SQL Server) |
| 26 | The admin login is refused, other secrets stand still; right again, two presses at once are one run and both secrets end well | `rotation_again.rs`: `again_after_the_rotation_account` (SQL Server) |
| 27 | An administrator sets a new password where the stored one is refused | `rotation_again.rs`: `an_administrator_sets_a_new_password` (SQL Server) |
| 28 | Which buttons the page shows after a failed run | unit test `a_run_that_stands_still_can_be_started_again` in `sv-ui` |
| 29 | Expressions: the examples of AWS, ends of months, leap years, L, W and #; what the manual does not name is refused, also 10,000 signs | unit tests in `crates/sv-types/src/expression_tests.rs` |
| 30 | One change in each window, tries again inside it, no making up for the past, a damaged expression never starts | unit tests in `crates/sv-rotate/src/schedule.rs` |
| 31 | Rules of each kind by an AWS client reach the engine and the page; a rule that is none, no right and nothing set up are refused or only stored | `rotation_rules.rs`: `an_aws_client_sets_when_the_rotation_runs` |
| 32 | Cancel pauses, also twice and when long overdue; `rotate-secret` or saving the page starts it again | `rotation_rules.rs`: `an_aws_client_switches_the_rotation_off_and_on`, unit test `paused_finishes_only_what_was_started` |
| 33 | A `cron` whose hours come closer than 4 hours over midnight (`0/23`, `0/7`): refused as too often | unit tests in `crates/sv-types/src/expression_tests.rs` |
| 34 | A pause that meets a newer stored link is refused, and the list of secrets still says that the rotation is on | `rotation_rules.rs`: `a_pause_on_a_stale_link_leaves_the_list_as_it_is` |

## PostgreSQL

Written before the driver. Unit tests are in `crates/sv-rotate/src/drivers/postgres*.rs`; the cases against a real server are in `crates/sv-server/tests/it/rotation_pg.rs` (ignored by default, see `docs/rotation.md`).

| # | Case | Test |
|---|------|------|
| 29 | A name reaches a statement only quoted: quotes are doubled, unicode stays; empty, NUL and more than 63 bytes are refused (the server would cut the name and change another account) | unit `attack_a_name_cannot_leave_its_quotes`; real `a_strange_name` |
| 30 | The statement holds the SCRAM-SHA-256 verifier, never the password; no password in the server log with `log_statement=all`, in an error or an answer | unit `the_statement_holds_a_verifier`; real `no_password_in_the_server_log` |
| 31 | A server that asks for md5, a clear text password or no password at all is refused and gets no password; a server without TLS gets no sign-in message | unit `attack_a_server_asks_for_a_weaker_sign_in`, `attack_a_server_without_tls` |
| 32 | A wrong certificate ends before any sign-in message; nothing changes | real `wrong_certificate` |
| 33 | Never changed: superusers and their members, `pg_*` roles, the deny list, the rotation account through itself | unit `attack_accounts_that_are_never_changed`; real `right_missing_and_protected_accounts` |
| 34 | The rotation account has no right for the role (no CREATEROLE, from 16 on no ADMIN option): said by the check, refused by the change, the password stays | unit `who_may_change`; real `right_missing_and_protected_accounts` |
| 35 | Not known is unsafe: an account that does not exist, cannot sign in or is past VALID UNTIL blocks | unit `who_may_change` |
| 36 | Check and trial, then rotate now: the old password is refused, the new one accepted; done twice, the second ends the same | real `check_trial_and_rotate` |
| 37 | Two accounts in turn: the one that was handed out before keeps working until the next turn; two presses at once are one run | real `two_accounts_in_turn` |
| 38 | The connection is lost after the statement was sent, or the server ends the session: unknown, both values are kept, and the run ends with the right one | unit `only_an_error_of_the_server_proves_no_change`; real `network_lost` |
| 39 | No connection before the statement: nothing is changed, the problem is "unreachable" | real `network_lost` (first part) |
| 40 | Old data: services and links of SQL Server stay as they are; no stored record changes its form | the tests of cases 1 to 28 |

## Active Directory

Unit tests are in `crates/sv-rotate/src/drivers/ad_tests.rs`; the cases marked "real run" are lines of `crates/sv-rotate/examples/real_ad.rs` against a Samba AD DC in a container (`docs/rotation.md`).

| # | Case | Status |
|---|------|--------|
| A1 | An account name with star, brackets, backslash, NUL or unicode changes nothing in the search filter | unit `attack_a_name_cannot_change_the_search_filter` |
| A2 | An empty name, a name with control characters, a name with a domain before a backslash: refused, no search | unit `empty_and_unreadable_names_are_refused` |
| A3 | The filter finds by sAMAccountName and by userPrincipalName; two entries are refused | unit `the_filter_and_the_bind_name`; real run "strange names" |
| A4 | A userPrincipalName whose first part is not the sAMAccountName is refused (one account, one owner) | unit `attack_a_second_spelling_of_an_account_is_refused` |
| A4b | `app`, `APP` and `app@domain` have one key, `a b` and `ab` two: a second secret, or two users in turn, for one account is refused | unit `attack_every_spelling_of_an_account_has_one_key` |
| A4c | All steps before the modify and the modify end before the engine stops waiting for a late change | unit `the_steps_before_the_change_end_before_the_engine_stops_waiting` |
| A5 | unicodePwd is the quoted password in UTF-16LE | unit `the_password_value_is_quoted_utf16` |
| A6 | krbtgt, RID 500, 501, 502, computers, managed service accounts, adminCount, each protected group by SID (direct, nested, primary group), the rotation account, the deny list: never changed | unit `attack_protected_accounts_are_never_changed`; real run "protected account refused" |
| A7 | What cannot be read (no account flags, no state, no group list, a bad SID) is refused | unit `what_cannot_be_read_is_refused` |
| A8 | Disabled, locked, expired, smart card required, may not change its password: refused | unit `an_account_that_cannot_be_used_is_refused` |
| A9 | Only "data 52e" says that a password is wrong; an unknown answer of a bind decides nothing; an empty password is never sent | unit `only_one_answer_says_the_password_is_wrong` |
| A10 | A definite refusal of the change is "not applied", every other answer and a lost connection are "unknown" | unit `an_answer_that_proves_nothing_is_unknown`; real run "connection cut after the modify" |
| A11 | Wrong certificate: ends before any bind | real run "wrong certificate" |
| A12 | The rotation account has no right to reset: `missing_right`, the old password stays | real run "right missing" |
| A13 | Twice and two at once: as for the other kinds, the engine holds one run per secret (case 7) | engine, unchanged |
| A14 | Old data: a stored service of another kind is not touched; Active Directory rows did not exist before | no migration |
| A15 | No connection: nothing is sent, `unreachable` | real run "no connection" |
| A16 | Check, trial, rotate now, one account and two in turn with the engine of the vault; the former password is accepted or refused afterwards (say which) | real run |

## MySQL and MariaDB

Unit tests are in `crates/sv-rotate/src/drivers/mysql_tests.rs` and `mysql_wire_tests.rs`; the cases marked "real run" are lines of `crates/sv-rotate/examples/real_mysql.rs` against MySQL and MariaDB in containers (`docs/rotation.md`). Listed before the code.

| # | Case | Status |
|---|------|--------|
| M1 | A name or password with quotes, backslash (with and without NO_BACKSLASH_ESCAPES), NUL or unicode cannot leave its quotes; NUL is refused | unit `attack_a_value_cannot_leave_its_quotes` |
| M2 | An account is `user@host` or `'user'@'host'`; empty user or host, control signs, text after the quotes: refused; one user with two hosts has one owner | unit `an_account_is_user_and_host` |
| M3 | root, the accounts of the server, anonymous accounts, SUPER, SYSTEM_USER, CREATE USER, ROLE_ADMIN, ALL, grant option or writing on `*.*`, writing in `mysql`, PROXY, also through roles, the rotation account, the deny list, plugins that are no password plugin: never changed | unit `attack_protected_accounts_are_never_changed`; real run "protected account refused" |
| M4 | What cannot be read (grant line, plugin, lock state) is refused | unit `what_cannot_be_read_is_refused` |
| M5 | A server without TLS: refused, not one byte of the client is sent | unit `attack_no_tls_means_nothing_is_sent`; real run "no TLS on the server refused" |
| M6 | A wrong certificate: the sign-in (user name, password or hash) is not sent | unit `attack_a_wrong_certificate_gets_no_sign_in`; real run "wrong certificate" |
| M7 | A packet over the size limit, cut short, or with a wrong length inside: an error, no panic, no large allocation | unit `attack_packets_are_bounded` |
| M8 | The server asks for clear text, GSSAPI or another plugin: nothing of the password is sent | unit `attack_other_sign_in_plugins_get_nothing` |
| M9 | Only an error that proves no change is "not applied"; interrupted, shutting down, unknown code or lost connection after the ALTER is "unknown" (stopped half way) | unit `only_some_errors_prove_no_change`; real run "connection cut after the ALTER" |
| M10 | The server signs the vault in as another account (anonymous, skip-grant-tables, same name at another host): not accepted | unit `another_account_of_the_same_name_does_not_count`; real run "same name with two hosts" |
| M11 | Read-only server or replica: refused | unit `attack_protected_accounts_are_never_changed`; real run "read-only server refused" (a replica was not run) |
| M12 | The rotation account lacks CREATE USER (wrong permission): `missing_right`, the old password stays | real run "right missing" |
| M13 | No password in a log: own output, container log, general log, binary log | real run "no password in logs" |
| M14 | Twice and two at once: the engine holds one run per secret (case 7); the driver keeps no state between calls | engine, unchanged |
| M15 | Old data: no stored row of this kind exists before; other kinds are not touched | no migration |
| M16 | No connection: nothing is sent, `unreachable` | real run "no connection" |
| M17 | Check, trial, change, new accepted, old refused, two accounts in turn, strange names | real run |
| M18 | Password rules of the server that the password of the vault may not meet are told by the check; a server that would force the clear password into a log is refused | unit `password_rules_are_told` (no server with a password check plugin was run) |
| M19 | An answer comes after its time limit: the connection is broken, the late answer is not taken for the one of the next question, the ALTER is not sent on it | unit `attack_a_late_answer_is_not_taken_for_the_next_one` |
| M20 | The account holds a second password: refused, because the old one would stay valid | unit `attack_protected_accounts_are_never_changed`; real run "protected account refused" (MySQL) |
| M21 | The questions before the change take over 20 s together: "not applied", nothing was sent | no test: read in the code only |

## Linux over SSH

Unit tests are in `crates/sv-rotate/src/drivers/linux_tests.rs` (rules) and `linux_ssh_tests.rs` (an SSH server inside the test process); the cases marked "real run" are lines of `crates/sv-rotate/examples/real_ssh.rs` against servers in containers (`docs/rotation.md`). Listed before the code.

| # | Case | Status |
|---|------|--------|
| L1 | A name that is not a portable user name (colon, line break, NUL, space, leading dash, quotes, shell signs, unicode, too long) is refused before a connection; a password with NUL, CR or LF is refused | unit `attack_a_strange_name_or_password_is_refused`; real run "strange names" |
| L2 | The command that changes the password is fixed text; name and password go only to standard input, one line | unit `the_change_command_has_no_variable_part`, `attack_the_password_goes_only_to_standard_input` |
| L3 | root, every uid 0, uid below UID_MIN or 1000, nobody, the rotation account, a rotation account that is root, members of sudo, wheel, admin, root, docker, lxd, incus, libvirt, disk, kmem, shadow, staff, an account with a sudo rule, a user id used twice, the deny list, an account that is not in /etc/passwd, a locked or expired account: refused | unit `attack_protected_accounts_are_never_changed`; real run "protected accounts refused" |
| L4 | Empty or unknown is unsafe: account state, groups, /etc/passwd, login.defs, the sudo rules or the expiry date that cannot be read is refused | unit `what_cannot_be_read_is_refused` |
| L5 | A wrong or changed host key: `host_key_not_trusted`, no sign-in message reaches the server; no pin, no sign-in | unit `attack_a_wrong_host_key_gets_no_sign_in`; real run "wrong host key" |
| L6 | A server that only offers SHA-1 algorithms or CBC is refused before the sign-in | unit `attack_old_algorithms_are_not_offered`; real run "SHA-1 only server refused" |
| L7 | One sign-in attempt per connection; keyboard-interactive with one hidden question only; a second question or a second factor gets nothing | unit `attack_only_one_password_question_is_answered` |
| L8 | Stopped half way: the connection is lost, the command has no exit status or the time is over after the line was sent: "unknown"; only a known refusal is "not applied" | unit `a_cut_after_the_line_is_unknown`, `only_some_answers_prove_no_change`; real run "connection cut after the password was sent" |
| L9 | Wrong permission: the sudo right is missing: `missing_right`, the old password stays | real run "sudo right missing" |
| L10 | The password rule of the server refuses: `password_policy`, the old password stays, the words of the server carry no password | unit `only_some_answers_prove_no_change`; real run "refused by the password rule" |
| L11 | Twice and two at once: the engine holds one run per secret (case 7); the driver keeps no state between calls; one account through two host names is two owners, so one service per server | unit `one_server_one_name_one_owner`; engine unchanged |
| L12 | Old data: no stored service of kind `linux` exists before (the kind was refused); other kinds and their stored trust are not touched | no migration; test `rights_and_refusals` |
| L13 | No connection: nothing is sent, `unreachable` | real run "no connection" |
| L14 | No password in a log: own output, container log, auth log, process list while the command runs | real run "no password in logs" |
| L15 | Check, trial, change, new accepted, old refused, two accounts in turn | real run |
