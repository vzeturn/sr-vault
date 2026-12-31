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
