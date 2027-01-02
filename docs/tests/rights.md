# What an administrator can never do alone

An administrator sets the vault up, an owner decides who may open it. The two are different ranks: an administrator who
could act as an owner would make the approval of a second person and the shares worthless. So every action that says who
is an owner, how an owner signs in, or which key is trusted needs an owner. An administrator keeps what can only close
something, or cause an outage that everybody sees.

The test `the_table_of_rights_is_whole` (tests/it/rights.rs) compares this page with the routes of the server: a new route
without a row, another role or a missing fresh code is an error, and so is a test that does not exist. A route that
changes something and is open to an administrator needs a test of its own here. That a wrong role gets nothing is
checked for every route by `no_route_opens_for_a_wrong_role`, and the fresh code by
`administration_asks_for_a_fresh_second_factor`.

## Accounts, grants, links and second factors

The tests that the column Test names were removed on 30/12/2026; they are in the tag `before-test-cut-20261230`, and nothing checks any more that they exist.

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/local-accounts` | owner | no | Closed to an administrator. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/local-accounts` | owner | yes | Closed: an emergency account can be an owner. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/local-accounts/{id}` | owner | yes | Closed. For an owner the last way in stays. | `the_last_way_in_stays` |
| `DELETE /api/v1/local-accounts/{id}` | owner | yes | Closed. For an owner the last way in stays. | `the_last_way_in_stays` |
| `GET /api/v1/grants` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/grants` | owner, administrator | yes | An administrator gives folder rights only, only where they manage, never to themself. A role is refused. | `an_administrator_reaches_no_right_of_an_owner` |
| `PUT /api/v1/grants/{id}` | owner, administrator | yes | As above, for the old and the new form of the grant. For an owner the last way in stays. | `an_administrator_reaches_no_right_of_an_owner` |
| `DELETE /api/v1/grants/{id}` | owner, administrator | yes | A grant with a role is refused. For an owner the last way in stays. | `the_last_way_in_stays_also_through_the_grants` |
| `GET /api/v1/people` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/people/link` | owner, administrator | yes | `people::guard` asks for an owner when one of the two accounts belongs to one. An own account is refused. | `an_owner_by_group_is_an_owner_for_codes_and_links` |
| `POST /api/v1/people/unlink` | owner, administrator | yes | Only closes: it ends sessions, and two accounts without a link are never proved to be two persons. The account of an owner is guarded. | `an_owner_by_group_is_an_owner_for_codes_and_links` |
| `GET /api/v1/reviews` | owner, administrator, auditor | no | Reads only. | `a_review_of_every_right` |
| `POST /api/v1/reviews` | owner | yes | Closed. | `a_review_of_every_right` |
| `GET /api/v1/reviews/{id}` | owner, administrator, auditor | no | Reads only. | `a_review_of_every_right` |
| `GET /api/v1/reviews/{id}/file` | owner, administrator, auditor | no | Reads only. | `a_review_of_every_right` |
| `POST /api/v1/reviews/{id}/decide` | owner | yes | Closed. An owner decides about a right of their own, also one through a group of any linked account, only while no other owner without an end date can: an owner in the same group, or whose groups nobody can tell (SAML, a silent directory), is no other one. Such an answer is marked. What the page showed must still be true. For an owner the last way in stays. | `nobody_reviews_a_right_of_their_own` |
| `POST /api/v1/reviews/{id}/finish` | owner | yes | Closed. | `a_review_of_every_right` |
| `PUT /api/v1/settings/reviews` | owner | yes | Closed. | `a_review_of_every_right` |
| `POST /api/v1/auth/enrol-codes` | owner, administrator | yes | `people::guard`: the code for an owner needs an owner, also when the directory is silent. Otherwise a new second factor would open the account of the owner. | `an_owner_by_group_is_an_owner_for_codes_and_links` |
| `GET /api/v1/directory-check` | owner, administrator, operator, auditor | no | Reads only: counts and times. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/directory-check` | owner | yes | Owner only: off or 24 hours leaves rights of people who left. | `the_hours_are_checked_and_set_by_the_owner_with_step_up` |
| `POST /api/v1/directory-check` | owner, administrator | yes | It only takes rights away, never gives one, and never from the last owner. | `the_hours_are_checked_and_set_by_the_owner_with_step_up`, `the_last_owner_is_never_marked` |

## Which key, issuer and server is trusted

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/settings/saml` | owner, administrator, auditor | no | Reads only. Passwords are never shown. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/saml` | owner | yes | Closed: a certificate of their own would sign an owner in. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/settings/saml/test` | owner | yes | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/settings/sso` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/sso` | owner | yes | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/settings/ldap` | owner, administrator, auditor | no | Reads only. Passwords are never shown. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/ldap` | owner | yes | Closed: a directory of their own would name them an owner. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/settings/ldap/test` | owner | yes | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/settings/sign-in` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/sign-in` | owner | yes | Closed: switching a rule off would open a way in, switching one on would end the sessions of others. | `only_an_owner_sets_how_people_sign_in` |
| `GET /api/v1/settings/syslog` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/syslog` | owner | yes | Closed: the copy of the records would go elsewhere. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/settings/syslog/test` | owner | yes | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/settings/network` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/network` | owner | yes | Closed: another name server or gateway decides where the vault looks for its directory. | `only_an_owner_with_a_fresh_factor_changes_the_network` |
| `POST /api/v1/settings/network/confirm` | everybody | no | Needs the random token that only the owner who made the change was given, and holds 120 seconds. It can only keep what that owner asked for. | `a_change_holds_after_the_confirmation_with_its_token` |
| `GET /api/v1/metrics` | everybody | no | Numbers only; off by default, for named addresses with a token. | `the_numbers_are_off_until_an_owner_lets_them_out` |
| `GET /api/v1/settings/metrics` | owner, auditor | no | Reads only. | `the_numbers_are_off_until_an_owner_lets_them_out` |
| `PUT /api/v1/settings/metrics` | owner | yes | Closed: it opens a way in without an account. | `the_numbers_are_off_until_an_owner_lets_them_out` |
| `POST /api/v1/settings/metrics/token` | owner | yes | Closed. | `the_numbers_are_off_until_an_owner_lets_them_out` |
| `GET /api/v1/settings/microsoft` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/microsoft` | owner, administrator | yes | An administrator changes the label and on and off. The tenant id and the client id decide whose signing keys count, so only an owner changes them, and the first key of a registration needs the typed code of an owner. What an administrator may change here opens nothing: it goes on only after a passed test and with a way back. What is left is an outage that everybody sees and that is on record. | `two_reports_never_bring_in_the_first_key_of_a_registration` |
| `POST /api/v1/settings/microsoft/test/start` | owner, administrator | yes | The test opens no session and stores no key as accepted. | `the_test_proves_the_settings_and_opens_nothing` |
| `POST /api/v1/settings/microsoft/test/redeem` | owner, administrator | no | Part of the test, bound to its start. | `the_test_proves_the_settings_and_opens_nothing` |
| `POST /api/v1/settings/microsoft/test/finish` | owner, administrator | no | Part of the test, bound to its start. | `the_test_proves_the_settings_and_opens_nothing` |
| `GET /api/v1/auth/microsoft/links` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/auth/microsoft/links` | owner, administrator | yes | `people::guard` for both accounts when it is confirmed. Refusing only closes. | `only_an_owner_confirms_the_link_to_an_account_of_an_owner` |
| `GET /api/v1/auth/microsoft/keys` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/auth/microsoft/keys` | owner, administrator | no | A report opens nothing. The second report opens the key only when one of the two reporters is an owner at that moment. | `two_administrators_wait_for_an_owner` |
| `POST /api/v1/auth/microsoft/keys/{kid}` | owner, administrator | yes | Accepting asks for an owner, in the route and in the sign-in. Removing only closes. | `an_administrator_does_not_become_an_owner_with_a_key_of_their_own` |
| `GET /api/v1/tls` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/tls/address` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/tls/acme` | owner, administrator, auditor | no | Reads only: no key is in the answer. | `only_an_owner_with_a_fresh_code_changes_acme` |
| `PUT /api/v1/tls/acme` | owner | yes | Closed: the vault then calls the named server and takes its certificates. | `only_an_owner_with_a_fresh_code_changes_acme` |
| `DELETE /api/v1/tls/acme` | owner | yes | Stops the renewal; the certificate in use stays. | `only_an_owner_with_a_fresh_code_changes_acme` |
| `PUT /api/v1/tls/address` | owner | yes | Closed: the answers of an identity provider go to this address. | `an_address_no_browser_opens_changes_nothing` |
| `GET /api/v1/tls/ca` | every person | no | Reads only: a public certificate. | `a_request_is_answered_and_its_key_never_leaves` |
| `POST /api/v1/tls/csr` | owner, administrator | yes | The new key stays on the machine. | `a_request_is_answered_and_its_key_never_leaves` |
| `POST /api/v1/tls/import` | owner, administrator | yes | Weighed. Somebody who brings a certificate with its key had both before: they could answer in the name of the vault without this step, if the browsers trust the certificate. If they do not, every browser warns. The import gives no new power over an owner, what is left is a visible outage, and the fingerprint is on record. | `a_certificate_nobody_would_take_changes_nothing` |

## Session times, look and page of the sign-in

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/settings/session` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/session` | owner, administrator | yes | Weighed. The times have fixed limits: 24 hours for a session, 60 minutes for a second factor. Longer times give nobody a session. The host name and the redirect address come from the settings of the machine and have no route. | `session_times_hold_at_once_and_have_limits` |
| `GET /api/v1/brand` | everybody | no | Reads only. | `the_look_is_there_before_the_unseal_and_after_a_restart` |
| `GET /brand/{*file}` | everybody | no | Reads only. | `the_look_is_there_before_the_unseal_and_after_a_restart` |
| `PUT /api/v1/settings/brand` | owner, administrator | no | Names and colours only. | `a_bad_look_is_refused_and_the_old_one_stays` |
| `DELETE /api/v1/settings/brand` | owner, administrator | no | Back to the look of the product. | `a_bad_look_is_refused_and_the_old_one_stays` |
| `PUT /api/v1/settings/brand/assets/{slot}` | owner, administrator | no | A picture with a script, a link or a foreign address is refused. | `a_logo_that_does_something_is_refused` |
| `DELETE /api/v1/settings/brand/assets/{slot}` | owner, administrator | no | Back to the look of the product. | `a_bad_look_is_refused_and_the_old_one_stays` |

## Backup, restore, recovery, seal

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/backups` | owner, administrator, operator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/backup` | owner, administrator, operator | yes | Makes a file that only the shares open. | `a_backup_opens_on_a_new_machine` |
| `GET /api/v1/backups/{id}/file` | owner, administrator | yes | Weighed. The file is sealed with the shares; the one who has it can read nothing. There is no recipient key and no target that could be changed. | `a_download_needs_a_fresh_second_factor` |
| `GET /api/v1/settings/backup` | owner, administrator, operator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/settings/backup` | owner, administrator | yes | Weighed. Only on or off, the time and the number kept: no target and no key. What is left is a missing backup, which the dashboard shows and which is on record. | `the_dashboard_counts_and_says_what_it_does_not_know` |
| `GET /api/v1/outside` | owner, administrator, operator, auditor | no | Reads only; no password and no private key is in the answer. | `the_owner_sets_the_target_and_no_secret_comes_back` |
| `PUT /api/v1/outside` | owner | yes | Owner only: it says where every backup and every audit record goes. | `the_owner_sets_the_target_and_no_secret_comes_back` |
| `POST /api/v1/outside/host-key` | owner | yes | Owner only: it opens a connection to a server that is typed in. Nothing is sent but the greeting. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/outside/key` | owner | yes | Owner only: it replaces the key of the vault for that server. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/outside/test` | owner | yes | Owner only: it writes one file of 1 KiB to the server that the owner set. | `bad_places_and_the_vault_itself_are_refused` |
| `GET /api/v1/restore` | everybody | no | Reads only: how far a restore is. | `a_restore_over_a_vault_in_use_waits_for_the_shares` |
| `POST /api/v1/restore` | owner | yes | Closed: an old state would bring old rights back. | `reader_one_owner_alone_does_not_replace_the_vault_with_a_foreign_one` |
| `DELETE /api/v1/restore` | owner | yes | Closed. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/restore/reviewed` | owner | yes | Closed. | `the_notice_of_a_restore_ends_only_with_an_owner` |
| `POST /api/v1/restore/new` | everybody | no | Before the setup only, with the code of the setup. | `no_route_opens_without_the_right_session` |
| `POST /api/v1/restore/shares` | everybody | no | Takes the shares. An administrator has none of them by their role. | `a_backup_with_other_shares_is_not_taken_over_a_vault_in_use` |
| `GET /api/v1/recovery/unproven` | owner | no | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/drills` | owner, auditor | no | Reads only: numbers of the drills, never a value. | `only_an_owner_with_a_second_factor_starts_a_drill` |
| `POST /api/v1/drills` | owner | yes | Closed. The drill takes the shares, which an administrator has not by their role. | `only_an_owner_with_a_second_factor_starts_a_drill` |
| `POST /api/v1/evidence` | owner, auditor | yes | Closed. One evidence file at a time; an audit record of the period. | `only_owners_and_auditors_with_a_second_factor_make_the_evidence` |
| `GET /api/v1/settings/audit` | owner, auditor | no | Reads only: a number of days. | `records_are_kept_seven_years_unless_an_owner_says_otherwise_and_none_is_removed` |
| `PUT /api/v1/settings/audit` | owner | yes | Closed. Removes no record; 400 to 3650 days. | `records_are_kept_seven_years_unless_an_owner_says_otherwise_and_none_is_removed` |
| `PUT /api/v1/settings/drill` | owner | yes | Closed. | `a_drill_is_asked_for_by_the_schedule` |
| `POST /api/v1/recovery/confirm` | owner | yes | Closed: it makes old rights valid again. | `the_owner_confirms_or_removes_what_the_list_shows` |
| `POST /api/v1/recovery/remove` | owner | yes | Closed. | `the_owner_confirms_or_removes_what_the_list_shows` |
| `POST /api/v1/unseal` | everybody | no | Takes the shares. An administrator has none of them by their role. | `after_a_restart_the_shares_open_the_vault` |
| `POST /api/v1/seal` | owner, administrator | no | Only closes, for an emergency. The shares open it again. | `sealing_does_not_wait_for_a_second_factor` |
| `PUT /api/v1/settings/auto-unseal` | owner | yes | Weighed. It takes the shares out of a restart, so the owner only, with a fresh second factor and on record. It opens nothing for a person: whoever reads still needs a sign-in and a right. | `the_owner_switches_it_and_a_restart_shows_it` |
| `POST /api/v1/init` | everybody | no | Before the setup only, with the code of the setup. | `setup_needs_the_code_and_ends_with_the_confirmed_shares` |
| `GET /api/v1/init/confirm` | everybody | no | During the setup only. | `setup_needs_the_code_and_ends_with_the_confirmed_shares` |
| `POST /api/v1/init/confirm` | everybody | no | During the setup only, with the new shares. | `setup_needs_the_code_and_ends_with_the_confirmed_shares` |
| `GET /api/v1/setup/progress` | everybody | no | Names the next step of the setup, and nothing after it. | `the_first_owner_comes_all_the_way_with_the_setup_code` |
| `POST /api/v1/setup/owner` | everybody | no | During the setup only, with the setup code. There is no administrator yet. | `the_setup_code_makes_the_owner_anew` |
| `POST /api/v1/setup/clock` | everybody | no | During the setup only, with the setup code. | `a_wrong_clock_is_named_and_set` |
| `POST /api/v1/setup/again` | everybody | no | During the setup only, with the setup code. The old vault stays beside. | `the_setup_starts_again_from_nothing` |
| `POST /api/v1/setup/restart` | everybody | no | During the setup only, with the setup code. | `the_setup_code_restarts_the_machine` |
| `POST /api/v1/setup/finish` | owner | yes | Closed. Only the first owner, once. | `the_setup_ends_only_when_all_steps_are_done` |
| `GET /api/v1/health` | everybody | no | Reads only. | `a_new_server_is_healthy_not_set_up_and_serves_the_page` |
| `GET /api/v1/status` | everybody | no | Reads only. | `a_new_server_is_healthy_not_set_up_and_serves_the_page` |

## Sign-in

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/auth/methods` | everybody | no | Reads only. | `unknown_wrong_and_disabled_look_the_same` |
| `GET /api/v1/auth/saml/start` | everybody | no | Opens nothing. | `saml_opens_a_session_only_for_the_browser_that_asked` |
| `POST /api/v1/auth/saml/acs` | everybody | no | Needs an answer that the identity provider signed for this browser. | `saml_opens_a_session_only_for_the_browser_that_asked` |
| `POST /api/v1/auth/saml/factor` | everybody | no | Gives the ticket for the app code only to the browser that holds the cookie of that sign-in, once. | `a_saml_sign_in_without_proof_asks_for_the_app_code` |
| `GET /api/v1/auth/saml/metadata` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/auth/saml/step-up` | every person | no | For the own session only. | `a_confirmation_is_good_for_its_purpose_only` |
| `POST /api/v1/auth/ldap` | everybody | no | Needs the password of the person. | `unknown_wrong_and_disabled_look_the_same` |
| `POST /api/v1/auth/local` | everybody | no | Needs the password of the emergency account. | `unknown_wrong_and_disabled_look_the_same` |
| `POST /api/v1/auth/totp` | everybody | no | Needs the ticket of a password and a code of the same person. | `a_code_of_another_person_does_not_help` |
| `POST /api/v1/auth/totp/enrol` | everybody | no | Needs the ticket and a code of enrolment, see `enrol-codes`. | `an_administrator_lets_a_person_enrol` |
| `POST /api/v1/auth/machine` | everybody | no | Needs the secret or the certificate of the machine. A machine never has a role. | `machines_sign_in_with_a_secret` |
| `POST /api/v1/auth/machine/jwt` | everybody | no | Needs a signed token of an issuer that this machine trusts, with its audience and claims. A machine never has a role. | `a_machine_signs_in_with_a_signed_token` |
| `POST /api/v1/auth/step-up` | every person | no | For the own session only. | `a_step_up_lasts_for_its_time` |
| `POST /api/v1/auth/logout` | every person | no | For the own session only. | `a_session_ends_with_its_reason` |
| `GET /api/v1/auth/me` | every person | no | Reads the own session only. | `no_route_opens_without_the_right_session` |
| `GET /api/v1/auth/microsoft/start` | everybody | no | Opens nothing. | `an_answer_counts_once_and_in_its_own_browser` |
| `POST /api/v1/auth/microsoft/redeem` | everybody | no | Bound to the browser that asked. | `an_answer_counts_once_and_in_its_own_browser` |
| `POST /api/v1/auth/microsoft/finish` | everybody | no | Needs a token that an accepted key signed. | `wrong_tokens_open_nothing_and_look_the_same` |
| `POST /api/v1/auth/microsoft/link` | everybody | no | Needs the ticket of this browser and the second factor of the directory account. | `the_ticket_of_a_link_is_for_one_browser_and_opens_nothing_alone` |

## Work with secrets, machines and records

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/dashboard` | every person | no | Reads only. | `the_dashboard_counts_and_says_what_it_does_not_know` |
| `GET /api/v1/notices` | every person | no | Reads only; everybody gets the notices of what they may see. | `notices_are_for_those_who_may_see_them` |
| `POST /api/v1/notices/{id}/seen` | owner, administrator, auditor | no | Closes nothing and opens nothing: a note on a notice, recorded. | `a_notice_is_marked_by_those_who_may` |
| `GET /api/v1/secrets` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `POST /api/v1/secrets` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `GET /api/v1/secrets/{id}` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `PUT /api/v1/secrets/{id}` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `DELETE /api/v1/secrets/{id}` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `POST /api/v1/secrets/{id}/restore` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `GET /api/v1/secrets/{id}/versions` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `POST /api/v1/secrets/{id}/versions/{version}/current` | every person | no | Asks `write` on this one secret, then always the fresh code (in the handler, so a wrong role is refused first). Moves AWSCURRENT, so the programs get another value. Asks for If-Match (400 without, 409 on another revision). | `sl2_an_old_version_is_used_again_only_with_a_fresh_code` |
| `POST /api/v1/secrets/{id}/versions/{version}/labels` | every person | no | Asks `write` on this one secret. Own labels only; a critical secret asks for the fresh code. Asks for If-Match (400 without, 409 on another revision). | `sl4_a_wrong_role_changes_no_label` |
| `GET /api/v1/secrets/{id}/rules` | every person | no | Asks `manage` on this one secret. A role gives nothing here. | `ru4_the_rules_are_for_managers_with_a_fresh_code` |
| `PUT /api/v1/secrets/{id}/rules` | every person | yes | Asks `manage` on this one secret. A rule only takes away from the grants. | `ru4_the_rules_are_for_managers_with_a_fresh_code` |
| `DELETE /api/v1/secrets/{id}/rules` | every person | yes | Asks `manage` on this one secret. Removing gives back no more than the grants say. | `ru4_the_rules_are_for_managers_with_a_fresh_code` |
| `POST /api/v1/secrets/{id}/rules/check` | every person | no | Asks `manage` on this one secret, then reads the text. Stores nothing. | `ru4_the_rules_are_for_managers_with_a_fresh_code` |
| `GET /api/v1/secrets/{id}/who` | every person | no | Asks `manage` on this one secret, or the auditor. An administrator without that right learns nothing. | `wh6_who_has_rights_is_told_to_managers_and_the_auditor` |
| `GET /api/v1/secrets/{id}/who/export` | every person | no | The same answer as a file, asked the same way. | `wh6_who_has_rights_is_told_to_managers_and_the_auditor` |
| `GET /api/v1/secrets/{id}/sample` | every person | no | The core asks the grants of the person for the folder. Holds names and the address, never a value. | `only_who_may_see_the_secret_gets_the_code_and_no_value_counts_as_read` |
| `GET /api/v1/secrets/{id}/uses` | every person | no | Asks `manage` on this one secret. Shows its readers, their sign-ins and their reads and refusals here. An application with a right on a folder signs in for its other secrets too: that sign-in shows, their names do not. | `who_manages_a_secret_sees_its_applications_and_no_others` |
| `POST /api/v1/secrets/{id}/versions` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_secret_from_first_to_last_day` |
| `POST /api/v1/secrets/{id}/reveal` | every person | no | The core asks the grants of the person for the folder. A role gives nothing here. | `a_value_after_reason_approval_and_second_factor` |
| `GET /api/v1/folders` | every person | no | Reads only the folders with a grant. | `a_secret_from_first_to_last_day` |
| `GET /api/v1/approvals` | every person | no | The core asks the grants, and never the person who asked. | `nobody_approves_for_themself_through_a_second_account` |
| `POST /api/v1/approvals` | every person | no | The core asks the grants, and never the person who asked. | `nobody_approves_for_themself_through_a_second_account` |
| `POST /api/v1/approvals/{id}/decide` | every person | no | The core asks the grants, and never the person who asked. | `nobody_approves_for_themself_through_a_second_account` |
| `GET /api/v1/changes` | every person | no | The core asks the grants, and never the person who asked. A change is about a secret, never about a role. | `less_protection_needs_a_second_person` |
| `POST /api/v1/changes` | every person | no | The core asks the grants, and never the person who asked. A change is about a secret, never about a role. | `less_protection_needs_a_second_person` |
| `POST /api/v1/changes/{id}/decide` | every person | no | The core asks the grants, and never the person who asked. A change is about a secret, never about a role. | `less_protection_needs_a_second_person` |
| `GET /api/v1/machines` | owner, administrator, auditor | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/machines` | owner, administrator | yes | A machine never has a role, so its key is never the right of an owner. The AWS key of a machine is made here too. | `machines_and_who_may_touch_them` |
| `PUT /api/v1/machines/{id}` | owner, administrator | yes | A machine never has a role, so its key is never the right of an owner. The AWS key of a machine is made here too. | `machines_and_who_may_touch_them` |
| `DELETE /api/v1/machines/{id}` | owner, administrator | yes | A machine never has a role, so its key is never the right of an owner. The AWS key of a machine is made here too. | `machines_and_who_may_touch_them` |
| `POST /api/v1/machines/{id}/credentials` | owner, administrator | yes | A machine never has a role, so its key is never the right of an owner. The AWS key of a machine is made here too. | `machines_and_who_may_touch_them` |
| `POST /api/v1/machines/{id}/secret` | owner, administrator | yes | As for new credentials: a new secret id is a way to become that machine, so the same rights on its folders count. | `the_new_secret_of_a_machine_is_guarded` |
| `GET /api/v1/app/secrets/{*name}` | machine | no | The core asks the grants of the machine. | `an_application_reads_its_secret` |
| `POST /` | AWS key | no | The signature, then the grants of the machine. | `every_operation_is_checked_and_recorded` |
| `GET /api/v1/audit` | owner, auditor | no | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/audit/verify` | owner, auditor | no | Closed. | `no_route_opens_for_a_wrong_role` |
| `GET /api/v1/audit/check` | owner, auditor | no | Reads only: the last check by the vault. | `the_chain_is_checked_once_a_day_and_an_old_check_is_a_warning` |
| `GET /api/v1/separation` | owner, auditor | no | Reads only: who holds what. Nothing is changed. | `rights_that_should_not_be_in_one_hand_are_listed` |
| `POST /api/v1/audit/export` | owner, auditor | no | Closed. | `no_route_opens_for_a_wrong_role` |

## The console of the machine and what happens by itself

These have no route, so nobody reaches them over the network. The console asks for the password of the console at the
machine itself, which no role of the vault gives. The test above checks only that the named tests exist here.

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| Socket of the console: the state | the machine only | no | Reads only. | `the_socket_of_the_console_takes_nothing_strange` |
| Socket of the console: `recover` | the machine only, with the shares | no | Makes the named person the only owner. It takes the shares, and an administrator has none of them by their role. | `only_the_owner_whom_the_shares_name_gets_in` |
| Socket of the console: `reset_owner` | the machine only, with the shares | no | Gives an emergency owner a new password. The name of an administrator is refused. | `the_shares_bring_the_only_owner_back` |
| Console: network, host name, addresses, unblocking | password of the console | no | Can move or cut off the vault. A role stays what it is in the vault. | `login_delay_and_rights` |
| Console: restart, power off, the slot before | password of the console | no | An outage that everybody sees. The shares open the vault again. | `dangerous_actions_ask_twice_and_need_the_password` |
| Console: update | password of the console | no | Only a package with the signature of the maker starts. | `bad_updates_never_start` |
| A second report accepts a key of Microsoft | two people, one of them an owner at that moment | no | Two administrators wait for an owner. | `two_administrators_wait_for_an_owner` |
| The look of every minute at roles that were taken away | the server | no | Only closes. | `a_role_that_is_taken_away` |
| The daily backup | the server | no | The same file as by hand, sealed by the shares. | `the_daily_backup_comes_by_itself_and_only_once` |
| The daily look at the certificate | the server | no | Renews only its own certificate, never an imported one. | `the_daily_look_does_not_undo_an_import` |
| A link that waits ends | the server | no | Only closes. | `a_link_that_waits_can_be_refused_and_ends_by_itself` |
| Records go to syslog | the server | no | Sends to the target that an owner set. | `every_record_arrives_once_and_in_order` |

## Requests for access, and changes of the settings

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/access-requests` | every person | no | The own requests only; a system role reads all. | `a_request_is_checked_and_ends` |
| `POST /api/v1/access-requests` | every person | no | Asks for a folder right for oneself; no system role, and nothing is given. | `a_request_is_checked_and_ends` |
| `POST /api/v1/access-requests/{id}/decide` | owner, administrator | yes | Never the own request or one of a second identity; the right is made by the checks of `POST /api/v1/grants`. | `nobody_gives_a_right_to_themselves` |
| `POST /api/v1/access-requests/{id}/withdraw` | every person | no | The own request only. | `a_request_is_checked_and_ends` |
| `GET /api/v1/settings/access-requests` | every person | no | Says whether a ticket is needed. | `a_request_is_checked_and_ends` |
| `PUT /api/v1/settings/access-requests` | owner | yes | Closed. | `a_request_is_checked_and_ends` |
| `GET /api/v1/config-changes` | owner, administrator, auditor | no | Reads only; no secret is in a record. | `a_change_is_kept_and_put_back` |
| `GET /api/v1/config-changes/waiting` | owner, administrator, auditor | no | Reads only; the body that waits is never shown. | `a_second_person_approves_a_change` |
| `POST /api/v1/config-changes/waiting/{id}/decide` | owner, administrator | yes | Never the own change or one of a second identity; saved by the checks of the setting itself, and only while who asked may still make it. | `a_second_person_approves_a_change` |
| `POST /api/v1/config-changes/{id}/restore` | owner, administrator | yes | Needs the role of the setting itself: what only an owner saves only an owner puts back. | `a_change_is_kept_and_put_back` |
| `GET /api/v1/settings/second-person` | owner, administrator, auditor | no | Says whether changes wait. | `a_second_person_approves_a_change` |
| `PUT /api/v1/settings/second-person` | owner | yes | Closed. | `a_second_person_approves_a_change` |

## Environment check

| Action | Who | Fresh code | Why an administrator is no owner with it | Test |
|---|---|---|---|---|
| `GET /api/v1/readiness` | owner, administrator, auditor | no | Reads only; no secret is in a result. | `only_administrators_run_and_apply` |
| `POST /api/v1/readiness/run` | owner, administrator | no | Contacts only configured addresses that were shown and allowed; changes nothing that is configured. | `a_request_allows_a_configured_target_and_never_adds_one` |
| `GET /api/v1/readiness/runs/{id}` | owner, administrator, auditor | no | Reads only. | `one_run_at_a_time_and_an_unfinished_run_passes_nothing` |
| `POST /api/v1/readiness/apply` | owner, administrator | no | Only fills a draft, with the right of the call that saves it; saves nothing. | `apply_gives_no_right_that_the_setting_does_not_give` |
| `POST /api/v1/readiness/browser` | owner, administrator | no | Keeps what the browser saw of the Microsoft pages; passes no check of the vault itself. | `only_administrators_run_and_apply` |

## Rotation and services

| Action | Who | Fresh code | Why | Test |
|--------|-----|------------|-----|------|
| `GET /api/v1/services` | every person | no | Names and kinds only, to choose one for a secret. | none yet |
| `POST /api/v1/services` | owner, administrator | yes | Needs `reveal` on both logins of the service: a password is sent to the server that is named here. | `rights_and_refusals` |
| `GET /api/v1/services/{id}` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/services/{id}` | owner, administrator | yes | As for a new service. | `rights_and_refusals` |
| `DELETE /api/v1/services/{id}` | owner, administrator | yes | Removes the registration, not a secret. | `rights_and_refusals` |
| `POST /api/v1/services/{id}/probe` | owner, administrator | no | Reads the certificate, sends no password. | `rights_and_refusals` |
| `POST /api/v1/services/{id}/trust` | owner, administrator | yes | Decides which certificate gets a password. | `rights_and_refusals` |
| `GET /api/v1/services/{id}/reports` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `POST /api/v1/services/{id}/check` | owner, administrator | no | Signs in only after trust, changes nothing. | `rights_and_refusals` |
| `POST /api/v1/services/{id}/trial` | owner, administrator | yes | Changes the password of the trial login only. | `rights_and_refusals` |
| `GET /api/v1/rotation/denied` | owner, administrator | no | Reads only. | `no_route_opens_for_a_wrong_role` |
| `PUT /api/v1/rotation/denied` | owner, administrator | yes | Adds names; the fixed names cannot be removed. | `rights_and_refusals` |
| `POST /api/v1/credentials/check` | every person | no | The handler asks for `write` at this name. | none yet |
| `POST /api/v1/secrets/{id}/service` | every person | no | Needs `rotate` on the secret. | `rights_and_refusals` |
| `GET /api/v1/secrets/{id}/rotation` | every person | no | The core asks the grants of the person for the folder. | none yet |
| `PUT /api/v1/secrets/{id}/rotation` | every person | no | Needs `rotate` on the secret. | `rights_and_refusals` |
| `DELETE /api/v1/secrets/{id}/rotation` | every person | no | Needs `rotate` on the secret. | `rights_and_refusals` |
| `POST /api/v1/secrets/{id}/rotate` | every person | no | Needs `rotate` on the secret; `repair` needs an administrator too. | `rights_and_refusals`, `who_may_start_it_again` |
| `GET /api/v1/secrets/{id}/consumers` | every person | no | Needs `rotate` on the secret. | `rights_and_refusals` |
