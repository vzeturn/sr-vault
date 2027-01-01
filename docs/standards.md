# Standards: what the vault does, what it does not

This table compares the vault with the technical parts of NIST SP 800-63B, 800-57, 800-131A, 800-53, FIPS 140-3, OWASP ASVS and ISO/IEC 27001 Annex A. We wrote it ourselves. It is no certificate and no audit: whether an organisation fulfils a standard is decided by its auditor, and most of ISO/IEC 27001 and of SP 800-53 is about the organisation and not about a product.

| Word | Meaning |
|---|---|
| met | the vault does it and the proof named in the line was run |
| partly | a part is missing; the line says which |
| not met | the vault does not do it |
| customer | the organisation that runs the vault has to do it |
| outside | only an accredited laboratory or body can say it |

Proof: a name in `code` is a test. A test with † was taken out of the repository on 30 December 2026 to shorten the checks (tag `before-test-cut-20261230`); those of the crates sv-auth and sv-core were put back beside the code of 1 January 2027 and run once; those of the crate sv-server have not run again since they were taken out. All others run for every change that touches their part. "VM" is the installed machine, "read" means that only the code or the setting was read.

## What only others can do
| What | Who |
|---|---|
| FIPS 140-3 validation of the cryptographic module in this environment | laboratory of the NVLAP list and the CMVP; today **not** the case, see [fips.md](fips.md) |
| ISO/IEC 27001 certificate | accredited certification body, for the organisation, not for the product |
| SOX 404 opinion | the external auditor, for the company |
| SP 800-53 authorisation | the authorising official of the agency |
| ASVS verification at level 3 | a tester who did not build the product; has not happened |
| Penetration test by somebody outside | has not happened |

## NIST SP 800-63B-4 (sign-in)
| Point | Vault | State | Proof |
|---|---|---|---|
| Length of passwords | local accounts: at least 14 characters, always with a second factor (8 are asked for then), up to 1,024 bytes, no rules on kinds of characters, no forced change | met | read: `sv-auth/src/local.rs` |
| Passwords that are common, expected or stolen | refused: the user name inside, and a password of which little is left without common words, rows of keys and repeated parts. No list of stolen passwords: the vault has no internet, and such lists hardly hold any of 14 characters | met by a rule in place of a list | `attack_common_words_rows_and_repeats_are_easy` |
| Storage | Argon2id, 64 MiB, 3 passes, own 128-bit salt | met | read; Argon2id is no algorithm of NIST, which matters for FIPS |
| At most 100 wrong tries in a row for an account | codes: blocked after 50. Passwords: waiting time that doubles for each account and address, no lock, because a stranger could lock the owner out with it | partly, on purpose | `guessing_is_slowed_down_and_counted` † |
| One-time codes | TOTP, each code works once, one time step of tolerance | met (AAL2) | `a_code_works_once_and_never_an_older_one` †, `rfc_6238_vectors` † |
| An option that withstands phishing | the vault has no passkey. Through Microsoft or SAML the provider can ask for one; the vault can demand the proof of a second factor but does not tell a passkey from a code | not met by the vault itself | read |
| AAL3 | needs a key in hardware | not met | |
| New sign-in after time and idleness | 8 hours and 15 minutes (24 hours and 1 hour are allowed for AAL2) | met | `a_session_ends_with_its_reason` † |
| Session secret | 256 random bits, `__Host-` cookie, Secure, HttpOnly, SameSite; token against forged requests | met | `every_answer_has_the_safety_headers_and_its_own_id` †, `an_enrolment_from_a_session_needs_the_token_of_the_page` † |
| Recovery of an account | code of an administrator (owner for an owner), 24 hours, once; the last owner through the key shares on the console | met | `enrol_code_is_bound_to_the_person_and_works_once` †, `after_the_setup_only_the_console_opens_the_way` † |
| Message to the person when a factor changes | recorded in the audit chain, no message to the person | partly | read |

## NIST SP 800-57 part 1 (keys)
| Point | Vault | State | Proof |
|---|---|---|---|
| One key, one purpose | sub-keys by HKDF with a label each: values, metadata, audit, session, backup, state | met | `a_box_opens_only_in_its_place` † |
| Strength | 256 bit for stored data | met | read |
| Wrapping | own data key for each version, wrapped by the key above it, bound to table, record and version | met | `swapped_versions_are_refused` †, `every_edited_part_of_a_value_row_is_refused` † |
| Split knowledge for the root key | Shamir 3 of 5 (can be set), new shares count only after they were given back | met | `any_three_of_five_open_and_init_is_once` †, `nothing_is_stored_before_the_shares_are_confirmed` † |
| Change of the root key | by an owner, can be stopped and goes on after a power cut | met | `stopped_after_every_step_and_resumed` †, `power_loss_during_rotation` † |
| A time after which a key must change | no schedule and no reminder for the root key | not met | read |
| Destruction | memory is overwritten when the vault is sealed and when a value is dropped; no swap, no core dump | met | `sealing_takes_everything_away` †, unit file read |
| Keys in a hardware module | the root key can be bound to the TPM of the machine for the start; no HSM | partly | VM with a virtual TPM; no physical TPM was tried |

## NIST SP 800-131A (algorithms and lengths)
| Use | Algorithm | State |
|---|---|---|
| Stored data, backup | AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256 | acceptable |
| Checkpoints, updates, releases | Ed25519 (FIPS 186-5) | acceptable |
| TLS | 1.3, and 1.2 with ECDHE and AEAD only; X25519MLKEM768 first | acceptable; plain X25519, which a client may choose, is not a curve of SP 800-56A |
| Codes of the app | HMAC-SHA-1 in TOTP (RFC 6238), as the apps know it | allowed in HMAC; NIST ends SHA-1 after 2030: **to be changed until then** |
| Password hash | Argon2id | not on the list of NIST |
| Rotation of MySQL and MariaDB | `mysql_native_password` uses SHA-1 in the server; the vault speaks it only inside TLS | the customer should choose `caching_sha2_password` |
| Signed answers | SAML and tokens: only the algorithms on a fixed list; "none" and a change of the kind of key are refused | acceptable: `o5_only_rs256_counts` †, `the_key_fixes_the_algorithm`, `s9_signature_wrapping` † |

## FIPS 140-3
Not met. The vault uses AWS-LC in its ordinary build, which is not a validated module. Algorithm by algorithm and what it would take: [fips.md](fips.md).

## NIST SP 800-53 rev. 5
### Access (AC)
| Control | Vault | State | Proof |
|---|---|---|---|
| AC-2 accounts | accounts, groups and machines; review of all rights at intervals with a signed result | partly: no account is switched off by itself when nobody uses it | `reviews` tests, rows AR in [tests/rights.md](tests/rights.md) |
| AC-3 enforcement | nothing is allowed without a grant; people and machines have different doors | met | `rights_equal_the_model` †, `people_and_machines_have_different_doors` †, 716 calls of 5 roles over the API on 0.2701.8: nobody got in with a wrong role |
| AC-4 flow | outgoing only to named servers, closed by the firewall of the machine | met | `only_the_named_servers_are_let_through`, VM |
| AC-5 separation of duties | an administrator cannot read a value; nobody approves their own request; critical actions need a second person | partly: no list yet of people who hold two duties that do not go together | `roles_alone_cannot_reveal` †, `an_owner_with_reveal_cannot_approve_themself` † |
| AC-6 least privilege | rights down to one secret; end date on a grant; fresh second factor for strong actions | met | `a_right_on_one_secret_opens_none_below_its_name`, `an_expired_grant_ends_at_once` †, `a_critical_secret_comes_back_only_with_a_fresh_second_factor` † |
| AC-7 wrong sign-ins | see SP 800-63B | partly, on purpose | |
| AC-8 notice before the sign-in | no text of the organisation on the sign-in page | not met | read |
| AC-10, AC-12 sessions | 15 minutes idle, 8 hours in all, ended when a right, a factor or an account changes | met | `a_role_that_is_taken_away` †, `a_link_that_is_removed` † |
| AC-17 remote access | no SSH, no remote shell; only HTTPS | met | VM: nothing answers on ports 22, 80, 111 and 5355 |

### Audit (AU)
| Control | Vault | State | Proof |
|---|---|---|---|
| AU-2, 3, 12 what is recorded | every read, change, sign-in and refusal with person, address, time, result | met | `values_never_reach_the_audit_chain` †, `every_shown_field_is_in_the_record` †, `the_table_is_sound` |
| AU-4, 5 room and failure | without a record no value; reserve on the disk | met | `no_audit_record_no_value` †, `full_from_every_write_on` † |
| AU-6 reading | search and filter, copy to a log server by TLS syslog | partly: no rules that find unusual use | `query_filters_and_pages` †, VM |
| AU-8 time | NTP, a wrong clock is told | met | `digits_of_a_factor_in_use_never_tell_the_time` †, VM |
| AU-9 protection | chained HMAC, signed checkpoints, nobody has a right to change it | met; whoever puts back an older copy of the whole file is found only by comparing with the log server | `an_edited_record_is_found` †, `a_cut_tail_is_found` †, `a_rolled_back_tail_is_found_by_the_outside_copy` † |
| AU-10 who did it | record names person and way of sign-in; people's entries are not signed by themselves | partly | read |
| AU-11 how long | nothing is removed; export in parts up to 256 MiB, not signed | partly: no time of keeping that can be set, no copy on media that cannot be written again | read |

### Sign-in (IA)
| Control | Vault | State | Proof |
|---|---|---|---|
| IA-2 people, (1)(2) second factor | always for local and directory accounts; for the provider when the owner asks for it | met when that rule is on (it is off at first) | `sign_in_rules` tests |
| IA-2(8) replay | each code, ticket and token works once | met | `tickets_and_codes_work_once` †, `o9_a_token_works_once_and_for_its_request` † |
| IA-3, 9 machines | certificate, signed token of GitHub, GitLab or Kubernetes, or a secret with an end | met | `machines_sign_in_with_a_certificate_on_their_own_port` †, `each_kind_of_key_signs_in` |
| IA-5 care of passwords | rotation by itself for SQL Server, PostgreSQL and Active Directory | partly: MySQL, MariaDB and Linux accounts not yet | [rotation.md](rotation.md) |
| IA-6, 11 | codes are hidden; fresh sign-in for strong actions | met | `a_step_up_lasts_for_its_time` † |
| IA-8, 12 proof who somebody is | | customer | |

### System and lines (SC)
| Control | Vault | State | Proof |
|---|---|---|---|
| SC-5 overload | separate queues, limits for each address, a reserve for known applications | met inside the machine; a full line must be stopped at the switch | `an_application_keeps_its_secret_during_a_flood` †, `http2_rapid_reset_ends_the_connection_and_bars_the_address` † |
| SC-7 border | firewall closed in both directions except for named servers | met | VM |
| SC-8 on the way | TLS only, HSTS | met | `tls` tests |
| SC-12, 13 keys and algorithms | see 800-57 and FIPS | partly: not validated | |
| SC-17 certificates | own CA, import, or ACME with renewal | met | `an_order_runs_once_and_what_changed_meanwhile_wins`, VM |
| SC-23 sessions | see 800-63B | met | |
| SC-24 safe state after a failure | keys are wiped, nothing is answered | met | `a_disk_failure_during_unseal_leaves_it_sealed` † |
| SC-28 at rest | each value encrypted, in an encrypted partition | met | `nothing_readable_in_the_file` |
| SC-39 processes | the server runs without rights behind systemd limits, a small helper alone is root | met | unit files read, `socket_input` † |

### Integrity (SI)
| Control | Vault | State | Proof |
|---|---|---|---|
| SI-2 repair | signed updates in the other slot, back by itself when the start fails | met for the product; to install them is the customer's | VM: a bad update goes back |
| SI-3 harmful code | read-only system, no upload that is run | met by construction; no scanner | read |
| SI-4 watching | messages about wrong codes, lost links, full disk | partly: see AU-6 | `ten_wrong_codes_in_a_row_are_told` † |
| SI-7 integrity of programs | Secure Boot, measured start, signed checksums and list of parts for every release | met | VM, release run |
| SI-10 input | limits on every body, fixed types | met | `body_rules` †, `junk_while_sealed_does_not_push_real_events_out` † |
| SI-11 error texts | general words to the caller, number of the request for the log | met | `unknown_wrong_and_disabled_look_the_same` † |

### Going on after a fault (CP)
| Control | Vault | State | Proof |
|---|---|---|---|
| CP-2, 3 plan and training | | customer | manual in [manual/](manual/) |
| CP-4 test of the plan | restore by hand on a new machine | partly: no planned trial of a restore yet | `restore_into_an_empty_directory` |
| CP-6, 7 other place | backup by download; no copy to another machine by itself and no second vault that takes over | partly: one machine only | |
| CP-9 backup | encrypted, by schedule, opened only by the shares | met | `wrong_shares_leave_no_file` †, `damaged_backups_leave_no_file` † |
| CP-10 return | after a power cut everything that was answered is there | met | `power_loss_at_every_sync` † |

## OWASP ASVS 5.0, level 3
Compared chapter by chapter, not each of the single requirements. Nobody outside has checked it.

| Chapter | State | What is missing or how |
|---|---|---|
| V1 encoding, V2 input and logic | met | typed values, no SQL in the vault; in rotation names and passwords cannot leave their quotes: `attack_a_value_cannot_leave_its_quotes` |
| V3 browser | met | policy without inline scripts, own origin only |
| V4 API | met | one table of all routes with role, limit and record: `the_table_is_sound` |
| V5 files | met | logo, certificate, update, backup: limits and fixed kinds |
| V6 sign-in | partly | no passkey |
| V7 sessions | not checked point by point | see SP 800-63B |
| V8 rights | met | `the_table_of_rights_is_whole` |
| V9 tokens, V10 OAuth and OIDC | met | `o7_a_token_for_somebody_else_is_refused` †, `o8_the_times_must_fit` †; real tokens of GitHub and Kubernetes |
| V11 cryptography | partly | no written list of keys with their times; not validated |
| V12 lines | met | see SC-8 |
| V13 settings | met | limits of the unit files; no default password |
| V14 protection of data | met | values are shown on demand, no secret is kept in the browser, `no-store` on every answer |
| V15 building | met | fixed versions, `cargo deny` for every change, list of parts |
| V16 records and errors | met | see AU, SI-11 |
| V17 WebRTC | not used | |

## ISO/IEC 27001:2022, Annex A
Themes 5 (organisation), 6 (people) and 7 (buildings) are the **customer's**. The vault only helps with these:

| Control | How the vault helps | State |
|---|---|---|
| 5.3, 5.15, 5.18 duties, access, rights | roles, grants with an end, review of rights | partly, see AC-2 and AC-5 |
| 5.16, 5.17 identities, sign-in data | directory, provider, second factor, rotation | partly, see 800-63B |
| 5.28, 5.33 evidence, records | audit chain, export | partly, see AU-11 |
| 5.30 readiness to go on | backup and restore | partly, see CP |
| 8.2, 8.3, 8.5 strong rights, access, sign-in | see AC, IA | met, with the exceptions there |
| 8.6 capacity | disk and load are shown, reserve on the disk | met |
| 8.7 harmful code | see SI-3 | met by construction |
| 8.8 weaknesses | libraries are checked for every change and every night | met for the product; updates are the customer's |
| 8.9 settings | changes are recorded with before and after for the sign-in rules only | partly |
| 8.10, 8.11, 8.12 deletion, masking, leaking | window for deletion, values hidden, outgoing closed | met |
| 8.13, 8.14 backup, second machine | backup yes, second machine no | partly |
| 8.15, 8.16, 8.17 records, watching, time | see AU, SI-4 | partly |
| 8.20 to 8.23 network | see SC-7 | met |
| 8.24 cryptography | see 800-57, FIPS | partly |
| 8.25 to 8.34 development | pull requests only, checks that cannot be passed by, signed releases, tests with made-up data | partly: one person can write and merge; an independent reader looks only at parts that touch keys and rights |
