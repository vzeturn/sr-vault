# The pages of a secret: rules for machines (C) and who has rights (D)

Core: `crates/sv-core/tests/it/who.rs`. Server: `crates/sv-server/tests/it/secret_rules.rs`. Console logic: `crates/sv-ui/tests/secret_rules.rs`.

## D. Who has rights

| Case | What holds |
| --- | --- |
| WH1 | For every kind of holder (person, machine, SAML group, LDAP group), folder (all, parent, this secret, another), role, group and end date (past, now, later), the rights of a row equal `Vault::capabilities` of that account, and no account with rights is missing |
| WH2 | Each row lists the grants that give it something, with their folder and end date; an ended grant is not listed |
| WH3 | A rule for machines: a row says which operations it takes away, always or under conditions; "always" means that the read is refused, no mention means that it works; people lose nothing |
| WH4 | Manager and auditor get the answer; another right gives "denied" and a record; no right at all gives "not found"; an unknown id gives "not found" |
| WH5 | An account whose groups are unknown is marked; a machine that is switched off is marked |
| WH6 | (server) Every wrong role; the CSV has the same rows and a cell cannot start a formula |

## C. Rules for machines

| Case | What holds |
| --- | --- |
| RU1 | `NotPrincipal` in a Deny keeps every machine that is not named; a renamed machine stays named; a new machine under the old name is kept out; with Allow, with `*` or beside `Principal` it is refused |
| RU2 | The statements of an accepted text are told as data: who, which operations, which conditions |
| RU3 | A refused text names the reason and the place (statement, or line and column); over 20480 characters, deep JSON, unknown keys, a key written twice |
| RU4 | (server) Read, check, save, remove; manage and a fresh second factor to save and remove; a wrong role learns nothing, also no machine names |
| RU5 | (server) Saved twice: same text, two records. Removing where none is: the same answer |
| RU6 | (server) An unknown machine, a resource of another secret and a deleted secret are refused, nothing is stored |
| RU7 | (console) The forms build texts that the core accepts: only these machines, only from these networks, only this label, not by tag; each is added to the statements that are there; a text that cannot be read is not overwritten |
| RU8 | (server) Two screens read, one saves: the save and the removal of the other get 409 and change nothing; a change that names no revision, or not a number, is refused |
