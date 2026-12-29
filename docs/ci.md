# Checks and releases

## Checks (.github/workflows/ci.yml)
They run for every pull request, for main and again on the commit of a release tag. No job gets more than read access to the code, and no pull request gets a secret.

| Job | What it does | By hand |
|---|---|---|
| rust | format, clippy, tests, UI for the browser | see AGENTS.md |
| dependencies | licences, advisories, banned crates (deny.toml) | `cargo deny check` |
| leaks | secrets and internal names in all commits, messages and authors | `cargo run -p sv-ci -- leaks` (needs gitleaks) |
| workflows | actionlint | `actionlint` |
| containers | tests marked `#[ignore = "needs Docker"]` | the commands stand in the workflow |
| all | green when all others are; the one check to demand for main | |

A new container test needs a line in the job `containers`; `cargo test -p sv-ci` fails until it is there.

### The leak search
Run it before a push: what is public once cannot be taken back. The report names place and rule, never the text. There are two lists:
- `.gitleaks.toml`, public: secrets, home folders, mail addresses, tracker codes, other repositories, private network names, key files. A false alarm gets a narrow exception there.
- A private word list with the names of people, machines, customers and projects. It must not be in this repository. It is a text file with one word per line: `SV_LEAK_WORDS=/path/to/words cargo run -p sv-ci -- leaks`. The same text can be stored as the repository secret `LEAK_WORDS`; then it is used on main and for releases. Pull requests do not get it, so run it by hand before a pull request is opened.

## A release (.github/workflows/release.yml)
A signed tag such as `v0.1.0-rc.1` on a commit of main starts it.
1. The tag must be on main, and its X.Y.Z must be the version in Cargo.toml. A suffix such as `-rc.1` makes a pre-release.
2. All checks run on this commit.
3. `cargo xtask iso` builds the ISO, the list of parts and the checksums.
4. `sv-ci boot` installs exactly this ISO in a virtual machine without internet (UEFI, Secure Boot, TPM 2.0), starts it from the disk and waits until `/api/v1/health` answers.
5. Only then: attestations, release notes from .github/release-notes.md, publication. The release is a draft until all files are there. A public release is never changed; a repair is a new version.

A run that stopped half way can be started again with "Re-run failed jobs".

## The signing key
An installed vault accepts only updates signed with the key whose public half is in its image. So the key must exist **before** the first release that anybody is going to keep.

**Without a key** the release still works: the run makes a key for itself and deletes it. The update bundle is left out, and the notes say that a vault from this ISO can never be updated.

**Where the key lives:** an Ed25519 key (PKCS#8, PEM) as the secret `SV_SIGNING_KEY_PEM` of the GitHub environment `release-signing`, and two copies offline. Only the job `build` can read it. The public half is `docs/release-key.der` in this repository. The release stops when one is there without the other or when they do not belong together.

**How the owner makes it**, once, on a trusted computer with OpenSSL 3 (not the LibreSSL of macOS), in a folder outside of any repository:
1. GitHub > Settings > Environments > New environment `release-signing`. Deployment tags: only `v*`. Required reviewers: at least one person.
2. Private half: `umask 077; openssl genpkey -algorithm ed25519 -out signing-key`
3. Public half: `openssl pkey -in signing-key -pubout -outform DER -out release-key.der`
4. Store the private half: `gh secret set SV_SIGNING_KEY_PEM --env release-signing --repo vzeturn/sr-vault < signing-key`
5. Copy `signing-key` to two offline media in two places, then delete it from the computer. GitHub never shows a secret again. Without a copy, losing it means that no installed vault can ever be updated.
6. Bring `release-key.der` as `docs/release-key.der` to main through a pull request.

The remaining risk: whoever can change main and start a release can use the key, and so can a harmful dependency of the build tool while it signs. An offline signature would remove this; it needs a build tool that builds without the key and signs in a second step.

## Settings of the repository
- Ruleset for main: pull request needed, check `all` needed, no force push.
- Ruleset for tags `v*`: only maintainers may make them; nobody may move or delete them.
- Settings > General > Releases: immutable releases on.
- Settings > Actions > General: require actions to be pinned to a full-length commit.
- "Keep my email addresses private" in the account that merges: otherwise each merge commit that GitHub makes shows its address, on the web page and with `gh`.

## Addresses in commits and tags
A commit, a merge commit and an annotated tag name a person and an address, and everybody can read them. Public history is not rewritten, so look before and right after. `NOREPLY` is the `ID+NAME@users.noreply.github.com` address of the account, from Settings > Emails.
1. Merge only through the pull request on GitHub, and only while "Keep my email addresses private" is on in the account that merges: `gh pr merge NUMBER --merge`. GitHub then writes `NOREPLY`. While the setting is off GitHub writes the main address of the account, and it refuses `NOREPLY` in `--author-email` ("Invalid email address"): then the pull request waits.
2. Read the merge commit back at once: `git fetch origin && git log -1 --format='%ae %ce' origin/main`. The first has to be `NOREPLY`, the second `noreply@github.com`, which is GitHub itself.
3. Before a release tag, `git config user.email` has to show `NOREPLY`. After `git tag -a` and before the push: `git for-each-ref --format='%(taggeremail)' refs/tags/vX.YYMM.Z`. A wrong local tag can still be deleted; a pushed one stays.
