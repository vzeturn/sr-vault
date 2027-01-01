# Checks and releases

## Checks (.github/workflows/ci.yml)
They run for every pull request, for main, again on the commit of a release tag, and every night at 17:00 UTC. No job gets more than read access to the code, and no pull request gets a secret.

| Job | What it does | By hand |
|---|---|---|
| rust | format, clippy, tests, UI for the browser, for the part that the change touches | `cargo run -p sv-ci -- check origin/main` |
| dependencies | licences, advisories, banned crates (deny.toml) | `cargo deny check` |
| leaks | secrets and internal names in all commits, messages and authors | `cargo run -p sv-ci -- leaks` (needs gitleaks) |
| workflows | actionlint | `actionlint` |
| containers | tests marked `#[ignore = "needs Docker"]` | the commands stand in the workflow |
| all | green when all others are; the one check to demand for main | |

`real-tokens.yml` is started by hand before a release that touches the sign-in of machines without a password: a job of GitHub and a pod of a real Kubernetes sign in with their own tokens.

### The part that a change touches
`sv-ci check <commit>` compares with the commit: main for a pull request, the last published release for main and for a tag, because that one had green checks. Files that are not committed yet count too. It takes the crates with a changed file, the crates that build on them, the crates whose sources read a changed file or folder, and `sv-samples`, whose tests search the whole repository for drivers. A shared file (libraries, toolchain, this workflow, the selection itself), an unknown file or an unknown commit means the whole workspace. A new version number alone does not. The night run always takes everything and holds up no merge and no release.

Pictures are taken by hand. A change of a shared part of the interface (frame, tokens, layout) needs these eight screens: sign-in, dashboard, secrets, one secret, machines, audit, settings, first setup. Any other change needs only its own screens.

A new container test needs a line in the job `containers`; `cargo test -p sv-ci` fails until it is there.

### The leak search
Run it before a push: what is public once cannot be taken back. The report names place and rule, never the text. There are two lists:
- `.gitleaks.toml`, public: secrets, home folders, mail addresses, tracker codes, other repositories, private network names, key files. A false alarm gets a narrow exception there.
- A private word list with the names of people, machines, customers and projects. It must not be in this repository. It is a text file with one word per line: `SV_LEAK_WORDS=/path/to/words cargo run -p sv-ci -- leaks`. The same text can be stored as the repository secret `LEAK_WORDS`; then it is used on main and for releases. Pull requests do not get it, so run it by hand before a pull request is opened.

## A release (.github/workflows/release.yml)
An annotated tag such as `v0.1.0-rc.1` on a commit of main starts it. The tags are not signed so far; what proves a release are its signed checksums and the attestations.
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
On since 1 January 2027:
- Ruleset `main`: no force push, no deletion, check `all` needed, no exception for anybody. The check needs a pull request to run on, so in practice every change comes through one.

Not on yet, wanted:
- Ruleset for tags `v*`: only maintainers may make them; nobody may move or delete them. The job `publish` stops when the tag was moved during the run; a tag moved later is not noticed.
- Settings > General > Releases: immutable releases.
- Settings > Actions > General: require actions to be pinned to a full-length commit.

In the account, by hand:
- "Keep my email addresses private" in the account that merges: otherwise each merge commit made on the web page shows its address.
