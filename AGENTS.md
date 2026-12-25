# SR Vault
On-prem secrets vault appliance, one ISO, no internet. Read docs/SPEC.md first: its decisions (D1..D10) are fixed; change them only with an ADR in docs/adr/.
- Rust only for first-party code. No hand-written crypto primitives. No C library for SAML, LDAP or SQL.
- Never log, print or put in an error: secret values, passwords, TOTP codes, shares, tokens. Types that hold them have no Debug output of the content and are zeroized.
- No unwrap/expect/panic on input from outside. Errors to callers are generic; details go to audit or tracing without secrets.
- List the test cases before the code. Attack cases are tests, not comments.
- Tests use throw-away containers and made-up data only. Never run tests against a real server.
- Checks: cargo fmt --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace; UI: cargo check -p sv-ui --target wasm32-unknown-unknown.
- Say in reports what was not checked.
