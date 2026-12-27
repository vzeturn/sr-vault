# ADR 0002: Test drivers in the language of the sample

Status: accepted. An exception to "Rust only for first-party code", for one folder.

## Why
"Use in code" shows programs in ten languages (docs/services.md section 3), each run in a container before a release. A sample is a piece of a program: something in the same language must call it and show what came out. Without that, nobody knows whether it compiles, checks the certificate or survives a rotation.

## Decision
`crates/sv-samples/harness/**` may hold source files in the languages of the samples. Conditions:
1. Only test drivers. They are never shipped: not in the ISO, not in any release artefact. A test proves that nothing outside the tests of sv-samples names the folder, and CI proves that the package of the crate does not hold it.
2. As few and short as possible: one driver for each language, for all types of secret. It calls the sample and prints the result, and decides nothing.
3. Orchestration, the test server, the databases and all checks are Rust: `crates/sv-samples/examples/harness`.
4. The samples stay text in the Rust crate. The harness runs them as the UI shows them, without a change.
5. Images and packages have fixed versions, images also a digest.
