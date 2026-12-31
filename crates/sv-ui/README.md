# sv-ui

Browser UI of SR Vault: Rust and Leptos, compiled to WebAssembly. The only JavaScript is the loader that wasm-bindgen writes.

## Build

```
cargo install trunk --version 0.22.3 --locked
rustup target add wasm32-unknown-unknown
cd crates/sv-ui
RUSTFLAGS="--remap-path-prefix=$HOME=/build" trunk build --release    # static files in dist/, for the server to embed
trunk build --features mock --dist dist-mock       # with a made-up API in memory, development only
```

The `RUSTFLAGS` keep the paths of the build machine out of the file that every browser loads.
On its first run trunk downloads the matching `wasm-bindgen` and `wasm-opt`; without internet put both on the PATH.
After the build, `sv-ui-dist` moves the start script out of `index.html` and stops the build if a file breaks the CSP.

The mock takes its situation from the address: `?mock=setup`, `sealed`, `signin`, `empty`, `error`, `noperm`, `offline`,
`confirm`, `damaged`, `compared`; for the certificate `acmeon` and `acmefail`; for the sign-in `auto` (Microsoft at once), `autosaml`, `onlysso`, `mslink` (first sign-in,
asks for the directory password), `mskey` (the vault does not know the key yet); for the settings page of Microsoft `msoff` (not switched on), `mstested` (the test has
passed), `msfail` (the test fails), `msnoway` (no emergency account works). Code `000000` is wrong; `111111` makes it ask
for the next code too.
The `mock` feature does not compile in a release build.

Parts of the vault that a release does not have yet are listed in `src/parts.rs`. The mock shows all of them;
`?parts=release` shows the pages as the release has them.
`src/calls.rs` lists every call of the pages; the page refuses a call that is not in it, and `tests/calls.rs`
compares the list with the routes of the server.

## CSP

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self';
connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'
```

Only the answer to `/signin/microsoft` has `connect-src 'self' https://login.microsoftonline.com`: there the browser changes the
code for the ID token and reads the public keys, because the vault itself has no way out. That page does this and nothing else.

Pages with a path of their own (`/signin`, `/signin/microsoft`) get the same `index.html`.

## Tests

```
cargo test -p sv-ui                          # texts, contrast, logic
cargo test -p sv-ui --features mock          # and the mock API
```

A change of a page is looked at by hand in Chrome and in Firefox, light and dark, in Vietnamese and English, on the mock build
(`trunk build --features mock`). Which screens: [docs/ci.md](../../docs/ci.md).

## Look

All colours, sizes and font names are in `styles/tokens.css`.
A brand pack from the server (`GET /api/v1/brand` and files below `/brand/`) replaces the name, three base colours, logos and
fonts. `src/brand.rs` derives the other tones and moves them until they are readable.

Bundled fonts: Inter, Barlow and JetBrains Mono, SIL Open Font License 1.1, texts in `fonts/OFL-*.txt`.
