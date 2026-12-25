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

The mock takes its situation from the address: `?mock=setup`, `sealed`, `signin`, `empty`, `error`, `noperm`, `offline`.
The `mock` feature does not compile in a release build.

## CSP

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self';
connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'
```

## Look

All colours, sizes and font names are in `styles/tokens.css`; `tests/look.rs` computes the contrast of every pair in use.
A brand pack from the server (`GET /api/v1/brand` and files below `/brand/`) replaces the name, three base colours, logos and
fonts. `src/brand.rs` derives the other tones and moves them until they are readable.

Bundled fonts: Inter, Barlow and JetBrains Mono, SIL Open Font License 1.1, texts in `fonts/OFL-*.txt`.
