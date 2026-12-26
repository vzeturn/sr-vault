//! The browser interface for the server program. Tools have fixed versions and checksums, because their output goes into the image.
use crate::docker::Container;
use crate::{Res, root, say};

const TOOLS: &str = "/w/tools";
const KEPT: &str = "/target/downloads";
/// Folder with the built files. The build of the server stops when it has no index.html.
pub const DIST: &str = "/src/crates/sv-ui/dist";
const CONFIG: &str = "crates/sv-ui/Trunk.toml";

/// Address, SHA-256, place of the program in the archive.
const DOWNLOADS: &[(&str, &str, &str)] = &[
    (
        "https://github.com/trunk-rs/trunk/releases/download/v0.22.3/trunk-x86_64-unknown-linux-gnu.tar.gz",
        "755255661b7742c87dcf7f966d71c5b0b36cc45ab937305f3a5d297c46f5e797",
        "trunk",
    ),
    (
        "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.131/wasm-bindgen-0.2.131-x86_64-unknown-linux-musl.tar.gz",
        "98086fb6ceb07d67906c476c7d1ea86fa1a0c6b8ccf5d1023acdaf7088fec862",
        "wasm-bindgen-0.2.131-x86_64-unknown-linux-musl/wasm-bindgen",
    ),
    (
        "https://github.com/WebAssembly/binaryen/releases/download/version_133/binaryen-version_133-x86_64-linux.tar.gz",
        "2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489",
        "binaryen-version_133/bin/wasm-opt",
    ),
];

/// False as long as this source has no interface to build.
pub fn exists() -> bool {
    root().join(CONFIG).is_file()
}

/// `env`: settings of every cargo call.
pub fn build(c: &Container, env: &[(&str, &str)], toolchain: &str) -> Res<()> {
    say("building the browser interface");
    c.run(&["mkdir", "-p", TOOLS, KEPT])?;
    for (url, sha256, program) in DOWNLOADS {
        // Kept between the runs; the checksum is looked at every time.
        let archive = format!("{KEPT}/{sha256}");
        let right = || {
            c.output(&["sha256sum", &archive])
                .is_ok_and(|o| o.split(' ').next() == Some(sha256))
        };
        if !right() {
            let mut a = vec!["curl", "-fsSL", "--retry", "5", "--retry-all-errors"];
            a.extend(["-o", archive.as_str(), url]);
            c.quiet(&[], &a)?;
            if !right() {
                return Err(format!("wrong checksum: {url}").into());
            }
        }
        let strip = format!("--strip-components={}", program.matches('/').count());
        c.run(&["tar", "-xzf", &archive, "-C", TOOLS, &strip, program])?;
    }
    c.quiet(
        &[],
        &[
            "rustup",
            "target",
            "add",
            "wasm32-unknown-unknown",
            "--toolchain",
            toolchain,
        ],
    )?;
    let path = format!("{TOOLS}:{}", c.output(&["printenv", "PATH"])?.trim());
    let env = [env, &[("PATH", path.as_str())]].concat();
    c.run_env(
        &env,
        &[
            "env",
            "-C",
            "/src/crates/sv-ui",
            "trunk",
            "build",
            "--release",
            "--offline",
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// trunk takes a tool from the path only when it has the version that the interface asks for.
    #[test]
    fn the_tools_have_the_versions_of_the_interface() {
        let Ok(t) = std::fs::read_to_string(root().join(CONFIG)) else {
            return;
        };
        let lock = std::fs::read_to_string(root().join("Cargo.lock")).unwrap_or_default();
        assert!(t.contains("wasm_bindgen = \"0.2.131\""));
        assert!(t.contains("wasm_opt = \"version_133\""));
        assert!(lock.contains("name = \"wasm-bindgen\"\nversion = \"0.2.131\""));
        for (url, sha256, _) in DOWNLOADS {
            assert!(url.starts_with("https://"));
            assert_eq!(sha256.len(), 64);
        }
    }
}
