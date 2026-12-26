//! Embeds the built UI. The folder is SV_UI_DIST or, without it, crates/sv-ui/dist. When it is missing a small
//! placeholder page is embedded, so the server can be built and tested alone.
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

const PLACEHOLDER: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>SR Vault</title></head>\n\
<body><h1>SR Vault</h1><p>The server runs. This build holds no browser interface.</p></body>\n</html>\n";

fn files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed=SV_UI_DIST");
    let here = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_default());
    let chosen = env::var_os("SV_UI_DIST").map(PathBuf::from);
    let must_exist = chosen.is_some();
    let dist = chosen.unwrap_or_else(|| here.join("../sv-ui/dist"));
    println!("cargo:rerun-if-changed={}", dist.display());

    let mut found = Vec::new();
    if dist.join("index.html").is_file() {
        files(&dist, &mut found)?;
        found.sort();
    } else if must_exist {
        return Err(io::Error::other("SV_UI_DIST has no index.html"));
    } else {
        println!("cargo:warning=no built UI found, a placeholder page is embedded");
        let page = out.join("index.html");
        fs::write(&page, PLACEHOLDER)?;
        found.push(page);
    }
    let base = if found.len() == 1 && found[0].starts_with(&out) {
        &out
    } else {
        &dist
    };
    let mut code = String::from("pub const FILES: &[(&str, &[u8])] = &[\n");
    for path in &found {
        let name = path.strip_prefix(base).map_err(io::Error::other)?;
        let name = name.to_string_lossy().replace('\\', "/");
        let _ = writeln!(
            code,
            "    ({:?}, include_bytes!({:?})),",
            format!("/{name}"),
            fs::canonicalize(path)?
        );
        println!("cargo:rerun-if-changed={}", path.display());
    }
    code.push_str("];\n");
    fs::write(out.join("ui_files.rs"), code)
}
