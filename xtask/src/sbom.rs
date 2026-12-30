//! CycloneDX 1.6 list of everything in the image: Debian packages and Rust crates of the shipped programs.
use aws_lc_rs::digest::{SHA256, digest};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// `debian`: lines "name<TAB>version<TAB>arch". `crates`: lines of cargo tree with the format "{p}|{l}".
pub fn cyclonedx(version: &str, debian: &str, crates: &str) -> Value {
    let mut list: Vec<Value> = Vec::new();
    let debs: BTreeSet<&str> = debian.lines().filter(|l| !l.is_empty()).collect();
    for l in debs {
        let mut f = l.split('\t');
        if let (Some(n), Some(v), Some(a)) = (f.next(), f.next(), f.next()) {
            let purl = format!(
                "pkg:deb/debian/{n}@{}?arch={a}&distro=trixie",
                v.replace('+', "%2B").replace(':', "%3A")
            );
            list.push(
                json!({"type": "library", "bom-ref": purl, "name": n, "version": v, "purl": purl}),
            );
        }
    }
    let rust: BTreeSet<&str> = crates
        .lines()
        .map(|l| l.trim_end_matches(" (*)").trim())
        .filter(|l| !l.is_empty())
        .collect();
    for l in rust {
        let (package, license) = l.split_once('|').unwrap_or((l, ""));
        let mut f = package.split(' ');
        let (Some(n), Some(v)) = (f.next(), f.next().and_then(|v| v.strip_prefix('v'))) else {
            continue;
        };
        // A path after the version: one of our own crates.
        if package.contains(" (/") {
            continue;
        }
        let purl = format!("pkg:cargo/{n}@{v}");
        let mut c =
            json!({"type": "library", "bom-ref": purl, "name": n, "version": v, "purl": purl});
        if !license.is_empty() {
            c["licenses"] = json!([{"expression": license.replace('/', " OR ")}]);
        }
        list.push(c);
    }
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "operating-system", "bom-ref": "sr-vault", "name": "sr-vault", "version": version}},
        "components": list,
    });
    // GitHub attests a list only when it has a serial number. It comes from the content, so the same parts give the same file.
    let serial = serial(bom.to_string().as_bytes());
    bom["serialNumber"] = json!(serial);
    bom
}

/// A UUID of version 8 (own content, RFC 9562) from the SHA-256 of the list.
fn serial(content: &[u8]) -> String {
    let mut hex: Vec<char> = digest(&SHA256, content)
        .as_ref()
        .iter()
        .take(16)
        .flat_map(|b| format!("{b:02x}").chars().collect::<Vec<_>>())
        .collect();
    hex[12] = '8';
    hex[16] = 'a';
    let s: String = hex.into_iter().collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}
