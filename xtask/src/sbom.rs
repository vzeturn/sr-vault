//! CycloneDX 1.6 list of everything in the image: Debian packages and Rust crates of the shipped programs.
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
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "operating-system", "bom-ref": "sr-vault", "name": "sr-vault", "version": version}},
        "components": list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components() {
        let b = cyclonedx(
            "1.0.0",
            "bash\t5.2+x\tamd64\nbash\t5.2+x\tamd64\n",
            "serde v1.0.1|MIT/Apache-2.0\nserde v1.0.1|MIT/Apache-2.0 (*)\nown v0.1.0 (/src/own)|\n",
        );
        let c = b["components"].as_array().unwrap_or(&vec![]).clone();
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0]["purl"],
            "pkg:deb/debian/bash@5.2%2Bx?arch=amd64&distro=trixie"
        );
        assert_eq!(c[1]["licenses"][0]["expression"], "MIT OR Apache-2.0");
    }
}
