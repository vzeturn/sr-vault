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

    /// What actions/attest looks at before it takes a list: bomFormat, specVersion and serialNumber.
    #[test]
    fn github_can_attest_the_list() {
        let of = |version, debian| cyclonedx(version, debian, "serde v1.0.1|MIT\n");
        let b = of("1.0.0", "bash\t5.2\tamd64\n");
        assert_eq!(b["bomFormat"], "CycloneDX");
        assert_eq!(b["specVersion"], "1.6");
        let serial = b["serialNumber"].as_str().unwrap_or("");
        let parts: Vec<&str> = serial
            .strip_prefix("urn:uuid:")
            .unwrap_or("")
            .split('-')
            .collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(
            parts
                .concat()
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        );
        assert!(parts[2].starts_with('8') && parts[3].starts_with('a'));
        assert_eq!(b, of("1.0.0", "bash\t5.2\tamd64\n"), "the same every time");
        for other in [
            of("1.0.1", "bash\t5.2\tamd64\n"),
            of("1.0.0", "bash\t5.3\tamd64\n"),
        ] {
            assert_ne!(b["serialNumber"], other["serialNumber"]);
        }
    }
}
