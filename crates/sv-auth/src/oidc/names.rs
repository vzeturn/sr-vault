//! Compares the name at Microsoft with the names in the directory before a link is made. A name proves
//! nobody: names are given again and can be changed. A difference only stops the wrong account from being
//! linked by mistake, or by somebody who got hold of the sign-in of another person.
use super::config_error;
use crate::error::AuthError;
use crate::principal::login_of;

const MAX_PAIRS: usize = 100;

/// Two endings of names that mean the same people, such as "corp.example" in the directory and
/// "example.com" at Microsoft. The order does not matter.
pub(super) struct Suffixes(Vec<[String; 2]>);

/// A DNS name in lower case, as it stands behind the "@".
fn domain(text: &str) -> Option<String> {
    let text = login_of(text.trim())?;
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (text.len() <= 253 && text.split('.').all(label)).then_some(text)
}

/// Both halves of "ann@example.com" in lower case. Plain ASCII only: other scripts have letters that look
/// like, or fold to, those of somebody else.
fn halves(name: &str) -> Option<(String, String)> {
    let name = login_of(name)?;
    let (own, suffix) = name.split_once('@')?;
    (!own.is_empty() && !suffix.contains('@'))
        .then(|| domain(suffix))
        .flatten()
        .map(|suffix| (own.to_owned(), suffix))
}

impl Suffixes {
    pub(super) fn new(pairs: &[[String; 2]]) -> Result<Self, AuthError> {
        if pairs.len() > MAX_PAIRS {
            return Err(config_error("too many pairs of suffixes"));
        }
        let read = pairs.iter().map(|[a, b]| Some([domain(a)?, domain(b)?]));
        read.collect::<Option<Vec<_>>>()
            .map(Self)
            .ok_or_else(|| config_error("a suffix must be a domain, such as example.com"))
    }

    /// The part before the "@" must be the same, and the part behind it the same or a pair of the settings.
    /// Pairs do not chain: a = b and b = c do not make a = c.
    pub(super) fn same_name(&self, a: &str, b: &str) -> bool {
        let (Some((own_a, a)), Some((own_b, b))) = (halves(a), halves(b)) else {
            return false;
        };
        let pair = |[x, y]: &[String; 2]| (*x == a && *y == b) || (*x == b && *y == a);
        own_a == own_b && (a == b || self.0.iter().any(pair))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn pairs(all: &[[&str; 2]]) -> Result<Suffixes, AuthError> {
        let all: Vec<_> = all.iter().map(|p| p.map(str::to_owned)).collect();
        Suffixes::new(&all)
    }

    /// P18.
    #[test]
    fn names_are_the_same_only_letter_by_letter() {
        let s = pairs(&[
            ["Corp.Example", "example.com"],
            ["example.com", "other.test"],
        ])
        .unwrap();
        for (a, b, want) in [
            ("ann@example.com", "ann@example.com", true),
            ("Ann@Example.COM", "ann@example.com", true),
            ("ann@corp.example", "ann@example.com", true),
            ("ann@corp.example", "bob@example.com", false),
            ("ann@corp.example", "ann@other.test", false),
            ("ann@a.corp.example", "ann@example.com", false),
            ("ann@acorp.example", "ann@example.com", false),
            ("ann@example.com.", "ann@example.com", false),
            ("ann@example.com ", "ann@example.com", false),
            ("ann.b@example.com", "annb@example.com", false),
            ("ann+x@example.com", "ann@example.com", false),
            ("ann", "ann", false),
            ("@example.com", "@example.com", false),
            ("ann@", "ann@", false),
            ("ann@x@example.com", "ann@x@example.com", false),
            ("ann@example.com@", "ann@example.com@", false),
            ("example.com\\ann", "ann@example.com", false),
            // KELVIN SIGN, dotless i, Cyrillic a, full-width a, zero width space, both sides alike.
            ("\u{212A}arl@example.com", "karl@example.com", false),
            ("\u{131}da@example.com", "ida@example.com", false),
            ("\u{430}nn@example.com", "\u{430}nn@example.com", false),
            ("\u{FF41}nn@example.com", "ann@example.com", false),
            ("ann\u{200B}@example.com", "ann@example.com", false),
            ("ann@ex\u{E4}mple.com", "ann@ex\u{E4}mple.com", false),
            ("", "", false),
        ] {
            assert_eq!(s.same_name(a, b), want, "{a} {b}");
            assert_eq!(s.same_name(b, a), want, "{b} {a}");
        }
        assert!(!pairs(&[]).unwrap().same_name("a@x.test", "a@y.test"));
    }

    #[test]
    fn a_suffix_is_a_domain() {
        for bad in [
            "",
            "@example.com",
            "a b",
            "*.example.com",
            ".com",
            "x..y",
            "-a.b",
            "ex\u{E4}.com",
        ] {
            assert!(pairs(&[["example.com", bad]]).is_err(), "{bad}");
            assert!(pairs(&[[bad, "example.com"]]).is_err(), "{bad}");
        }
        assert!(pairs(&[["a.test", "b.test"]; 101]).is_err());
        assert!(pairs(&[["corp", "example.com"]]).is_ok());
    }
}
