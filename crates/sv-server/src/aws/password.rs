//! GetRandomPassword.
use super::{AwsFail, Call, Done, model::input, ok};
use crate::error::Fail;
use crate::state::App;
use aws_lc_rs::rand;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", deny_unknown_fields, default)]
struct Wish {
    password_length: Option<usize>,
    exclude_characters: String,
    exclude_numbers: bool,
    exclude_punctuation: bool,
    exclude_uppercase: bool,
    exclude_lowercase: bool,
    include_space: bool,
    require_each_included_type: Option<bool>,
}

/// The lists of AWS.
const PUNCTUATION: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// Every number below `n` has the same chance: bytes that would favour some are thrown away.
fn below(n: usize) -> Result<usize, Fail> {
    let n = u32::try_from(n)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(Fail::internal)?;
    let fair = u32::MAX - u32::MAX % n;
    loop {
        let mut b = Zeroizing::new([0; 4]);
        rand::fill(&mut *b).map_err(|_| Fail::internal())?;
        let x = u32::from_be_bytes(*b);
        if x < fair {
            return Ok((x % n) as usize);
        }
    }
}

fn password(w: &Wish) -> Result<Zeroizing<String>, AwsFail> {
    let length = w.password_length.unwrap_or(32);
    if !(1..=4096).contains(&length) {
        return Err(AwsFail::parameter("PasswordLength must be 1 to 4096."));
    }
    let sets = [
        ("abcdefghijklmnopqrstuvwxyz", !w.exclude_lowercase),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", !w.exclude_uppercase),
        ("0123456789", !w.exclude_numbers),
        (PUNCTUATION, !w.exclude_punctuation),
        (" ", w.include_space),
    ];
    let sets: Vec<Vec<char>> = sets
        .into_iter()
        .filter(|(_, wanted)| *wanted)
        .map(|(set, _)| {
            set.chars()
                .filter(|c| !w.exclude_characters.contains(*c))
                .collect()
        })
        .collect();
    let each = w.require_each_included_type.unwrap_or(true);
    if sets.iter().all(Vec::is_empty)
        || (each && (sets.len() > length || sets.iter().any(Vec::is_empty)))
    {
        return Err(AwsFail::parameter("No password can meet these rules."));
    }
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    if each {
        for set in &sets {
            out.push(set[below(set.len())?]);
        }
    }
    while out.len() < length {
        out.push(all[below(all.len())?]);
    }
    // The places of the first ones must not be known.
    for i in (1..length).rev() {
        out.swap(i, below(i + 1)?);
    }
    let mut text = Zeroizing::new(String::with_capacity(length));
    text.extend(out.iter());
    Ok(text)
}

pub fn make(_: &Arc<App>, call: &Call) -> Done {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out<'a> {
        random_password: &'a str,
    }
    let text = password(&input(call)?)?;
    ok(&Out {
        random_password: &text,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn has_every_kind_and_nothing_that_was_excluded() {
        for _ in 0..200 {
            let w = Wish {
                password_length: Some(5),
                exclude_characters: "aeiou0'\"".into(),
                include_space: true,
                ..Wish::default()
            };
            let p = password(&w).unwrap();
            assert_eq!(p.chars().count(), 5);
            let has = |f: fn(char) -> bool| p.contains(f);
            assert!(has(|c| c.is_ascii_lowercase()) && has(|c| c.is_ascii_uppercase()));
            assert!(
                has(|c| c.is_ascii_digit())
                    && has(|c| c.is_ascii_punctuation())
                    && has(|c| c == ' ')
            );
            assert!(!p.contains(|c| w.exclude_characters.contains(c)));
        }
    }

    #[test]
    fn rules_that_nothing_can_meet() {
        let w = |n, x: &str| Wish {
            password_length: Some(n),
            exclude_characters: x.into(),
            ..Wish::default()
        };
        assert!(password(&w(0, "")).is_err() && password(&w(4097, "")).is_err());
        assert!(password(&w(3, "")).is_err() && password(&w(20, "0123456789")).is_err());
        let digits = Wish {
            password_length: Some(1),
            exclude_lowercase: true,
            exclude_uppercase: true,
            exclude_punctuation: true,
            ..Wish::default()
        };
        assert_eq!(password(&digits).unwrap().len(), 1);
    }

    #[test]
    fn every_character_comes_equally_often() {
        let mut seen = [0_u32; 10];
        for _ in 0..20_000 {
            seen[below(10).unwrap()] += 1;
        }
        assert!(seen.iter().all(|n| (1700..2300).contains(n)), "{seen:?}");
    }
}
