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
