//! Fields of a lasting record that change with ordinary use live in a row of their own, with an end.
//!
//! The core writes every change of a lasting row into the audit chain, because a recovery keeps only what the chain
//! proves (ADR 0005). The last code of a person or the last use of a machine changes all day: in the lasting row it
//! would fill the chain. Here [`split`] takes these fields out, and [`join`] puts them back, so `sv-auth` sees one
//! record. A recovery removes the row with the end; what counts then stands in [`Missing`].
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::fmt;
use sv_auth::Table;
use sv_auth::store::Bytes;
use zeroize::Zeroizing;

/// Begins again with every write. Longer than anybody stays away and still has the same second factor in use.
pub const USE_MS: i64 = 400 * 86_400_000;

/// The value of a field whose row is gone.
#[derive(Clone, Copy)]
enum Missing {
    Zero,
    Null,
    /// The last time step in which a code may have been used before this store was opened: no such code works again.
    StepAtOpening,
}

fn often(table: Table) -> &'static [(&'static str, Missing)] {
    match table {
        Table::Totp => &[
            ("last_step", Missing::StepAtOpening),
            ("wrong", Missing::Zero),
            ("wrong_microsoft", Missing::Zero),
            ("unseen", Missing::Zero),
        ],
        Table::Machine => &[("last_used", Missing::Null)],
        _ => &[],
    }
}

/// Has this table a second row for each record?
pub fn is_split(table: Table) -> bool {
    !often(table).is_empty()
}

/// The fields in their order. Nothing is copied: a seed stays only in the memory of the caller, which is wiped.
struct Fields<'a>(Vec<(&'a str, &'a RawValue)>);
impl<'de> serde::Deserialize<'de> for Fields<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out: Vec<(&'de str, &'de RawValue)> = Vec::new();
                while let Some(name) = map.next_key::<&'de str>()? {
                    if out.iter().any(|(n, _)| *n == name) {
                        return Err(A::Error::custom("a field twice"));
                    }
                    out.push((name, map.next_value()?));
                }
                Ok(Fields(out))
            }
        }
        d.deserialize_map(V)
    }
}
fn fields(bytes: &[u8]) -> Option<Vec<(&str, &RawValue)>> {
    serde_json::from_slice(bytes).ok().map(|f: Fields<'_>| f.0)
}

/// The names come from [`fields`] without escapes, so they need none here.
fn object<'a>(all: impl Iterator<Item = (&'a str, &'a str)>, room: usize) -> Bytes {
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    out.push(b'{');
    for (i, (name, value)) in all.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend(name.as_bytes());
        out.extend(b"\":");
        out.extend(value.as_bytes());
    }
    out.push(b'}');
    out
}
/// Every field with the longest value that [`join`] puts in, so the buffer never moves.
const ROOM: usize = 160;

/// The lasting part, with null for each field that went out, and the part that changes often. None: this value has no
/// such fields, or is no JSON object, and stays whole.
pub fn split(table: Table, value: &[u8]) -> Option<(Bytes, Bytes)> {
    let names = often(table);
    if names.is_empty() {
        return None;
    }
    let all = fields(value)?;
    let goes = |name: &str| names.iter().any(|(n, _)| *n == name);
    if !all.iter().any(|(n, _)| goes(n)) {
        return None;
    }
    let room = value.len() + ROOM;
    let lasting = all
        .iter()
        .map(|(n, v)| (*n, if goes(n) { "null" } else { v.get() }));
    let using = all.iter().filter(|(n, _)| goes(n));
    Some((
        object(lasting, room),
        object(using.map(|(n, v)| (*n, v.get())), room),
    ))
}

/// The whole record. `using` is None when that row is gone; a record of an older version still has its own values then.
pub fn join(table: Table, lasting: Bytes, using: Option<&[u8]>, step_at_opening: i64) -> Bytes {
    let names = often(table);
    if names.is_empty() {
        return lasting;
    }
    let Some(all) = fields(&lasting) else {
        return lasting;
    };
    let using = using.and_then(fields).unwrap_or_default();
    let step = step_at_opening.to_string();
    let value = |name: &str, own: &'_ RawValue| -> Option<&str> {
        let (_, missing) = names.iter().find(|(n, _)| *n == name)?;
        if let Some((_, v)) = using.iter().find(|(n, _)| *n == name) {
            return Some(v.get());
        }
        (own.get() == "null").then_some(match missing {
            Missing::Zero => "0",
            Missing::Null => "null",
            Missing::StepAtOpening => step.as_str(),
        })
    };
    let whole = all
        .iter()
        .map(|(n, v)| (*n, value(n, v).unwrap_or(v.get())));
    object(whole, lasting.len() + ROOM)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SEED: &str = r#"{"secret":"c2VlZA","last_step":7,"wrong":2,"wrong_microsoft":1,"unseen":3,"enrolled_by":null}"#;
    fn lasting(text: &str) -> Bytes {
        Zeroizing::new(text.as_bytes().to_vec())
    }

    #[test]
    fn what_goes_in_comes_out_byte_for_byte() {
        let (main, using) = split(Table::Totp, SEED.as_bytes()).unwrap();
        assert!(!String::from_utf8_lossy(&using).contains("c2VlZA"));
        assert_eq!(
            *join(Table::Totp, main.clone(), Some(&using), 99),
            SEED.as_bytes()
        );
        // A change of the count only changes the count.
        let later = SEED.replace(":7", ":8").replace(":2", ":0");
        assert_eq!(split(Table::Totp, later.as_bytes()).unwrap().0, main);
    }

    #[test]
    fn without_its_row_the_count_begins_again_and_old_codes_stay_used() {
        let (main, _) = split(Table::Totp, SEED.as_bytes()).unwrap();
        let text = String::from_utf8(join(Table::Totp, main, None, 99).to_vec()).unwrap();
        assert_eq!(
            text,
            SEED.replace(":7", ":99")
                .replace(":2", ":0")
                .replace(":1", ":0")
                .replace(":3", ":0")
        );
        let machine = r#"{"id":"m","last_used":5,"generation":1}"#;
        let (main, _) = split(Table::Machine, machine.as_bytes()).unwrap();
        let text = join(Table::Machine, main, None, 99);
        assert_eq!(*text, machine.replace('5', "null").as_bytes());
    }

    #[test]
    fn a_record_of_an_older_version_keeps_its_own_count() {
        assert_eq!(*join(Table::Totp, lasting(SEED), None, 99), SEED.as_bytes());
        let newer = join(Table::Totp, lasting(SEED), Some(br#"{"last_step":9}"#), 99);
        assert_eq!(*newer, SEED.replace(":7", ":9").as_bytes());
    }

    #[test]
    fn other_values_stay_whole() {
        for v in [
            "",
            "other",
            "[1]",
            "{}",
            r#"{"secret":"x"}"#,
            r#"{"wrong":1,"wrong":2}"#,
        ] {
            assert!(split(Table::Totp, v.as_bytes()).is_none(), "{v}");
            assert_eq!(*join(Table::Totp, lasting(v), None, 1), v.as_bytes());
        }
        assert!(split(Table::Session, SEED.as_bytes()).is_none());
    }
}
