//! A key share as text: says at once whether one was typed wrong. The form and the four check bytes are those of
//! sv-core/src/seal.rs. Nothing here knows whether a share belongs to this vault; only the server does.
use crate::measure::sha256;
use zeroize::Zeroizing;

const PREFIX: &str = "SRV1-";
/// Set, threshold, number of the share, and its 32 bytes.
const RAW: usize = 1 + 4 + 1 + 32;
const CHECK: usize = 4;
const MOST: usize = 200;

/// The bytes of a share without its check. None: a letter is wrong or missing.
pub fn read(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim();
    let (start, letters) = text.split_at_checked(PREFIX.len())?;
    if text.len() > MOST || !start.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    // Room for all of it at once: a buffer that grows leaves copies behind.
    let mut raw = Zeroizing::new(Vec::with_capacity(MOST));
    let (mut bits, mut count) = (Zeroizing::new(0u32), 0);
    for c in letters.bytes() {
        if matches!(c, b'-' | b' ' | b'\r' | b'\n' | b'\t') {
            continue;
        }
        *bits = (*bits << 5) | value(c)?;
        count += 5;
        if count >= 8 {
            count -= 8;
            raw.push(u8::try_from(*bits >> count).ok()?);
            *bits &= (1 << count) - 1;
        }
    }
    if raw.len() != RAW + CHECK || *bits != 0 || count >= 5 || raw[5] == 0 {
        return None;
    }
    let mut data = Zeroizing::new(Vec::with_capacity(RAW + 16));
    data.extend_from_slice(b"sv/v1/share");
    data.extend_from_slice(&raw[..RAW]);
    (sha256(&data)[..CHECK] == raw[RAW..]).then(|| {
        raw.truncate(RAW);
        raw
    })
}

/// Crockford base32: no I, L, O, U; the first three are read as 1, 1 and 0.
fn value(c: u8) -> Option<u32> {
    const SET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let c = match c.to_ascii_uppercase() {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        c => c,
    };
    u32::try_from(SET.iter().position(|s| *s == c)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::tests::SHARES;

    /// Whole, with one letter changed, cut off, without its lines. The shares of a real vault: recover_tests.rs.
    #[test]
    fn a_typing_error_in_a_share_is_seen() {
        for text in SHARES {
            let whole = read(text).unwrap();
            assert_eq!(whole.len(), RAW);
            let loose = text
                .to_lowercase()
                .replace('-', " ")
                .replacen("srv1 ", "srv1-", 1);
            assert!(read(&loose).is_some_and(|r| *r == *whole));
            for at in PREFIX.len()..text.len() {
                let mut wrong = text.to_owned();
                let new = match &text[at..=at] {
                    "-" => continue,
                    "7" => "8",
                    _ => "7",
                };
                wrong.replace_range(at..=at, new);
                assert!(read(&wrong).is_none(), "letter {at}");
            }
            assert!(read(&text[..text.len() - 1]).is_none());
            assert!(read(&text[PREFIX.len()..]).is_none());
        }
        for odd in ["", "SRV1-", "SRV1", "é", "SRV1-é", &"SRV1-0".repeat(60)] {
            assert!(read(odd).is_none());
        }
    }
}
