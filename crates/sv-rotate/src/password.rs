//! Password generator. Uniform over all passwords that satisfy the rules: characters come from
//! rejection sampling (no modulo bias) and a password without every class is thrown away whole.
use crate::secret::Secret;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Shortest password this crate makes.
pub const MIN_LENGTH: u16 = 16;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT: &str = "0123456789";

/// Character rules of one driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordRules {
    pub max_length: u16,
    /// ASCII signs that need no quoting in statements, shells or connection strings.
    pub symbols: &'static str,
}
impl PasswordRules {
    pub const MSSQL: Self = Self::with(128);
    pub const POSTGRES: Self = Self::with(128);
    pub const MYSQL: Self = Self::with(128);
    pub const ACTIVE_DIRECTORY: Self = Self::with(120);
    pub const LINUX: Self = Self::with(128);
    pub const WEBHOOK: Self = Self::with(128);

    const fn with(max_length: u16) -> Self {
        Self {
            max_length,
            symbols: "!#%*+-._~^",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("the password length must be from {min} to {max}")]
    Length { min: u16, max: u16 },
    #[error("the character rules are not usable")]
    Rules,
    #[error("the system random source failed")]
    Random,
}

/// `account` must not appear in the password (Windows complexity rule).
pub fn generate(
    rules: &PasswordRules,
    length: u16,
    account: &str,
) -> Result<Secret, PasswordError> {
    if length < MIN_LENGTH || length > rules.max_length {
        return Err(PasswordError::Length {
            min: MIN_LENGTH,
            max: rules.max_length,
        });
    }
    let alphabet: Vec<u8> = [LOWER, UPPER, DIGIT, rules.symbols].concat().into_bytes();
    if rules.symbols.is_empty() || alphabet.len() > 256 || !alphabet.is_ascii() {
        return Err(PasswordError::Rules);
    }
    let account = account.to_lowercase();
    let random = SystemRandom::new();
    // With 16 or more characters a try fails in under 1 of 5 cases: 200 tries cannot all fail.
    for _ in 0..200 {
        let text = sample(&random, &alphabet, usize::from(length))?;
        let has = |set: &str| text.chars().any(|c| set.contains(c));
        let named = account.chars().count() >= 3 && text.to_lowercase().contains(&account);
        if [LOWER, UPPER, DIGIT, rules.symbols].iter().all(|s| has(s)) && !named {
            return Ok(Secret::new(text.as_str()));
        }
    }
    Err(PasswordError::Random)
}

fn sample(
    random: &SystemRandom,
    alphabet: &[u8],
    length: usize,
) -> Result<Zeroizing<String>, PasswordError> {
    // Bytes at or above the largest multiple of the alphabet size are thrown away.
    let limit = 256 - 256 % alphabet.len();
    let mut out = Zeroizing::new(String::with_capacity(length));
    let mut block = Zeroizing::new([0u8; 64]);
    while out.len() < length {
        random
            .fill(block.as_mut_slice())
            .map_err(|_| PasswordError::Random)?;
        for b in block.iter().map(|b| usize::from(*b)) {
            if b < limit && out.len() < length {
                out.push(char::from(alphabet[b % alphabet.len()]));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_classes() {
        for rules in [
            PasswordRules::MSSQL,
            PasswordRules::ACTIVE_DIRECTORY,
            PasswordRules::LINUX,
        ] {
            for length in [16, 32, rules.max_length] {
                for _ in 0..200 {
                    let p = generate(&rules, length, "app").map(|p| p.expose().to_owned());
                    let p = p.unwrap_or_default();
                    assert_eq!(p.len(), usize::from(length));
                    for set in [LOWER, UPPER, DIGIT, rules.symbols] {
                        assert!(p.chars().any(|c| set.contains(c)));
                    }
                    assert!(!p.contains([';', '\'', '"', '\\', '{', '}', '$', '`', '@', ' ', ':']));
                }
            }
        }
    }

    #[test]
    fn length_out_of_range_is_an_error() {
        for length in [0, 1, 15, 129, u16::MAX] {
            assert_eq!(
                generate(&PasswordRules::MSSQL, length, "a"),
                Err(PasswordError::Length { min: 16, max: 128 })
            );
        }
    }

    #[test]
    fn no_modulo_bias() {
        let alphabet: Vec<u8> = [LOWER, UPPER, DIGIT, PasswordRules::MSSQL.symbols]
            .concat()
            .into_bytes();
        let n = 72 * 6_000;
        let text = sample(&SystemRandom::new(), &alphabet, n).map(|t| t.to_string());
        let text = text.unwrap_or_default();
        // Chi-square, 71 degrees of freedom: over 150 has a chance below 1 in 10 million.
        // Plain modulo of a byte would give more than 10000 here.
        let expected = 6_000.0;
        let chi: f64 = alphabet
            .iter()
            .map(|a| text.bytes().filter(|b| b == a).count() as f64 - expected)
            .map(|d| d * d / expected)
            .sum();
        assert!(chi < 150.0, "chi-square {chi}");
    }
}
