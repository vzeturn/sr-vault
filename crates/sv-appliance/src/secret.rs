//! Secrets in memory: no Debug output, wiped on drop, compared in constant time.
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(s: String) -> Self {
        Self(s)
    }
    /// The content, for the one place that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[secret]")
    }
}
impl PartialEq for SecretText {
    fn eq(&self, o: &Self) -> bool {
        aws_lc_rs::constant_time::verify_slices_are_equal(self.0.as_bytes(), o.0.as_bytes()).is_ok()
    }
}

pub fn random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut b = [0u8; N];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| std::io::Error::other("no random numbers"))?;
    Ok(b)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Groups of 4 letters and digits that cannot be confused when read from a screen (5 bits each).
pub fn code(groups: usize) -> std::io::Result<SecretText> {
    const SET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut out = String::with_capacity(groups * 5);
    for g in 0..groups {
        if g > 0 {
            out.push('-');
        }
        let mut b = random::<4>()?;
        for x in b {
            out.push(char::from(SET[usize::from(x & 31)]));
        }
        b.zeroize();
    }
    Ok(SecretText(out))
}

/// What a person typed for a code: upper case, no spaces, I and L read as 1, O as 0, groups restored.
pub fn normal_code(typed: &str) -> SecretText {
    let mut out = String::with_capacity(typed.len() + typed.len() / 4);
    for (n, c) in typed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .enumerate()
    {
        if n > 0 && n % 4 == 0 {
            out.push('-');
        }
        out.push(match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        });
    }
    SecretText(out)
}

/// A random version 4 UUID in text form.
pub fn uuid() -> std::io::Result<String> {
    let mut b = random::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(feature = "bins")]
pub mod password {
    use argon2::password_hash::phc::PasswordHash;
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};

    pub const MIN: usize = 12;

    pub fn check_rules(p: &str) -> Result<(), &'static str> {
        if p.chars().count() < MIN {
            return Err("must have at least 12 characters");
        }
        if p.len() > 256 || p.chars().any(char::is_control) {
            return Err("is too long or has a control character");
        }
        Ok(())
    }

    /// SPEC section 3: Argon2id, 64 MiB, 3 rounds, 1 lane.
    pub fn hash(p: &str) -> std::io::Result<String> {
        let params = Params::new(64 * 1024, 3, 1, None)
            .map_err(|_| std::io::Error::other("argon2 parameters"))?;
        let h: argon2::password_hash::phc::PasswordHash =
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password(p.as_bytes())
                .map_err(|_| std::io::Error::other("password hash failed"))?;
        Ok(h.to_string())
    }

    pub fn verify(p: &str, phc: &str) -> bool {
        PasswordHash::new(phc)
            .is_ok_and(|h| Argon2::default().verify_password(p.as_bytes(), &h).is_ok())
    }

    /// A hash that comes from a file must be Argon2id with at least the cost used here, and not one that stops the machine.
    pub fn acceptable(phc: &str) -> bool {
        let Ok(h) = PasswordHash::new(phc) else {
            return false;
        };
        let Ok(p) = Params::try_from(&h) else {
            return false;
        };
        phc.starts_with("$argon2id$")
            && h.hash.is_some()
            && (19 * 1024..=1024 * 1024).contains(&p.m_cost())
            && (1..=16).contains(&p.t_cost())
            && p.p_cost() <= 8
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn hash_and_verify() {
            let (right, wrong) = (
                super::super::code(4).unwrap(),
                super::super::code(4).unwrap(),
            );
            let h = hash(right.expose()).unwrap();
            assert!(acceptable(&h) && verify(right.expose(), &h));
            assert!(!verify(wrong.expose(), &h) && !verify(right.expose(), "x") && !verify("", &h));
            assert!(!acceptable(
                "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
            ));
            assert!(check_rules("short").is_err() && check_rules("long enough 12\n").is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = code(4).unwrap();
        assert_eq!(c.expose().len(), 19);
        assert_ne!(c, code(4).unwrap());
        assert_eq!(normal_code(&c.expose().to_lowercase().replace('-', " ")), c);
        assert_eq!(normal_code("oil0abcd").expose(), "0110-ABCD");
        assert_eq!(format!("{c:?}"), "[secret]");
        let u = uuid().unwrap();
        assert!(u.len() == 36 && u.as_bytes()[14] == b'4');
    }
}
