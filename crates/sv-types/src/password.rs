//! Passwords that somebody would try first. A list of stolen passwords has few entries of 14 and more characters; what
//! people do choose at that length is a common word with digits behind it, a row of keys, or a part that repeats.

use zeroize::Zeroizing;

/// Common words, the words of this product, and rows of the keyboard. Lower case, longer ones before their parts.
const COMMON: [&str; 62] = [
    "administrator",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "password",
    "passphrase",
    "passwort",
    "matkhau",
    "welcome",
    "changeme",
    "letmein",
    "iloveyou",
    "anhyeuem",
    "trustno",
    "football",
    "baseball",
    "superman",
    "princess",
    "sunshine",
    "starwars",
    "dragon",
    "monkey",
    "master",
    "shadow",
    "secret",
    "default",
    "temporary",
    "company",
    "computer",
    "internet",
    "database",
    "server",
    "service",
    "srvault",
    "vault",
    "system",
    "security",
    "backup",
    "breakglass",
    "emergency",
    "administrador",
    "admin",
    "owner",
    "login",
    "access",
    "hello",
    "xinchao",
    "vietnam",
    "saigon",
    "hanoi",
    "qwerty",
    "azerty",
    "qazwsx",
    "asdf",
    "zxcv",
    "pass",
    "test",
    "user",
    "root",
    "guest",
    "demo",
    "super",
];

/// Different letters and digits that must stay when everything common is taken out.
const LEFT: usize = 5;

/// A sign that people write for a letter.
fn stands_for(sign: char, letter: char) -> bool {
    sign == letter
        || matches!(
            (sign, letter),
            ('0', 'o')
                | ('1' | '!' | '|', 'i' | 'l')
                | ('3', 'e')
                | ('4' | '@', 'a')
                | ('5' | '$', 's')
                | ('7', 't')
                | ('8', 'b')
                | ('9', 'g')
        )
}

/// True when little is left of the password without common words, rows and repeated parts.
#[must_use]
pub fn easy_to_guess(password: &str) -> bool {
    let text = Zeroizing::new(
        password
            .chars()
            .flat_map(char::to_lowercase)
            .collect::<Vec<char>>(),
    );
    let mut common = vec![false; text.len()];
    let mut mark = |from: usize, length: usize| {
        for c in common.iter_mut().skip(from).take(length) {
            *c = true;
        }
    };
    for word in COMMON {
        let length = word.len();
        for (at, part) in text.windows(length).enumerate() {
            if part
                .iter()
                .zip(word.chars())
                .all(|(s, l)| stands_for(*s, l))
            {
                mark(at, length);
            }
        }
    }
    // abc, 321, aaa.
    for (at, part) in text.windows(3).enumerate() {
        if let [a, b, c] = part {
            let step = |x: char, y: char| i64::from(u32::from(y)) - i64::from(u32::from(x));
            if step(*a, *b) == step(*b, *c) && step(*a, *b).abs() <= 1 {
                mark(at, 3);
            }
        }
    }
    let mut left = Zeroizing::new(Vec::with_capacity(text.len()));
    for (c, common) in text.iter().zip(&common) {
        if !common && c.is_alphanumeric() && !left.contains(c) {
            left.push(*c);
        }
    }
    left.len() < LEFT
}

#[cfg(test)]
mod tests {
    use super::easy_to_guess;

    #[test]
    fn attack_common_words_rows_and_repeats_are_easy() {
        for p in [
            "password123456",
            "P@ssw0rd@12345",
            "P@ssw0rdP@ssw0rd",
            "Welcome2026!!!!",
            "aaaaaaaaaaaaaa",
            "12345678901234",
            "qwertyuiop1234",
            "abcabcabcabcabc",
            "MatKhau@123456789",
            "srvaultadmin2027",
            "Admin-Admin-Admin",
            "1q1q1q1q1q1q1q",
            "..............",
            "",
        ] {
            assert!(easy_to_guess(p), "{p}");
        }
    }

    #[test]
    fn long_sentences_and_random_text_are_not() {
        for p in [
            "correct horse battery staple",
            "Xk7-pu2-Lm9-qa4",
            "trời hôm nay mưa to quá",
            "my vault has 7 green doors",
            "vQ3wz8Lk2mRt6p",
        ] {
            assert!(!easy_to_guess(p), "{p}");
        }
    }
}
