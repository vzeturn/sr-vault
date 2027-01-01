//! Passwords that somebody would try first. A list of stolen passwords has few entries of 14 and more characters; what
//! people do choose at that length is a common word with digits behind it, a row of keys, or a part that repeats.

use zeroize::Zeroizing;

/// Common words, the words of this product, and rows of the keyboard. Lower case, longer ones before their parts.
const COMMON: [&str; 82] = [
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
    "hotel",
    "khachsan",
    "resort",
    "congty",
    "khachhang",
    "nhatrang",
    "danang",
    "dalat",
    "vungtau",
    "phuquoc",
    "haiphong",
    "cantho",
    "spring",
    "summer",
    "autumn",
    "winter",
    "monday",
    "friday",
    "january",
    "december",
];

/// Rows and columns of the keyboard, also read backwards and with the shift key held.
const KEYS: [&str; 15] = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik",
    "9ol",
    "1q2w3e4r5t6y7u8i9o0p",
    "q1w2e3r4t5y6u7i8o9p0",
];

/// What must stay when everything common is taken out: a different letter counts two, a different digit one, because
/// people write digits as years and dates.
const LEFT: usize = 12;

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

/// The key that makes this sign with shift on the American keyboard.
fn key_of(sign: char) -> char {
    "!@#$%^&*()"
        .chars()
        .zip("1234567890".chars())
        .find_map(|(shifted, plain)| (shifted == sign).then_some(plain))
        .unwrap_or(sign)
}

/// A Vietnamese letter without its marks; every other sign as it is.
fn plain(letter: char) -> char {
    const MARKED: [(char, &str); 7] = [
        ('a', "àáảãạăằắẳẵặâầấẩẫậ"),
        ('d', "đ"),
        ('e', "èéẻẽẹêềếểễệ"),
        ('i', "ìíỉĩị"),
        ('o', "òóỏõọôồốổỗộơờớởỡợ"),
        ('u', "ùúủũụưừứửữự"),
        ('y', "ỳýỷỹỵ"),
    ];
    MARKED
        .iter()
        .find_map(|(base, marked)| marked.contains(letter).then_some(*base))
        .unwrap_or(letter)
}

/// Three keys side by side in a row, in either direction.
fn keys_in_a_row(part: &[char]) -> bool {
    KEYS.iter().any(|row| {
        let on = |signs: &mut dyn Iterator<Item = &char>| {
            let signs: Zeroizing<String> = Zeroizing::new(signs.map(|c| key_of(*c)).collect());
            row.contains(signs.as_str())
        };
        on(&mut part.iter()) || on(&mut part.iter().rev())
    })
}

/// True when little is left of the password without common words, rows of keys and repeated parts.
#[must_use]
pub fn easy_to_guess(password: &str) -> bool {
    // Without blanks and signs that only stand between words.
    let text = Zeroizing::new(
        password
            .chars()
            .flat_map(char::to_lowercase)
            .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_' | '.' | ',' | '/' | '+'))
            .map(plain)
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
    for (at, part) in text.windows(3).enumerate() {
        // abc, 321, aaa.
        let even = if let [a, b, c] = part {
            let step = |x: char, y: char| i64::from(u32::from(y)) - i64::from(u32::from(x));
            step(*a, *b) == step(*b, *c) && step(*a, *b).abs() <= 1
        } else {
            false
        };
        if even || keys_in_a_row(part) {
            mark(at, 3);
        }
    }
    // A part of four signs that was there before.
    for (at, part) in text.windows(4).enumerate() {
        if text
            .windows(4)
            .take((at + 1).saturating_sub(4))
            .any(|before| before == part)
        {
            mark(at, 4);
        }
    }
    let mut left = Zeroizing::new(Vec::with_capacity(text.len()));
    for (c, common) in text.iter().zip(&common) {
        if !common && c.is_alphanumeric() && !left.contains(c) {
            left.push(*c);
        }
    }
    let worth: usize = left
        .iter()
        .map(|c| if c.is_numeric() { 1 } else { 2 })
        .sum();
    worth < LEFT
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
            // Found by the reader: columns and rows backwards, words with accents, dates, whole words that repeat.
            "1qaz2wsx3edc4rfv",
            "1qaz@WSX3edc$RFV",
            "q1w2e3r4t5y6u7",
            "zaq12wsxcde34rfv",
            "poiuytrewq0987",
            "Hotel@123456789",
            "Khachsan@12345",
            "Nhatrang@123456",
            "Matkhau-Khachsan",
            "P@ssword-Hotel-1",
            "Summer2027!!!!",
            "mật khẩu 123456789",
            "30041975300419",
            "summersummersummer",
            "zebrazebrazebra",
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
            "Công ty Hà Nội 2027 mở cửa",
            "con mèo ngủ trên mái nhà",
            "Mật khẩu của tôi dài lắm",
            "vQ3wz8Lk2mRt6p",
        ] {
            assert!(!easy_to_guess(p), "{p}");
        }
    }
}
