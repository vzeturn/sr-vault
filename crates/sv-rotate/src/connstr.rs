//! Reads and rebuilds the user and password inside a connection string. Everything else in the
//! string stays byte for byte the same. A form that is not known is an error, not a guess.
use crate::secret::Secret;
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnError {
    #[error("the form of the connection string is not known")]
    UnknownForm,
    #[error("the connection string is damaged")]
    Damaged,
    #[error("the user name or password has a character the connection string cannot hold")]
    BadCharacter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    pub username: Option<String>,
    pub password: Option<Secret>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// ADO.NET, OLE DB: quotes, doubled inside.
    Ado,
    /// ODBC and JDBC for SQL Server: braces, closing brace doubled.
    Braces,
    /// jdbc:mysql and jdbc:postgresql: ?user=..&password=..
    Query,
    /// scheme://user:password@host
    Url,
    /// libpq: host=db user=app password='..', backslash before a quote or a backslash.
    Libpq,
    /// go-sql-driver: user:password@tcp(host:3306)/db, nothing is encoded.
    Go,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    User,
    Password,
}

struct Found {
    role: Role,
    range: Range<usize>,
    value: Secret,
}

pub fn parse(text: &str) -> Result<Parts, ConnError> {
    let (_, found) = scan(text)?;
    let last = |role| {
        found
            .iter()
            .rev()
            .find(|f| f.role == role)
            .map(|f| &f.value)
    };
    Ok(Parts {
        username: last(Role::User).map(|v| v.expose().to_owned()),
        password: last(Role::Password).cloned(),
    })
}

/// The string without the user name and the password that `parse` finds.
pub fn rest(text: &str) -> Result<Secret, ConnError> {
    let (_, found) = scan(text)?;
    let mut out = zeroize::Zeroizing::new(String::with_capacity(text.len()));
    let mut at = 0;
    for f in &found {
        out.push_str(&text[at..f.range.start]);
        out.push('\0');
        at = f.range.end;
    }
    out.push_str(&text[at..]);
    Ok(Secret::new(out.as_str()))
}

/// A string without a password in it comes back unchanged.
pub fn rebuild(text: &str, username: &str, password: &Secret) -> Result<Secret, ConnError> {
    if username
        .chars()
        .chain(password.expose().chars())
        .any(char::is_control)
    {
        return Err(ConnError::BadCharacter);
    }
    let (form, found) = scan(text)?;
    if !found.iter().any(|f| f.role == Role::Password) {
        return Ok(Secret::new(text));
    }
    if form == Form::Go && username.contains(':') {
        return Err(ConnError::BadCharacter);
    }
    let mut out = zeroize::Zeroizing::new(String::with_capacity(text.len() + 256));
    let mut at = 0;
    for f in &found {
        out.push_str(&text[at..f.range.start]);
        let value = match f.role {
            Role::User => username,
            Role::Password => password.expose(),
        };
        out.push_str(&quote(form, value));
        at = f.range.end;
    }
    out.push_str(&text[at..]);
    Ok(Secret::new(out.as_str()))
}

fn scan(text: &str) -> Result<(Form, Vec<Found>), ConnError> {
    let lower = text.trim_start().to_ascii_lowercase();
    if lower.starts_with("jdbc:sqlserver:") {
        let start = text.find(';').map_or(text.len(), |i| i + 1);
        return Ok((Form::Braces, scan_pairs(text, start, Form::Braces)?));
    }
    if lower.starts_with("jdbc:") {
        return Ok((Form::Query, scan_jdbc(text)?));
    }
    if let Some(i) = text.find("://")
        && text[..i]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return Ok((Form::Url, scan_url(text, i + 3)?));
    }
    if let Some(found) = scan_go(text) {
        return Ok((Form::Go, found));
    }
    if let Some(found) = scan_libpq(text) {
        return Ok((Form::Libpq, found));
    }
    if !text.contains('=') {
        return Err(ConnError::UnknownForm);
    }
    let odbc = lower
        .split(';')
        .any(|p| matches!(p.split('=').next().map(str::trim), Some("driver" | "dsn")));
    let form = if odbc { Form::Braces } else { Form::Ado };
    Ok((form, scan_pairs(text, 0, form)?))
}

fn role(key: &str) -> Option<Role> {
    match key.trim().to_ascii_lowercase().as_str() {
        "user id" | "uid" | "user" | "username" | "user name" | "userid" => Some(Role::User),
        "password" | "pwd" => Some(Role::Password),
        _ => None,
    }
}

fn scan_pairs(text: &str, mut at: usize, form: Form) -> Result<Vec<Found>, ConnError> {
    let mut found = Vec::new();
    while at < text.len() {
        let rest = &text[at..];
        if let Some(blank) = rest.find(|c: char| c != ';' && !c.is_whitespace()) {
            at += blank;
        } else {
            break;
        }
        let eq = at + text[at..].find('=').ok_or(ConnError::Damaged)?;
        let key = &text[at..eq];
        if key.contains(';') {
            return Err(ConnError::Damaged);
        }
        let after = &text[eq + 1..];
        let start = eq + 1 + (after.len() - after.trim_start().len());
        let first = text[start..].chars().next();
        let (value, end) = match (form, first) {
            (Form::Ado, Some(q @ ('"' | '\''))) => quoted(text, start, q)?,
            (Form::Braces, Some('{')) => quoted(text, start, '}')?,
            _ => {
                let end = text[start..].find(';').map_or(text.len(), |i| start + i);
                let raw = text[start..end].trim_end();
                (Secret::new(raw), start + raw.len())
            }
        };
        let tail = text[end..].find(';').map_or(text.len(), |i| end + i);
        if !text[end..tail].trim().is_empty() {
            return Err(ConnError::Damaged);
        }
        if let Some(role) = role(key) {
            found.push(Found {
                role,
                range: start..end,
                value,
            });
        }
        at = tail + 1;
    }
    Ok(found)
}

/// Reads a value that starts with an opening mark at `start` and ends at an undoubled `close`.
fn quoted(text: &str, start: usize, close: char) -> Result<(Secret, usize), ConnError> {
    let body = start + 1;
    let mut value = zeroize::Zeroizing::new(String::new());
    let mut chars = text[body..].char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c != close {
            value.push(c);
        } else if chars.peek().is_some_and(|(_, n)| *n == close) {
            value.push(c);
            chars.next();
        } else {
            return Ok((Secret::new(value.as_str()), body + i + 1));
        }
    }
    Err(ConnError::Damaged)
}

fn scan_query(text: &str) -> Result<Vec<Found>, ConnError> {
    let Some(q) = text.find('?') else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    let mut at = q + 1;
    for pair in text[q + 1..].split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && let Some(role) = role(key)
        {
            let start = at + key.len() + 1;
            found.push(Found {
                role,
                range: start..start + value.len(),
                value: percent_decode(value)?,
            });
        }
        at += pair.len() + 1;
    }
    Ok(found)
}

/// jdbc:mysql and jdbc:postgresql: the login stands before the host or in the query part.
fn scan_jdbc(text: &str) -> Result<Vec<Found>, ConnError> {
    let query = scan_query(text)?;
    let Some(start) = text.find("://").map(|i| i + 3) else {
        return Ok(query);
    };
    let host = &text[start..authority_end(text, start)];
    // Several hosts with a login each, or a login inside brackets, are not understood.
    if host.matches('@').count() > 1 || host.to_ascii_lowercase().contains("password") {
        return Err(ConnError::UnknownForm);
    }
    let mut found = scan_userinfo(text, start)?.unwrap_or_default();
    found.extend(query);
    Ok(found)
}

/// user:password@tcp(host:3306)/db?options
fn scan_go(text: &str) -> Option<Vec<Found>> {
    let slash = text.rfind('/')?;
    let at = text[..slash].rfind('@')?;
    let (net, _) = text[at + 1..slash].strip_suffix(')')?.split_once('(')?;
    if net.is_empty() || !net.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let part = |role, range: Range<usize>| Found {
        role,
        value: Secret::new(&text[range.clone()]),
        range,
    };
    let colon = text[..at].find(':');
    let mut found = vec![part(Role::User, 0..colon.unwrap_or(at))];
    found.extend(colon.map(|c| part(Role::Password, c + 1..at)));
    Some(found)
}

/// Pairs with blanks between them. `None` when the text is not clearly of this form.
fn scan_libpq(text: &str) -> Option<Vec<Found>> {
    const SIGNS: [&str; 5] = ["host", "hostaddr", "port", "dbname", "service"];
    let mut found = Vec::new();
    let (mut at, mut pairs, mut sure) = (0, 0, false);
    loop {
        let rest = &text[at..];
        at += rest.len() - rest.trim_start().len();
        if at == text.len() {
            break;
        }
        let eq = at + text[at..].find('=')?;
        let key = text[at..eq].trim_end();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            return None;
        }
        let after = &text[eq + 1..];
        let start = eq + 1 + (after.len() - after.trim_start().len());
        let quoted = text[start..].starts_with('\'');
        let body = start + usize::from(quoted);
        let mut value = zeroize::Zeroizing::new(String::new());
        let mut chars = text[body..].char_indices();
        let end = loop {
            match chars.next() {
                Some((_, '\\')) => value.push(chars.next()?.1),
                Some((i, '\'')) if quoted => break body + i + 1,
                Some((i, c)) if !quoted && c.is_whitespace() => break body + i,
                Some((_, ';')) if !quoted => return None,
                Some((_, c)) => value.push(c),
                None if quoted => return None,
                None => break text.len(),
            }
        };
        if let Some(role) = role(key) {
            found.push(Found {
                role,
                range: start..end,
                value: Secret::new(value.as_str()),
            });
        }
        pairs += 1;
        sure |= SIGNS.contains(&key);
        at = end;
    }
    (sure && pairs > 1).then_some(found)
}

fn authority_end(text: &str, start: usize) -> usize {
    text[start..]
        .find(['/', '?', '#'])
        .map_or(text.len(), |i| start + i)
}

fn scan_url(text: &str, start: usize) -> Result<Vec<Found>, ConnError> {
    let Some(found) = scan_userinfo(text, start)? else {
        // A password in the query part would stay unseen: refuse instead.
        let query = scan_query(text)?;
        return if query.is_empty() {
            Ok(query)
        } else {
            Err(ConnError::UnknownForm)
        };
    };
    Ok(found)
}

fn scan_userinfo(text: &str, start: usize) -> Result<Option<Vec<Found>>, ConnError> {
    let end = authority_end(text, start);
    let Some(at) = text[start..end].rfind('@').map(|i| start + i) else {
        return Ok(None);
    };
    let colon = text[start..at].find(':').map(|i| start + i);
    let user_end = colon.unwrap_or(at);
    let mut found = vec![Found {
        role: Role::User,
        range: start..user_end,
        value: percent_decode(&text[start..user_end])?,
    }];
    if let Some(c) = colon {
        found.push(Found {
            role: Role::Password,
            range: c + 1..at,
            value: percent_decode(&text[c + 1..at])?,
        });
    }
    Ok(Some(found))
}

fn quote(form: Form, value: &str) -> zeroize::Zeroizing<String> {
    // ODBC wants braces around more signs than ADO.NET wants quotes.
    let free = if form == Form::Ado {
        "_-.!#%*+~^"
    } else {
        "_-."
    };
    let plain = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || free.contains(c));
    zeroize::Zeroizing::new(match form {
        Form::Url | Form::Query => percent_encode(value),
        Form::Go => value.to_owned(),
        _ if plain => value.to_owned(),
        Form::Libpq => format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'")),
        Form::Ado => format!("\"{}\"", value.replace('"', "\"\"")),
        Form::Braces => format!("{{{}}}", value.replace('}', "}}")),
    })
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A sign that is not part of a valid escape stays as it is.
pub(crate) fn percent_decode_lossy(value: &str) -> zeroize::Zeroizing<String> {
    let bytes = value.as_bytes();
    let hex = |at: usize| {
        let digit = bytes.get(at).and_then(|b| char::from(*b).to_digit(16))?;
        u8::try_from(digit).ok()
    };
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut at = 0;
    while let Some(b) = bytes.get(at) {
        match (b, hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(high * 16 + low);
                at += 3;
            }
            _ => {
                out.push(*b);
                at += 1;
            }
        }
    }
    zeroize::Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

fn percent_decode(value: &str) -> Result<Secret, ConnError> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut digit = || {
            bytes
                .next()
                .and_then(|h| char::from(h).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
                .ok_or(ConnError::Damaged)
        };
        out.push(digit()? * 16 + digit()?);
    }
    String::from_utf8(out)
        .map(Secret::new)
        .map_err(|_| ConnError::Damaged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HARD: [&str; 8] = [
        "simple",
        "a;b'c\"d",
        "{x}}y{",
        " lead and trail ",
        "=eq==",
        "p@ss/w:ord?%25&#",
        "mật khẩu 密码",
        "\"'\"'",
    ];

    #[test]
    fn rebuild_reads_back_and_keeps_the_rest() {
        let forms = [
            (
                "Server=tcp:db,1433;Database=erp;User ID=old;Password=\"o;\"\"ld\";Encrypt=True",
                ["Server=tcp:db,1433;Database=erp;User ID=", ";Encrypt=True"],
            ),
            (
                "Driver={ODBC Driver 18 for SQL Server};Server=db;UID=old;PWD={o}}ld};Encrypt=yes;",
                [
                    "Driver={ODBC Driver 18 for SQL Server};Server=db;UID=",
                    ";Encrypt=yes;",
                ],
            ),
            (
                "jdbc:sqlserver://db:1433;databaseName=erp;user=old;password={o;ld};encrypt=true",
                [
                    "jdbc:sqlserver://db:1433;databaseName=erp;user=",
                    ";encrypt=true",
                ],
            ),
            (
                "jdbc:mysql://db/erp?ssl=1&user=old&password=o%26ld&x=1",
                ["jdbc:mysql://db/erp?ssl=1&user=", "&x=1"],
            ),
            (
                "postgres://old:o%40ld@db:5432/erp?sslmode=require",
                ["postgres://", "@db:5432/erp?sslmode=require"],
            ),
            (
                "jdbc:mysql://old:p%40w@db:3306/erp?useSSL=true",
                ["jdbc:mysql://", "@db:3306/erp?useSSL=true"],
            ),
            (
                "host=db port=5432 user=old password='it\\'s \\\\' sslmode=require",
                ["host=db port=5432 user=", " sslmode=require"],
            ),
        ];
        for (text, [head, tail]) in forms {
            assert_eq!(
                parse(text).ok().and_then(|p| p.username).as_deref(),
                Some("old")
            );
            for user in HARD {
                for pass in HARD {
                    let new = rebuild(text, user, &Secret::new(pass)).ok();
                    let new = new.as_ref().map_or("", Secret::expose);
                    let parts = parse(new).ok();
                    assert_eq!(
                        parts,
                        Some(Parts {
                            username: Some(user.to_owned()),
                            password: Some(Secret::new(pass)),
                        })
                    );
                    assert!(new.starts_with(head) && new.ends_with(tail));
                }
            }
        }
    }

    #[test]
    fn go_form_takes_everything_but_a_colon_in_the_name() {
        let text = "old:pw@tcp(db:3306)/erp?parseTime=true";
        for pass in HARD {
            let new = rebuild(text, "new", &Secret::new(pass)).ok();
            let new = new.as_ref().map_or("", Secret::expose);
            assert!(new.ends_with("@tcp(db:3306)/erp?parseTime=true"));
            assert!(parse(new).is_ok_and(|p| {
                p.username.as_deref() == Some("new") && p.password == Some(Secret::new(pass))
            }));
        }
        let colon = rebuild(text, "a:b", &Secret::new("x"));
        assert_eq!(colon, Err(ConnError::BadCharacter));
    }

    #[test]
    fn the_rest_has_no_login() {
        for (text, rest_) in [
            ("host=db user=u password=p", "host=db user=\0 password=\0"),
            ("u:p@tcp(db)/x", "\0:\0@tcp(db)/x"),
            (
                "jdbc:mysql://u:p@db/x?user=u",
                "jdbc:mysql://\0:\0@db/x?user=\0",
            ),
        ] {
            assert_eq!(rest(text), Ok(Secret::new(rest_)));
        }
    }

    #[test]
    fn unknown_or_damaged_is_an_error() {
        for text in [
            "jdbc:mysql://(host=db,user=app,password=pw)/erp",
            "jdbc:mysql://app:pw@db1,app:pw@db2/erp",
        ] {
            assert_eq!(parse(text), Err(ConnError::UnknownForm));
        }
        assert_eq!(parse("just text"), Err(ConnError::UnknownForm));
        assert_eq!(parse("Server=a;Password=\"open"), Err(ConnError::Damaged));
        assert_eq!(parse("pg://db/x?password=1"), Err(ConnError::UnknownForm));
        assert_eq!(
            rebuild("Server=a;Password=b", "u", &Secret::new("x\0y")),
            Err(ConnError::BadCharacter)
        );
        let same = rebuild("Server=a;Integrated Security=true", "u", &Secret::new("p"));
        assert_eq!(same, Ok(Secret::new("Server=a;Integrated Security=true")));
    }
}
