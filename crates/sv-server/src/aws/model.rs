//! From the words of AWS to those of the vault: names and ARNs, the text of a value and its fields, tags, times.
use super::{AwsFail, Call};
use crate::routes::secrets::fields;
use crate::state::App;
use crate::wipe::Wiped;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use sv_core::{Secret, SecretRef, SecretValues};
use sv_types::SecretMeta;
use zeroize::{Zeroize, Zeroizing};

pub const TEXT: &str = "SecretString";
pub const BINARY: &str = "SecretBinary";
/// The most that AWS accepts.
const MAX_VALUE: usize = 65_536;
/// Deleted secrets stay at least for this time.
pub const KEPT_MS: i64 = 30 * 86_400_000;

/// A text that is wiped at the end, without Debug output.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct Hidden(String);
impl Drop for Hidden {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Tag {
    pub key: String,
    pub value: String,
}

/// The parser says where the text is wrong, this answer does not: it could quote a value. A parameter that this server
/// does not know is refused, because ignoring it would do something else than the caller has asked for.
pub fn input<T: DeserializeOwned>(call: &Call) -> Result<T, AwsFail> {
    serde_json::from_slice(call.body).map_err(|_| {
        AwsFail::parameter("A parameter is missing, has the wrong form or is not supported.")
    })
}

/// Seconds, as AWS writes times.
pub fn seconds(ms: i64) -> f64 {
    ms as f64 / 1000.0
}

/// The six characters at the end of an ARN belong to one secret: a new one with the same name has others.
fn suffix(id: &str) -> &str {
    id.get(..6).unwrap_or(id)
}
pub fn arn(call: &Call, name: &str, id: &str) -> String {
    let region = call.region;
    format!(
        "arn:aws:secretsmanager:{region}:000000000000:secret:{name}-{}",
        suffix(id)
    )
}

/// Name and suffix of a complete ARN. None: a plain name.
fn parts(secret_id: &str) -> Option<(&str, Option<&str>)> {
    let mut p = secret_id.splitn(7, ':');
    let head = [p.next()?, p.next()?, p.next()?];
    let kind = p.nth(2)?;
    let whole = p.next()?;
    if head != ["arn", "aws", "secretsmanager"] || kind != "secret" {
        return None;
    }
    let cut = whole
        .len()
        .checked_sub(7)
        .filter(|c| whole.is_char_boundary(*c));
    let split = cut
        .map(|c| whole.split_at(c))
        .and_then(|(n, s)| Some((n, s.strip_prefix('-')?)));
    Some(split.map_or((whole, None), |(n, s)| (n, Some(s))))
}

/// The secret of a SecretId: its name, its ARN, or the ARN without the six characters at the end. Shows metadata only.
pub fn find(app: &App, call: &Call, secret_id: &str) -> Result<Secret, AwsFail> {
    let by_name = |name: &str| {
        app.vault
            .get_secret(&call.ctx, &SecretRef::Name(name.to_owned()))
    };
    let (short, end) = match parts(secret_id) {
        None => return Ok(by_name(secret_id)?),
        Some((name, None)) => return Ok(by_name(name)?),
        Some((name, Some(end))) => (name, end),
    };
    match by_name(short) {
        Ok(s) if suffix(&s.meta.id) == end => Ok(s),
        // The name itself can end like this.
        Ok(_) | Err(sv_core::Error::NotFound) => Ok(by_name(&format!("{short}-{end}"))?),
        Err(e) => Err(e.into()),
    }
}

/// What is read by its name needs no second look at the metadata.
pub fn target(app: &App, call: &Call, secret_id: &str) -> Result<SecretRef, AwsFail> {
    match parts(secret_id) {
        None => Ok(SecretRef::Name(secret_id.to_owned())),
        Some(_) => Ok(SecretRef::Id(find(app, call, secret_id)?.meta.id)),
    }
}

/// A flat JSON object of texts becomes fields, so that people and rotation see "username" and "password". Any other text
/// is kept as it is. An object with only our own field name stays a text, else it would come back without its braces.
fn from_text(text: Hidden) -> SecretValues {
    if let Ok(map) = serde_json::from_str::<BTreeMap<String, Hidden>>(&text.0) {
        let good =
            |k: &String| !k.trim().is_empty() && k.len() <= 128 && !k.chars().any(char::is_control);
        let ours = map.len() == 1 && map.keys().all(|k| k == TEXT || k == BINARY);
        if !ours && (1..=64).contains(&map.len()) && map.keys().all(good) {
            let map = map
                .into_iter()
                .map(|(k, mut v)| (k, std::mem::take(&mut v.0)));
            return SecretValues::new(map.collect());
        }
    }
    one(TEXT, text)
}
fn one(field: &str, mut text: Hidden) -> SecretValues {
    SecretValues::new(BTreeMap::from([(
        field.to_owned(),
        std::mem::take(&mut text.0),
    )]))
}

/// The value of a change. None: the request has none.
pub fn values(
    text: Option<Hidden>,
    binary: Option<Hidden>,
) -> Result<Option<SecretValues>, AwsFail> {
    let wrong = |size: usize| size == 0 || size > MAX_VALUE;
    const SIZE: AwsFail = AwsFail::parameter("The value must have 1 to 65536 bytes.");
    match (text, binary) {
        (Some(_), Some(_)) => Err(AwsFail::parameter(
            "Give SecretString or SecretBinary, not both.",
        )),
        (None, None) => Ok(None),
        (Some(t), None) if wrong(t.0.len()) => Err(SIZE),
        (Some(t), None) => Ok(Some(from_text(t))),
        (None, Some(b)) => {
            let bytes = STANDARD.decode(&b.0).map(Zeroizing::new);
            let bytes = bytes.map_err(|_| AwsFail::parameter("SecretBinary must be Base64."))?;
            match wrong(bytes.len()) {
                true => Err(SIZE),
                false => Ok(Some(one(BINARY, b))),
            }
        }
    }
}

/// The value in an answer, written straight into the buffer that is wiped.
#[derive(Serialize)]
pub struct Shown<'a> {
    #[serde(
        rename = "SecretString",
        skip_serializing_if = "Option::is_none",
        serialize_with = "text"
    )]
    string: Option<Text<'a>>,
    #[serde(rename = "SecretBinary", skip_serializing_if = "Option::is_none")]
    binary: Option<&'a str>,
}
enum Text<'a> {
    Plain(&'a str),
    Object(&'a SecretValues),
}
fn text<S: Serializer>(value: &Option<Text>, s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Object<'a>(#[serde(serialize_with = "fields")] &'a SecretValues);
    match value {
        None => s.serialize_none(),
        Some(Text::Plain(t)) => s.serialize_str(t),
        Some(Text::Object(v)) => {
            let mut out = Wiped::with_capacity(1024);
            serde_json::to_writer(&mut out, &Object(v)).map_err(serde::ser::Error::custom)?;
            let out = out.into_inner();
            s.serialize_str(std::str::from_utf8(&out).map_err(serde::ser::Error::custom)?)
        }
    }
}
impl<'a> Shown<'a> {
    pub fn new(values: &'a SecretValues) -> Self {
        let mut all = values.iter();
        let only = all.next().filter(|_| all.next().is_none());
        let (string, binary) = match only {
            Some((TEXT, t)) => (Some(Text::Plain(t)), None),
            Some((BINARY, b)) if STANDARD.decode(b).map(Zeroizing::new).is_ok() => (None, Some(b)),
            _ => (Some(Text::Object(values)), None),
        };
        Self { string, binary }
    }
}

pub fn tags(list: Vec<Tag>) -> Result<BTreeMap<String, String>, AwsFail> {
    let n = list.len();
    let map: BTreeMap<_, _> = list.into_iter().map(|t| (t.key, t.value)).collect();
    match map.len() == n {
        true => Ok(map),
        false => Err(AwsFail::parameter("A tag is there twice.")),
    }
}
pub fn tag_list(meta: &SecretMeta) -> Vec<Tag> {
    let tag = |(k, v): (&String, &String)| Tag {
        key: k.clone(),
        value: v.clone(),
    };
    meta.tags.iter().map(tag).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn there_and_back(t: &str) -> (Vec<String>, String) {
        let v = values(Some(Hidden(t.into())), None).unwrap().unwrap();
        let shown = serde_json::to_value(Shown::new(&v)).unwrap();
        (v.fields(), shown[TEXT].as_str().unwrap().to_owned())
    }

    #[test]
    fn a_text_comes_back_as_it_went_in() {
        for t in [
            "plain",
            " with space ",
            "\"a JSON text\"",
            "[1,2]",
            "{}",
            r#"{"port":1433,"host":"db"}"#,
            r#"{"SecretString":"x"}"#,
            r#"{"SecretBinary":"eA=="}"#,
            r#"{"":"x"}"#,
        ] {
            let (fields, back) = there_and_back(t);
            assert_eq!(
                (fields.as_slice(), back.as_str()),
                (&[TEXT.to_owned()][..], t)
            );
        }
    }

    #[test]
    fn a_flat_object_becomes_fields() {
        let (fields, back) = there_and_back(r#"{"username":"u","password":"p\"q"}"#);
        assert_eq!(fields, ["password", "username"]);
        let back: BTreeMap<String, String> = serde_json::from_str(&back).unwrap();
        assert_eq!(back["password"], "p\"q");
        let (fields, _) = there_and_back(r#"{"SecretString":"x","a":"b"}"#);
        assert_eq!(fields.len(), 2);
    }

    #[test]
    fn binary_values_are_checked() {
        let b = |t: &str| values(None, Some(Hidden(t.into())));
        let v = b("AAH/").unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(Shown::new(&v)).unwrap(),
            serde_json::json!({ BINARY: "AAH/" })
        );
        assert!(b("not base64!").is_err() && b("").is_err());
        assert!(b(&STANDARD.encode(vec![0; MAX_VALUE + 1])).is_err());
        assert!(values(Some(Hidden("a".into())), Some(Hidden("YQ==".into()))).is_err());
        assert!(values(Some(Hidden(String::new())), None).is_err());
    }

    #[test]
    fn a_secret_of_the_screen_with_this_field_name_is_shown_whole() {
        let v = one(BINARY, Hidden("no base64".into()));
        let shown = serde_json::to_value(Shown::new(&v)).unwrap();
        assert_eq!(shown[TEXT], r#"{"SecretBinary":"no base64"}"#);
    }

    #[test]
    fn arns() {
        let a = "arn:aws:secretsmanager:eu-central-1:000000000000:secret:";
        assert_eq!(parts("erp/db"), None);
        assert_eq!(parts("arn:aws:s3:x:1:secret:erp-abcdef"), None);
        assert_eq!(
            parts(&format!("{a}erp/db-0a1b2c")),
            Some(("erp/db", Some("0a1b2c")))
        );
        assert_eq!(parts(&format!("{a}erp/db")), Some(("erp/db", None)));
        assert_eq!(parts(&format!("{a}db")), Some(("db", None)));
        assert_eq!(parts(&format!("{a}ü")), Some(("ü", None)));
    }
}
