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

pub const BAD_TOKEN: AwsFail =
    AwsFail::new("InvalidNextTokenException", "The NextToken is not valid.");

/// ClientRequestToken and version ids.
pub fn version_id(id: Option<&str>) -> Result<(), AwsFail> {
    match id.is_none_or(|t| (32..=64).contains(&t.len())) {
        true => Ok(()),
        false => Err(AwsFail::parameter(
            "A version id or ClientRequestToken must have 32 to 64 characters.",
        )),
    }
}

/// There is one key here, that of the vault, and it has the name of the default key of AWS.
pub fn kms_key(call: &Call, key: Option<&str>) -> Result<(), AwsFail> {
    const OURS: &str = "alias/aws/secretsmanager";
    let arn = format!("arn:aws:kms:{}:000000000000:{OURS}", call.region);
    match key.is_none_or(|k| k == OURS || k == arn) {
        true => Ok(()),
        false => Err(AwsFail::new(
            "EncryptionFailure",
            "This server has no such KMS key.",
        )),
    }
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
        "arn:aws:secretsmanager:{region}:000000000000:secret:{}",
        arn_end(name, id)
    )
}

/// The end of an ARN after ":secret:", which is the same in every region.
pub(crate) fn arn_end(name: &str, id: &str) -> String {
    format!("{name}-{}", suffix(id))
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

/// The secret of a SecretId, refused when its resource policy keeps the caller from this operation.
pub fn find(app: &App, call: &Call, secret_id: &str) -> Result<Secret, AwsFail> {
    find_for(app, call, secret_id, &[])
}

/// The same for an operation that is about these version stages.
pub fn find_for(
    app: &App,
    call: &Call,
    secret_id: &str,
    stages: &[String],
) -> Result<Secret, AwsFail> {
    let s = locate(app, call, secret_id)?;
    app.vault
        .check_policy(&call.ctx, &s.meta.id, call.action, stages)?;
    Ok(s)
}

/// The secret of a SecretId: its name, its ARN, or the ARN without the six characters at the end. Shows metadata only.
pub fn locate(app: &App, call: &Call, secret_id: &str) -> Result<Secret, AwsFail> {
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
        Some(_) => Ok(SecretRef::Id(locate(app, call, secret_id)?.meta.id)),
    }
}

/// A flat JSON object of texts becomes fields, so that people and rotation see "username" and "password". Any other text
/// is kept as it is. An object with only our own field name stays a text, else it would come back without its braces.
fn from_text(mut text: Hidden) -> SecretValues {
    if let Ok(map) = serde_json::from_str::<BTreeMap<String, Hidden>>(&text.0) {
        let good =
            |k: &String| !k.trim().is_empty() && k.len() <= 128 && !k.chars().any(char::is_control);
        let ours = map.len() == 1 && map.keys().all(|k| k == TEXT || k == BINARY);
        if !ours && (1..=64).contains(&map.len()) && map.keys().all(good) {
            let map = map
                .into_iter()
                .map(|(k, mut v)| (k, std::mem::take(&mut v.0)));
            let values = SecretValues::new(map.collect());
            // The order and the spaces of the sender are kept, when printing the fields would change them.
            return match printed(&values).is_ok_and(|p| p.as_slice() == text.0.as_bytes()) {
                true => values,
                false => values.with_original(std::mem::take(&mut text.0)),
            };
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
    match value {
        None => s.serialize_none(),
        Some(Text::Plain(t)) => s.serialize_str(t),
        Some(Text::Object(v)) => {
            let out = printed(v).map_err(serde::ser::Error::custom)?;
            s.serialize_str(std::str::from_utf8(&out).map_err(serde::ser::Error::custom)?)
        }
    }
}
/// The fields as one JSON object, in a buffer that is wiped.
fn printed(values: &SecretValues) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    #[derive(Serialize)]
    struct Object<'a>(#[serde(serialize_with = "fields")] &'a SecretValues);
    let mut out = Wiped::with_capacity(1024);
    serde_json::to_writer(&mut out, &Object(values))?;
    Ok(out.into_inner())
}
impl<'a> Shown<'a> {
    pub fn new(values: &'a SecretValues) -> Self {
        let mut all = values.iter();
        let only = all.next().filter(|_| all.next().is_none());
        let (string, binary) = match only {
            _ if values.original().is_some() => (values.original().map(Text::Plain), None),
            Some((TEXT, t)) => (Some(Text::Plain(t)), None),
            Some((BINARY, b)) if STANDARD.decode(b).map(Zeroizing::new).is_ok() => (None, Some(b)),
            _ => (Some(Text::Object(values)), None),
        };
        Self { string, binary }
    }
}

pub fn tags(list: Vec<Tag>) -> Result<BTreeMap<String, String>, AwsFail> {
    let ours = |t: &Tag| t.key.to_ascii_lowercase().starts_with("aws:");
    if list.iter().any(ours) {
        return Err(AwsFail::parameter("A tag key must not start with aws:."));
    }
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
