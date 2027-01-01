//! Resource policies of the AWS kind, the part that can be judged here. A policy only narrows: a matching
//! `Deny` refuses, an `Allow` adds nothing to the grants of the vault. Whatever is not understood is refused
//! when the policy is written.

mod explain;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeMap;
use std::net::IpAddr;
use sv_types::TimeMs;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const MAX_POLICY: usize = 20_480;

const ACTIONS: [&str; 26] = [
    "AssociateCrossAccountReplica",
    "BatchGetSecretValue",
    "CancelRotateSecret",
    "CreateSecret",
    "DeleteResourcePolicy",
    "DeleteSecret",
    "DescribeSecret",
    "DisassociateCrossAccountReplica",
    "GetRandomPassword",
    "GetResourcePolicy",
    "GetSecretValue",
    "ListResourcePolicies",
    "ListSecretVersionIds",
    "ListSecrets",
    "PutResourcePolicy",
    "PutSecretValue",
    "RemoveRegionsFromReplication",
    "ReplicateSecretToRegions",
    "RestoreSecret",
    "RotateSecret",
    "StopReplicationToReplica",
    "TagResource",
    "UntagResource",
    "UpdateSecret",
    "UpdateSecretVersionStage",
    "ValidateResourcePolicy",
];
const PREFIX: &str = "secretsmanager:";
const USER: &str = "arn:aws:iam::000000000000:user/";

/// What is asked for.
pub struct Ask<'a> {
    /// Without `secretsmanager:`.
    pub action: &'a str,
    /// Name of the machine.
    pub machine: &'a str,
    pub source_ip: Option<&'a str>,
    /// Stages of the version concerned.
    pub stages: &'a [String],
    pub tags: &'a BTreeMap<String, String>,
    pub now: TimeMs,
}

#[derive(Debug)]
pub struct Policy(Vec<Statement>);

#[derive(Debug)]
struct Statement {
    deny: bool,
    everybody: bool,
    /// `NotPrincipal`: the statement is for every machine that `machines` does not name.
    except: bool,
    machines: Vec<String>,
    /// Lower case, without the prefix, `*` and `?` as wildcards.
    actions: Vec<String>,
    resources: Vec<String>,
    conditions: Vec<Condition>,
}

#[derive(Debug)]
enum Condition {
    Ip {
        not: bool,
        nets: Vec<(IpAddr, u32)>,
    },
    Text {
        key: Key,
        not: bool,
        like: bool,
        values: Vec<String>,
    },
    Date {
        op: DateOp,
        values: Vec<TimeMs>,
    },
}

#[derive(Debug)]
enum Key {
    Stage,
    Tag(String),
}

#[derive(Debug, Clone, Copy)]
enum DateOp {
    Is,
    IsNot,
    Before,
    UpTo,
    After,
    From,
}

/// Why a text is refused. Safe to show: it never quotes the text.
pub type Refusal = &'static str;

impl Policy {
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        if text.len() > MAX_POLICY {
            return Err("the policy is longer than 20480 characters");
        }
        let root: Json = serde_json::from_str(text).map_err(|_| "the policy is not valid JSON")?;
        let root = root.object("the policy")?;
        only(&root, &["Version", "Id", "Statement"])?;
        match root.get("Version") {
            None => {}
            Some(Json::Text(v)) if v == "2012-10-17" || v == "2008-10-17" => {}
            Some(_) => return Err("unknown policy version"),
        }
        if root.get("Id").is_some_and(|v| !matches!(v, Json::Text(_))) {
            return Err("Id must be text");
        }
        let statements = match root.get("Statement") {
            Some(Json::List(l)) => l.iter().collect(),
            Some(one @ Json::Object(_)) => vec![one],
            _ => Vec::new(),
        };
        if statements.is_empty() {
            return Err("the policy has no statement");
        }
        let parsed: Result<Vec<_>, _> = statements.into_iter().map(statement).collect();
        parsed.map(Self)
    }

    /// Every `Resource` names this secret.
    pub fn fits(&self, resource: &str) -> bool {
        let fits = |r: &String| {
            r == "*"
                || r.strip_prefix("arn:aws:secretsmanager:")
                    .and_then(|r| r.split_once(":secret:"))
                    .is_some_and(|(_, name)| glob(name, resource))
        };
        self.0.iter().all(|s| s.resources.iter().all(fits))
    }

    /// Names that the policy says may or may not come.
    pub fn machines(&self) -> impl Iterator<Item = &str> {
        self.0.iter().flat_map(|s| &s.machines).map(String::as_str)
    }

    /// An `Allow` for everybody that no address range holds back.
    pub fn public(&self) -> bool {
        let narrow = |c: &Condition| match c {
            Condition::Ip { not: false, nets } => nets.iter().all(|(_, bits)| *bits > 0),
            _ => false,
        };
        self.0
            .iter()
            .any(|s| !s.deny && s.everybody && !s.conditions.iter().any(narrow))
    }

    /// Whether a `Deny` matches. `Resource` was checked when the policy was written and is not read again:
    /// the policy belongs to the secret, also after it was moved.
    pub fn denies(&self, ask: &Ask<'_>) -> bool {
        self.denies_held(ask, &[ask.machine])
    }

    /// `own`: the names that let a `NotPrincipal` leave this machine out. A name alone is not enough there
    /// once ids were saved: a new machine under an old name must not be let through.
    pub(crate) fn denies_held(&self, ask: &Ask<'_>, own: &[&str]) -> bool {
        self.0.iter().any(|s| {
            s.deny
                && s.names(ask.action, ask.machine, own)
                && s.conditions.iter().all(|c| c.holds(ask))
        })
    }

    /// Whether a `Deny` could ever keep this machine from the action, whatever the conditions say.
    pub fn could_deny(&self, machine: &str, action: &str) -> bool {
        self.keeps(action, machine, &[machine]).is_some()
    }

    /// `Some(true)`: refused whatever the request is. `Some(false)`: only under conditions. `None`: never.
    pub(crate) fn keeps(&self, action: &str, machine: &str, own: &[&str]) -> Option<bool> {
        self.0
            .iter()
            .filter(|s| s.deny && s.names(action, machine, own))
            .map(|s| s.conditions.is_empty())
            .max()
    }
}

impl Statement {
    fn names(&self, action: &str, machine: &str, own: &[&str]) -> bool {
        let action = action.to_ascii_lowercase();
        let named = |name: &str| self.machines.iter().any(|m| m == name);
        let who = match self.except {
            true => !own.iter().any(|n| named(n)),
            false => self.everybody || named(machine),
        };
        who && self.actions.iter().any(|a| glob(a, &action))
    }
}

impl Condition {
    fn holds(&self, ask: &Ask<'_>) -> bool {
        match self {
            // An address that is not known satisfies every test of a `Deny`.
            Self::Ip { not, nets } => match ask.source_ip.and_then(|a| a.parse::<IpAddr>().ok()) {
                None => true,
                Some(ip) => nets.iter().any(|n| within(ip.to_canonical(), *n)) != *not,
            },
            Self::Text {
                key,
                not,
                like,
                values,
            } => {
                let matches = |have: &str| {
                    values.iter().any(|v| match like {
                        true => glob(v, have),
                        false => v == have,
                    })
                };
                match key {
                    // A negated test holds only when no label of the version matches: a version that has the
                    // wanted label and one more is not another one.
                    Key::Stage => ask.stages.iter().any(|s| matches(s)) != *not,
                    Key::Tag(tag) => ask.tags.get(tag).is_some_and(|v| matches(v)) != *not,
                }
            }
            Self::Date { op, values } => {
                let now = ask.now;
                match op {
                    DateOp::Is => values.contains(&now),
                    DateOp::IsNot => !values.contains(&now),
                    DateOp::Before => values.iter().any(|v| now < *v),
                    DateOp::UpTo => values.iter().any(|v| now <= *v),
                    DateOp::After => values.iter().any(|v| now > *v),
                    DateOp::From => values.iter().any(|v| now >= *v),
                }
            }
        }
    }
}

fn statement(json: &Json) -> Result<Statement, Refusal> {
    let s = json.clone().object("a statement")?;
    only(
        &s,
        &[
            "Sid",
            "Effect",
            "Principal",
            "NotPrincipal",
            "Action",
            "Resource",
            "Condition",
        ],
    )?;
    if s.get("Sid").is_some_and(|v| !matches!(v, Json::Text(_))) {
        return Err("Sid must be text");
    }
    let deny = match s.get("Effect") {
        Some(Json::Text(e)) if e == "Deny" => true,
        Some(Json::Text(e)) if e == "Allow" => false,
        _ => return Err("Effect must be Allow or Deny"),
    };
    let (except, principal) = match (s.get("Principal"), s.get("NotPrincipal")) {
        (principal, None) => (false, principal),
        (None, principal) if deny => (true, principal),
        _ => return Err("NotPrincipal belongs to a Deny without Principal"),
    };
    let principals = match principal {
        Some(Json::Text(all)) if all == "*" => vec!["*".to_owned()],
        Some(Json::Object(o)) => {
            only(o, &["AWS"])?;
            texts(o.get("AWS"), "Principal")?
        }
        _ => return Err("Principal is missing or of an unsupported kind"),
    };
    let everybody = principals.iter().any(|p| p == "*");
    if except && everybody {
        return Err("NotPrincipal takes named machines only");
    }
    let machines = principals
        .iter()
        .filter(|p| *p != "*")
        .map(|p| match p.strip_prefix(USER) {
            Some(name) if !name.is_empty() && !name.contains(['*', '?']) => Ok(name.to_owned()),
            _ => Err("unsupported principal: * or arn:aws:iam::000000000000:user/<machine>"),
        })
        .collect::<Result<_, _>>()?;
    let actions = texts(s.get("Action"), "Action")?
        .iter()
        .map(|a| {
            let a = a.to_ascii_lowercase();
            let a = match a.as_str() {
                "*" => "*",
                other => other.strip_prefix(PREFIX).ok_or("unknown action")?,
            };
            let known = ACTIONS.iter().any(|k| glob(a, &k.to_ascii_lowercase()));
            known.then(|| a.to_owned()).ok_or("unknown action")
        })
        .collect::<Result<_, _>>()?;
    let resources = texts(s.get("Resource"), "Resource")?;
    let ours = |r: &String| r == "*" || r.starts_with("arn:aws:secretsmanager:");
    if !resources.iter().all(ours) {
        return Err("unsupported resource");
    }
    let mut conditions = Vec::new();
    if let Some(all) = s.get("Condition") {
        for (op, keys) in &all.clone().object("Condition")? {
            for (key, values) in &keys.clone().object("a condition")? {
                conditions.push(condition(op, key, &texts(Some(values), "a condition")?)?);
            }
        }
    }
    Ok(Statement {
        deny,
        everybody,
        except,
        machines,
        actions,
        resources,
        conditions,
    })
}

fn condition(op: &str, key: &str, values: &[String]) -> Result<Condition, Refusal> {
    const BAD: Refusal = "unsupported condition";
    let date = match op {
        "DateEquals" => Some(DateOp::Is),
        "DateNotEquals" => Some(DateOp::IsNot),
        "DateLessThan" => Some(DateOp::Before),
        "DateLessThanEquals" => Some(DateOp::UpTo),
        "DateGreaterThan" => Some(DateOp::After),
        "DateGreaterThanEquals" => Some(DateOp::From),
        _ => None,
    };
    if let Some(op) = date {
        if key != "aws:CurrentTime" {
            return Err(BAD);
        }
        let values = values.iter().map(|v| {
            let at = OffsetDateTime::parse(v, &Rfc3339).map_err(|_| "a date is not valid")?;
            Ok::<_, Refusal>((at.unix_timestamp_nanos() / 1_000_000) as TimeMs)
        });
        return Ok(Condition::Date {
            op,
            values: values.collect::<Result<_, _>>()?,
        });
    }
    if let "IpAddress" | "NotIpAddress" = op {
        if key != "aws:SourceIp" {
            return Err(BAD);
        }
        let nets = values
            .iter()
            .map(|v| net(v).ok_or("an address is not valid"));
        return Ok(Condition::Ip {
            not: op == "NotIpAddress",
            nets: nets.collect::<Result<_, _>>()?,
        });
    }
    let (not, like) = match op {
        "StringEquals" => (false, false),
        "StringNotEquals" => (true, false),
        "StringLike" => (false, true),
        "StringNotLike" => (true, true),
        _ => return Err(BAD),
    };
    let tag = key
        .strip_prefix("secretsmanager:ResourceTag/")
        .or_else(|| key.strip_prefix("aws:ResourceTag/"));
    let key = match tag {
        Some(tag) => Key::Tag(tag.to_owned()),
        None if key == "secretsmanager:VersionStage" => Key::Stage,
        None => return Err(BAD),
    };
    Ok(Condition::Text {
        key,
        not,
        like,
        values: values.to_vec(),
    })
}

fn net(text: &str) -> Option<(IpAddr, u32)> {
    let (address, bits) = match text.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u32>().ok()?)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let all = if address.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(all);
    // The address of a client is compared as IPv4 when it is one, so the range has to be IPv4 too.
    match address {
        IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => {
            let v4 = a.to_ipv4_mapped()?;
            (96..=all)
                .contains(&bits)
                .then(|| (IpAddr::V4(v4), bits - 96))
        }
        _ => (bits <= all).then_some((address, bits)),
    }
}

fn within(ip: IpAddr, (net, bits): (IpAddr, u32)) -> bool {
    let number = |a: IpAddr| match a {
        IpAddr::V4(a) => (32, u128::from(u32::from(a))),
        IpAddr::V6(a) => (128, u128::from(a)),
    };
    let ((width, ip), (other, net)) = (number(ip), number(net));
    width == other && (bits == 0 || (ip ^ net) >> (width - bits) == 0)
}

/// `*` for any run, `?` for one character.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < t.len() {
        if p.get(i) == Some(&'*') {
            star = Some((i, j));
            i += 1;
        } else if p.get(i).is_some_and(|c| *c == '?' || *c == t[j]) {
            (i, j) = (i + 1, j + 1);
        } else if let Some((s, from)) = star {
            (i, j, star) = (s + 1, from + 1, Some((s, from + 1)));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// JSON that refuses a name written twice: the usual reader would silently drop one of the two.
#[derive(Debug, Clone)]
enum Json {
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
    Other,
}

impl Json {
    fn object(self, what: &'static str) -> Result<BTreeMap<String, Json>, Refusal> {
        match self {
            Self::Object(o) if !o.is_empty() => Ok(o),
            _ => Err(what),
        }
    }
}

fn only(o: &BTreeMap<String, Json>, known: &[&str]) -> Result<(), Refusal> {
    let known = o.keys().all(|k| known.contains(&k.as_str()));
    known.then_some(()).ok_or("unknown element")
}

fn texts(json: Option<&Json>, what: &'static str) -> Result<Vec<String>, Refusal> {
    let list = match json {
        Some(Json::Text(t)) => return Ok(vec![t.clone()]),
        Some(Json::List(l)) if !l.is_empty() => l,
        _ => return Err(what),
    };
    list.iter()
        .map(|v| match v {
            Json::Text(t) => Ok(t.clone()),
            _ => Err(what),
        })
        .collect()
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Json;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_str<E>(self, v: &str) -> Result<Json, E> {
                Ok(Json::Text(v.to_owned()))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = a.next_element()? {
                    out.push(v);
                }
                Ok(Json::List(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = a.next_entry::<String, Json>()? {
                    if out.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("a name is written twice"));
                    }
                }
                Ok(Json::Object(out))
            }
        }
        d.deserialize_any(Read)
    }
}
