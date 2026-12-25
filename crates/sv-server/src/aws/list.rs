//! The operations with several secrets or versions, page by page.
use super::model::{arn, find, input, seconds};
use super::ops::{Entry, Get, Value, open};
use super::{AwsFail, Call, Done, ok};
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_core::{Opened, SecretFilter};
use sv_types::SecretMeta;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Filter {
    key: String,
    values: Vec<String>,
}

/// Like AWS: names, tags and descriptions match from their start, "all" looks for words anywhere, "!" turns a value
/// around. Without regard to case only for descriptions and "all".
fn matches(f: &Filter, s: &SecretMeta) -> bool {
    let one = |value: &str| {
        let (value, not) = value
            .strip_prefix('!')
            .map_or((value, false), |v| (v, true));
        let lower = value.to_lowercase();
        let hit = match f.key.as_str() {
            "name" => s.name.starts_with(value),
            "description" => s.description.to_lowercase().starts_with(&lower),
            "tag-key" => s.tags.keys().any(|k| k.starts_with(value)),
            "tag-value" => s.tags.values().any(|v| v.starts_with(value)),
            _ => {
                let tags = s.tags.iter().flat_map(|(k, v)| [k, v]);
                let all: Vec<String> = [&s.name, &s.description]
                    .into_iter()
                    .chain(tags)
                    .map(|t| t.to_lowercase())
                    .collect();
                lower
                    .split_whitespace()
                    .all(|w| all.iter().any(|t| t.contains(w)))
            }
        };
        hit != not
    };
    f.values.iter().any(|v| one(v))
}

fn check(filters: &[Filter]) -> Result<(), AwsFail> {
    const KEYS: [&str; 5] = ["name", "description", "tag-key", "tag-value", "all"];
    let good = |f: &Filter| KEYS.contains(&f.key.as_str()) && (1..=10).contains(&f.values.len());
    match filters.len() <= 10 && filters.iter().all(good) {
        true => Ok(()),
        false => Err(AwsFail::parameter(
            "Filters: name, description, tag-key, tag-value or all, with 1 to 10 values.",
        )),
    }
}

struct Wanted<'a> {
    filters: &'a [Filter],
    deleted: bool,
    descending: bool,
    max: usize,
    /// Name of the last secret of the page before.
    after: Option<&'a str>,
}

/// One page of the secrets that the caller may see, sorted by name, and the mark for the next one.
fn page(app: &App, call: &Call, w: &Wanted) -> Result<(Vec<SecretMeta>, Option<String>), AwsFail> {
    check(w.filters)?;
    let mut all: Vec<SecretMeta> = Vec::new();
    for deleted in [false, true].into_iter().filter(|d| !d || w.deleted) {
        let filter = SecretFilter {
            deleted,
            ..SecretFilter::default()
        };
        let mut at = w.after.filter(|_| !w.descending).map(str::to_owned);
        let mut found = 0;
        loop {
            let p = app
                .vault
                .list_secrets(&call.ctx, &filter, at.as_deref(), 1000)?;
            let hits = p
                .items
                .into_iter()
                .filter(|s| w.filters.iter().all(|f| matches(f, s)));
            let before = all.len();
            all.extend(
                hits.filter(|s| !w.descending || w.after.is_none_or(|a| s.name.as_str() < a)),
            );
            found += all.len() - before;
            at = p.next_cursor;
            if at.is_none() || (!w.descending && found > w.max) {
                break;
            }
        }
    }
    all.sort_by(|a, b| a.name.cmp(&b.name));
    if w.descending {
        all.reverse();
    }
    let more = all.len() > w.max;
    all.truncate(w.max);
    let next = all.last().filter(|_| more).map(|s| s.name.clone());
    Ok((all, next))
}

fn size(asked: Option<u32>, most: u32) -> Result<usize, AwsFail> {
    match asked.unwrap_or(most) {
        n if (1..=most).contains(&n) => Ok(n as usize),
        _ => Err(AwsFail::parameter("MaxResults is out of range.")),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct List {
    #[serde(default)]
    filters: Vec<Filter>,
    #[serde(default)]
    include_planned_deletion: bool,
    max_results: Option<u32>,
    next_token: Option<String>,
    sort_order: Option<String>,
}

pub fn list(app: &Arc<App>, call: &Call) -> Done {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out {
        secret_list: Vec<Entry>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_token: Option<String>,
    }
    let i: List = input(call)?;
    let descending = match i.sort_order.as_deref() {
        None | Some("asc") => false,
        Some("desc") => true,
        Some(_) => return Err(AwsFail::parameter("SortOrder must be asc or desc.")),
    };
    let wanted = Wanted {
        filters: &i.filters,
        deleted: i.include_planned_deletion,
        descending,
        max: size(i.max_results, 100)?,
        after: i.next_token.as_deref(),
    };
    let (found, next_token) = page(app, call, &wanted)?;
    let all = found.iter().map(|s| Entry::new(app, call, s, true));
    ok(&Out {
        secret_list: all.collect::<Result<_, _>>()?,
        next_token,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Batch {
    #[serde(default)]
    secret_id_list: Vec<String>,
    #[serde(default)]
    filters: Vec<Filter>,
    max_results: Option<u32>,
    next_token: Option<String>,
}

/// A secret that cannot be read is in the list of errors. When the records cannot be written nothing is returned.
pub fn batch_get(app: &Arc<App>, call: &Call) -> Done {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Problem {
        secret_id: String,
        error_code: &'static str,
        message: std::borrow::Cow<'static, str>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out<'a> {
        secret_values: Vec<Value<'a>>,
        errors: Vec<Problem>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_token: Option<String>,
    }
    let i: Batch = input(call)?;
    let (ids, next_token) = match (i.secret_id_list.is_empty(), i.filters.is_empty()) {
        (false, true) if i.max_results.is_none() && i.next_token.is_none() => {
            size(u32::try_from(i.secret_id_list.len()).ok(), 20)?;
            (i.secret_id_list, None)
        }
        (true, false) => {
            let wanted = Wanted {
                filters: &i.filters,
                deleted: false,
                descending: false,
                max: size(i.max_results, 20)?,
                after: i.next_token.as_deref(),
            };
            let (found, next) = page(app, call, &wanted)?;
            (found.into_iter().map(|s| s.name).collect(), next)
        }
        _ => {
            return Err(AwsFail::parameter(
                "Give SecretIdList, or Filters with MaxResults and NextToken.",
            ));
        }
    };
    let mut opened: Vec<Opened> = Vec::new();
    let mut errors = Vec::new();
    for secret_id in ids {
        let one = Get {
            secret_id,
            version_id: None,
            version_stage: None,
        };
        match open(app, call, &one) {
            Ok(o) => opened.push(o),
            Err(f) if f.is_ours() => return Err(f),
            Err(f) => errors.push(Problem {
                secret_id: one.secret_id,
                error_code: f.kind,
                message: f.message,
            }),
        }
    }
    ok(&Out {
        secret_values: opened.iter().map(|o| Value::new(call, o)).collect(),
        errors,
        next_token,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Versions {
    secret_id: String,
    #[serde(default)]
    include_deprecated: bool,
    max_results: Option<u32>,
    next_token: Option<String>,
}

pub fn versions(app: &Arc<App>, call: &Call) -> Done {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Version {
        version_id: String,
        version_stages: Vec<String>,
        created_date: f64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out {
        versions: Vec<Version>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_token: Option<String>,
        #[serde(rename = "ARN")]
        arn: String,
        name: String,
    }
    let i: Versions = input(call)?;
    let max = size(i.max_results, 100)?;
    let after = i.next_token.map_or(Ok(0), |t| t.parse::<u32>());
    let after = after.map_err(|_| {
        AwsFail::new(
            "InvalidNextTokenException",
            "The NextToken value is invalid.",
        )
    })?;
    let s = find(app, call, &i.secret_id)?.meta;
    let all = app.vault.versions(&call.ctx, &s.id)?;
    let mut all: Vec<_> = all
        .into_iter()
        .filter(|v| v.version > after && (i.include_deprecated || !v.stages.is_empty()))
        .collect();
    all.sort_by_key(|v| v.version);
    let more = all.len() > max;
    all.truncate(max);
    let next_token = all.last().filter(|_| more).map(|v| v.version.to_string());
    let versions = all.into_iter().map(|v| Version {
        version_id: v.token,
        version_stages: v.stages,
        created_date: seconds(v.created_at),
    });
    ok(&Out {
        versions: versions.collect(),
        next_token,
        arn: arn(call, &s.name, &s.id),
        name: s.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_match_like_aws() {
        let s = SecretMeta {
            id: String::new(),
            name: "erp/Prod/db".into(),
            kind: sv_types::SecretKind::Login,
            sensitivity: sv_types::Sensitivity::Normal,
            description: "Main Database".into(),
            fields: Vec::new(),
            tags: [("team".to_owned(), "Blue".to_owned())].into(),
            current_version: 1,
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            deleted_at: None,
            require_reason: false,
            require_approval: false,
            rotation: None,
            allowed: Vec::new(),
        };
        let is = |key: &str, value: &str| {
            let f = Filter {
                key: key.into(),
                values: vec![value.into()],
            };
            matches(&f, &s)
        };
        assert!(is("name", "erp/Prod") && !is("name", "erp/prod") && !is("name", "db"));
        assert!(is("name", "!crm") && !is("name", "!erp"));
        assert!(is("description", "main") && !is("description", "database"));
        assert!(is("tag-key", "te") && !is("tag-key", "TE"));
        assert!(is("tag-value", "Bl") && !is("tag-value", "blue"));
        assert!(is("all", "DATABASE blue") && !is("all", "database red"));
        let bad = |key: &str| {
            check(&[Filter {
                key: key.into(),
                values: vec!["x".into()],
            }])
            .is_err()
        };
        assert!(bad("owning-service") && !bad("all"));
        assert!(
            check(&[Filter {
                key: "all".into(),
                values: Vec::new()
            }])
            .is_err()
        );
    }
}
