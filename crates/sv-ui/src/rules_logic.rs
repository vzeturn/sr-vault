//! Rules for machines as sentences, and the reading of the form fields. No screen here, so it is tested on the host.
use crate::i18n::{Texts, fill};
use sv_types::{RuleCondition, RuleFinding, RuleStatement};

/// One statement as a sentence.
pub fn sentence(t: &Texts, s: &RuleStatement) -> String {
    let r = &t.rules;
    let names = s.machines.join(", ");
    let all = s.everybody || s.machines.is_empty();
    // "Every machine may not" can be read as "not every machine may": a refusal names nobody or somebody.
    let (form, who) = match (s.deny, s.except, all) {
        (true, true, _) => (r.s_only, names.clone()),
        (true, false, true) => (r.s_none, String::new()),
        (true, false, false) => (r.s_deny, fill(r.s_named, &[("names", &names)])),
        (false, true, _) => (r.s_allow, fill(r.s_except, &[("names", &names)])),
        (false, false, true) => (r.s_allow, r.s_every.to_owned()),
        (false, false, false) => (r.s_allow, fill(r.s_named, &[("names", &names)])),
    };
    let reads = ["GetSecretValue", "BatchGetSecretValue"];
    let what = if s.actions.iter().any(|a| a == "*") {
        if s.deny { r.a_any } else { r.a_every }.to_owned()
    } else if s.actions.iter().any(|a| a == reads[0])
        && s.actions.iter().all(|a| reads.contains(&a.as_str()))
    {
        r.a_read.to_owned()
    } else {
        fill(r.a_other, &[("names", &s.actions.join(", "))])
    };
    // One pass of `fill`: names that hold "{what}" stay as they are.
    let mut out = fill(form, &[("who", &who), ("what", &what), ("names", &who)]);
    for (at, c) in s.conditions.iter().enumerate() {
        out.push(' ');
        if at > 0 {
            out.push_str(r.and);
            out.push(' ');
        }
        out.push_str(&condition(t, c));
    }
    out.push('.');
    out
}

fn condition(t: &Texts, c: &RuleCondition) -> String {
    let s = &t.rules;
    let mut v = c.values.join(&format!(" {} ", s.or));
    if c.like {
        v = fill(s.c_like, &[("v", &v)]);
    }
    let form = match (c.kind.as_str(), c.key.as_deref(), c.not) {
        ("network", _, false) => s.c_net,
        ("network", _, true) => s.c_net_not,
        ("label", _, false) => s.c_label,
        ("label", _, true) => s.c_label_not,
        ("tag", _, false) => s.c_tag,
        ("tag", _, true) => s.c_tag_not,
        (_, Some("before"), _) => s.c_before,
        (_, Some("until"), _) => s.c_until,
        (_, Some("after"), _) => s.c_after,
        (_, Some("from"), _) => s.c_from,
        (_, _, false) => s.c_at,
        (_, _, true) => s.c_at_not,
    };
    // One pass of `fill`: a value that holds "{k}" stays as it is.
    fill(form, &[("v", &v), ("k", c.key.as_deref().unwrap_or(""))])
}

/// Where a finding is, when the server says so.
pub fn place(t: &Texts, f: &RuleFinding) -> Option<String> {
    if let Some(n) = f.statement {
        return Some(fill(t.rules.at_statement, &[("n", &n.to_string())]));
    }
    let (line, column) = (f.line?.to_string(), f.column?.to_string());
    Some(fill(
        t.rules.at_line,
        &[("line", &line), ("column", &column)],
    ))
}

/// The words of a field that takes several addresses.
pub fn words(text: &str) -> Vec<String> {
    text.split([' ', ',', ';', '\n', '\t', '\r'])
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}
