//! The table of all samples.
use crate::Outcome;
use std::collections::BTreeMap;
use std::fmt::Write;

/// One row for each language, way and rotation, one column for each secret.
pub fn table(outcomes: &[Outcome]) -> String {
    let mut whats: Vec<&str> = Vec::new();
    let mut rows: BTreeMap<_, BTreeMap<&str, &Outcome>> = BTreeMap::new();
    for o in outcomes {
        let c = &o.case;
        if !whats.contains(&c.what) {
            whats.push(c.what);
        }
        rows.entry((c.lang, c.way, c.rotating))
            .or_default()
            .insert(c.what, o);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n| Language | Way | Rotation | {} |",
        whats.join(" | ")
    );
    let _ = writeln!(out, "|---|---|---|{}", "---|".repeat(whats.len()));
    for ((lang, way, rotating), row) in &rows {
        let cells: Vec<_> = whats
            .iter()
            .map(|w| match row.get(w) {
                None => "-",
                Some(o) if o.why.is_none() => "ok",
                Some(_) => "FAILED",
            })
            .collect();
        let rotation = if *rotating { "yes" } else { "no" };
        let _ = writeln!(
            out,
            "| {} | {} | {rotation} | {} |",
            lang.label(),
            way.key(),
            cells.join(" | ")
        );
    }
    let failed = outcomes.iter().filter(|o| o.why.is_some()).count();
    let _ = writeln!(
        out,
        "\n{} runs, {} passed, {failed} failed",
        outcomes.len(),
        outcomes.len() - failed
    );
    out
}
