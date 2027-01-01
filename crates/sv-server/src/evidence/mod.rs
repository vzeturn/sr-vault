//! The evidence of the controls for a period: one tar file with CSV tables and a first page, a list of the
//! SHA-256 of every file, signed with the key of the audit log. The controls are in words.rs.
mod collect;
mod tables;
mod tar;
mod words;

use crate::controls;
use crate::error::Fail;
use crate::routes::reviews::{cell, utc};
use crate::state::App;
use crate::temp::{Kind, Temporary, broken};
use aws_lc_rs::digest;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use sv_core::{AuditEvent, Context};
use sv_types::{ChainCheckState, ChainStatus, Outcome, TimeMs};
use tables::{Book, Part};
use words::CONTROLS;
pub use words::Words;

const DAY: i64 = 86_400_000;
pub const MAX_SPAN: i64 = 400 * DAY;
const MAX_BYTES: u64 = 64 << 20;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Held while a file is made: there is only one at a time.
pub struct Turn<'a>(&'a AtomicBool);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.store(false, SeqCst);
    }
}

/// None: a file is being made.
pub fn turn(app: &App) -> Option<Turn<'_>> {
    let busy = &app.controls.evidence;
    busy.compare_exchange(false, true, SeqCst, SeqCst)
        .ok()
        .map(|_| Turn(busy))
}

/// The period asked for. From and to both belong to it.
#[derive(Clone, Copy)]
pub struct Period {
    pub from: TimeMs,
    pub to: TimeMs,
}

impl Period {
    pub fn check(self, now: TimeMs) -> Result<(), Fail> {
        let no = if self.from > self.to {
            "The period ends before it begins."
        } else if self.from > now || self.to > now.saturating_add(DAY) {
            "The period lies in the future."
        } else if self.to.saturating_sub(self.from) > MAX_SPAN {
            "A period of at most 400 days."
        } else if self.from < 0 {
            "The period begins too early."
        } else {
            return Ok(());
        };
        Err(Fail::invalid_because(no))
    }
    fn holds(self, t: TimeMs) -> bool {
        t >= self.from && t <= self.to
    }
}

pub struct Made {
    pub file: Temporary,
    pub name: String,
}

pub fn make(
    app: &Arc<App>,
    ctx: &Context,
    who: &str,
    period: Period,
    words: Words,
) -> Result<Made, Fail> {
    period.check(app.now())?;
    let before = controls::state(app);
    // A log that does not pass, an older copy of the vault file for one, gets no signed evidence.
    let found = controls::check(app, ctx)?;
    if !found.ok {
        return Err(Fail::conflict_because(
            "The audit log does not pass its check, so no file is made.",
        ));
    }
    let limit = MAX_BYTES.min(app.config.temp_bytes / 4);
    // The tables are files of their own until the archive holds them.
    let _room = app.temp.hold(limit)?;
    let mut book = Book::new(&app.config.temp_dir, limit, words)?;
    let (records, unfiled) = collect::fill(app, ctx, period, words, &mut book)?;
    let parts = book.finish()?;

    let day = |t: TimeMs| utc(t).chars().take(10).collect::<String>();
    let name = format!("evidence-{}-{}", day(period.from), day(period.to));
    let checks = checks(app, words, &before, &found)?;
    let index = index(
        app,
        ctx,
        period,
        words,
        &parts,
        &(checks + &left_out(words, &unfiled)),
    )?;
    let head = cell("control") + ",\"itgc_area\",\"what_the_vault_does\",\"files\"\r\n";
    let controls = CONTROLS
        .iter()
        .fold(format!("\u{feff}{head}"), |mut out, c| {
            let row = [c.id, words.area(c.area), c.does(words), c.files];
            out.push_str(&row.map(cell).join(","));
            out.push_str("\r\n");
            out
        });
    let pages = [("index.html", index), ("controls.csv", controls)];

    let sha = |data: &[u8]| hex(digest::digest(&digest::SHA256, data).as_ref());
    let mut sums = String::new();
    for (name, text) in &pages {
        sums.push_str(&format!("{}  {name}\n", sha(text.as_bytes())));
    }
    for part in &parts {
        sums.push_str(&format!("{}  {}\n", part.sha256, part.name));
    }
    let list = sha(sums.as_bytes());
    let (public_key, signature) = app.vault.audit_sign_list(ctx, &list)?;
    let signed = format!(
        "public_key {public_key}\nsignature {signature}\nmessage sv/v1/audit/evidence{list}\n"
    );

    let mut file = app.temp.begin(Kind::Export, who)?;
    let seconds = u64::try_from(app.now() / 1000).unwrap_or(0);
    let mut add = |file_name: &str, size: u64, data: &mut dyn Read| {
        let path = format!("{name}/{file_name}");
        tar::file(&mut file, &path, size, seconds, data).map_err(broken)
    };
    let texts = pages.into_iter();
    let last = [("SHA256SUMS", sums), ("SHA256SUMS.sig", signed)];
    for (file_name, text) in texts.chain(last) {
        let size = text.len() as u64;
        add(file_name, size, &mut Cursor::new(text))?;
    }
    for mut part in parts {
        add(part.name, part.bytes, &mut part.data)?;
    }
    tar::end(&mut file).map_err(broken)?;

    let event = AuditEvent::new("audit.evidence", Outcome::Success)
        .detail("from", utc(period.from))
        .detail("to", utc(period.to))
        .detail("records", records)
        .detail("sha256", list);
    app.vault.record(ctx, event)?;
    Ok(Made {
        file,
        name: format!("{name}.tar"),
    })
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The check made for this file, the one before it and the damaged parts that the log holds.
fn checks(
    app: &App,
    w: Words,
    before: &ChainCheckState,
    now: &ChainStatus,
) -> Result<String, Fail> {
    let line = |time: TimeMs, ok: bool, compared: bool| {
        let (result, against) = (w.result(ok), w.compared(compared));
        format!("{}, {result}, {against}", utc(time))
    };
    let last = before.last.as_ref().map_or_else(
        || w.never().to_owned(),
        |c| {
            let old = if before.stale { w.stale() } else { "" };
            line(c.time, c.ok, c.compared) + old
        },
    );
    let mut out = format!(
        "<p>{}: {}</p>\n<p>{}: {}</p>\n<h2>{}</h2>\n<ul>\n",
        w.check_made(),
        escape(&line(app.now(), now.ok, now.compared)),
        w.check_before(),
        escape(&last),
        w.gaps()
    );
    let gaps = app.vault.audit_gaps(&Context::system("evidence"))?;
    for gap in &gaps {
        let accepted = w.accepted_in(gap.record);
        out.push_str(&format!(
            "<li>{} - {}{accepted}</li>\n",
            gap.first, gap.last
        ));
    }
    if gaps.is_empty() {
        out.push_str(&format!("<li>{}</li>\n", w.none()));
    }
    out.push_str("</ul>\n");
    Ok(out)
}

/// What is in no table is counted, so that nothing is lost without a word.
fn left_out(w: Words, unfiled: &BTreeMap<String, u64>) -> String {
    let mut out = format!("<h2>{}</h2>\n<ul>\n", w.unfiled());
    for (action, count) in unfiled {
        out.push_str(&format!("<li>{}: {count}</li>\n", escape(action)));
    }
    if unfiled.is_empty() {
        out.push_str(&format!("<li>{}</li>\n", w.none()));
    }
    out.push_str("</ul>\n");
    out
}

fn index(
    app: &App,
    ctx: &Context,
    period: Period,
    w: Words,
    parts: &[Part],
    more: &str,
) -> Result<String, Fail> {
    let mut out = format!(
        "<!doctype html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head><body>\n<h1>{}</h1>\n<p><strong>{}</strong></p>\n",
        w.lang(),
        w.title(),
        w.title(),
        w.plain()
    );
    let facts = [
        (
            w.period(),
            format!("{} - {}", utc(period.from), utc(period.to)),
        ),
        (w.made(), utc(app.now())),
        (w.made_by(), ctx.actor.display.clone()),
        (w.kept(), crate::retention::kept(app)?.days.to_string()),
    ];
    for (label, value) in facts {
        out.push_str(&format!("<p>{label}: {}</p>\n", escape(&value)));
    }
    // What the vault no longer has, or never had, is said and not left to be guessed.
    let first = app.vault.audit_since(&Context::system("evidence"), 0, 1)?;
    if let Some(first) = first.first() {
        out.push_str(&format!("<p>{}: {}</p>\n", w.oldest(), utc(first.time)));
        if period.from < first.time {
            out.push_str(&format!("<p><strong>{}</strong></p>\n", w.before_oldest()));
        }
    }
    out.push_str(more);
    out.push_str(&format!(
        "<table border=\"1\">\n<tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>\n",
        w.control(),
        w.area_head(),
        w.does(),
        w.shows()
    ));
    for c in CONTROLS {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            c.id,
            w.area(c.area),
            escape(c.does(w)),
            c.files
        ));
    }
    out.push_str(&format!("</table>\n<h2>{}</h2>\n<ul>\n", w.files()));
    for p in parts {
        let rows = if p.rows == 0 {
            w.empty().to_string()
        } else {
            p.rows.to_string()
        };
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a>: {rows}</li>\n",
            p.name, p.name
        ));
    }
    out.push_str(&format!(
        "</ul>\n<p>{}</p>\n</body></html>\n",
        escape(w.signature())
    ));
    Ok(out)
}
