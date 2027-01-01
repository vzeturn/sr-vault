//! The CSV tables of the evidence file. Each is written to an unnamed file on the disk as it comes, so that
//! neither the audit log nor a table is held in memory, and all of them together stay under one limit.
use super::words::Words;
use crate::error::Fail;
use crate::routes::reviews::cell;
use crate::temp::broken;
use aws_lc_rs::digest::{Context as Sha, SHA256};
use std::fs::File;
use std::io::{BufWriter, Seek, Write};
use std::path::Path;

pub(super) const TOO_LARGE: &str =
    "The evidence for this period is too large. Choose a shorter period.";

const AUDIT: &str = "time,who,method,from,action,target,outcome,reason,details";

#[derive(Clone, Copy)]
pub(super) enum Sheet {
    SignIn,
    People,
    Grants,
    Reviews,
    Separation,
    Rotations,
    Overdue,
    Changes,
    Backups,
    Drills,
    Chain,
    Upgrades,
    Refusals,
}

/// In the order of [`Sheet`].
const SHEETS: [(&str, &str); 13] = [
    ("sign_in_rules.csv", AUDIT),
    (
        "people_roles.csv",
        "id,login,name,method,last_seen,roles,groups",
    ),
    ("grant_changes.csv", AUDIT),
    (
        "access_reviews.csv",
        "review,started_at,started_by,finished_at,subject,folder,capabilities,role,answer,decided_by,decided_at,own,changed_elsewhere,note,last_used",
    ),
    ("separation.csv", "person,rule,detail,since,kept_at"),
    ("rotations.csv", AUDIT),
    ("rotations_overdue.csv", "secret,last_error"),
    ("changes.csv", AUDIT),
    ("backups.csv", AUDIT),
    (
        "drills.csv",
        "time,who,backup,backup_time,ok,why,secrets,versions,grants,accounts,audit_records,duration_ms",
    ),
    ("chain_checks.csv", AUDIT),
    ("upgrades.csv", "time,who,version"),
    ("refusals.csv", AUDIT),
];

struct Open {
    out: BufWriter<File>,
    sha: Sha,
    bytes: u64,
    rows: u64,
}

pub(super) struct Book {
    open: Vec<Open>,
    left: u64,
    words: Words,
}

/// A table that is done, read from its start.
pub(super) struct Part {
    pub name: &'static str,
    pub data: File,
    pub bytes: u64,
    pub sha256: String,
    pub rows: u64,
}

fn line(cells: &[&str]) -> String {
    let mut out = cells.iter().map(|c| cell(c)).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    out
}

impl Book {
    pub fn new(dir: &Path, limit: u64, words: Words) -> Result<Book, Fail> {
        let mut book = Book {
            open: Vec::with_capacity(SHEETS.len()),
            left: limit,
            words,
        };
        for (_, head) in SHEETS {
            book.open.push(Open {
                out: BufWriter::new(tempfile::tempfile_in(dir).map_err(broken)?),
                sha: Sha::new(&SHA256),
                bytes: 0,
                rows: 0,
            });
            let at = book.open.len() - 1;
            book.write(at, &format!("\u{feff}{head}\r\n"))?;
        }
        Ok(book)
    }

    fn write(&mut self, at: usize, text: &str) -> Result<(), Fail> {
        let size = text.len() as u64;
        self.left = self
            .left
            .checked_sub(size)
            .ok_or_else(|| Fail::invalid_because(TOO_LARGE))?;
        let open = self.open.get_mut(at).ok_or_else(Fail::internal)?;
        open.out.write_all(text.as_bytes()).map_err(broken)?;
        open.sha.update(text.as_bytes());
        open.bytes += size;
        Ok(())
    }

    /// A sentence about the table itself, not a row of data.
    pub fn note(&mut self, sheet: Sheet, text: &str) -> Result<(), Fail> {
        self.write(sheet as usize, &line(&[text]))
    }

    pub fn row(&mut self, sheet: Sheet, cells: &[&str]) -> Result<(), Fail> {
        self.write(sheet as usize, &line(cells))?;
        if let Some(open) = self.open.get_mut(sheet as usize) {
            open.rows += 1;
        }
        Ok(())
    }

    /// A table without data says so in words.
    pub fn finish(mut self) -> Result<Vec<Part>, Fail> {
        for at in 0..self.open.len() {
            if self.open.get(at).is_some_and(|o| o.rows == 0) {
                self.write(at, &line(&[self.words.empty()]))?;
            }
        }
        let parts = self.open.into_iter().zip(SHEETS);
        parts
            .map(|(open, (name, _))| {
                let mut data = open.out.into_inner().map_err(|e| broken(e.into_error()))?;
                data.rewind().map_err(broken)?;
                Ok(Part {
                    name,
                    data,
                    bytes: open.bytes,
                    sha256: super::hex(open.sha.finish().as_ref()),
                    rows: open.rows,
                })
            })
            .collect()
    }
}
