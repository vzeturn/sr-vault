//! Events that the server copies into its audit chain. They stay here until the server has asked for later ones.
use crate::proto::Event;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const KEEP: usize = 5000;
/// Events of one answer. With the limits of the texts, a full page stays well under what the client reads.
const PAGE: usize = 500;
const NAME_CHARS: usize = 64;
const DETAIL_CHARS: usize = 256;

/// A text of an event: bounded, on one line.
fn clip(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[derive(Debug, Default)]
pub struct Events {
    path: PathBuf,
    list: Vec<Event>,
    next: u64,
    /// What the last question of the server said it has stored.
    seen: u64,
}

impl Events {
    pub fn load(path: PathBuf) -> io::Result<Self> {
        let mut list: Vec<Event> = Vec::new();
        match File::open(&path) {
            Ok(f) => {
                // As bytes: one damaged line, text or not, must not lose the others.
                for l in BufReader::new(f).split(b'\n') {
                    if let Ok(e) = serde_json::from_slice(&l?) {
                        list.push(e);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let next = list.last().map_or(1, |e| e.seq + 1);
        Ok(Self {
            path,
            list,
            next,
            seen: 0,
        })
    }

    /// Adds what happened before this list could be read, under new numbers.
    pub fn take_over(&mut self, early: Self) -> io::Result<()> {
        // A list with a file is already on the disk.
        if !early.path.as_os_str().is_empty() {
            return Ok(());
        }
        let mut result = Ok(());
        for e in early.list {
            let added = self.add(e.time, &e.action, &e.by, e.ok, e.detail);
            result = result.and(added);
        }
        result
    }

    pub fn add(
        &mut self,
        time: i64,
        action: &str,
        by: &str,
        ok: bool,
        detail: String,
    ) -> io::Result<()> {
        let e = Event {
            seq: self.next,
            time,
            action: clip(action, NAME_CHARS),
            by: clip(by, NAME_CHARS),
            ok,
            detail: clip(&detail, DETAIL_CHARS),
        };
        self.next += 1;
        // Into the list first: the server must hear of it even when the disk cannot be written.
        self.list.push(e.clone());
        if !self.path.as_os_str().is_empty() {
            // The new line at the start ends a line that a power cut left half written.
            let mut line = vec![b'\n'];
            line.extend(serde_json::to_vec(&e)?);
            line.push(b'\n');
            let mut f = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(&self.path)?;
            f.write_all(&line)?;
            f.sync_all()?;
        }
        if self.list.len() > KEEP * 2 && self.list.first().is_some_and(|e| e.seq <= self.seen) {
            self.compact()?;
        }
        Ok(())
    }

    /// Asking with `after` says that everything up to it is in the audit chain. The last question counts: a server
    /// that went back (a restored backup) asks for less.
    pub fn after(&mut self, after: u64) -> Vec<Event> {
        self.seen = after.min(self.next.saturating_sub(1));
        self.list
            .iter()
            .filter(|e| e.seq > after)
            .take(PAGE)
            .map(|e| Event {
                seq: e.seq,
                time: e.time,
                action: clip(&e.action, NAME_CHARS),
                by: clip(&e.by, NAME_CHARS),
                ok: e.ok,
                detail: clip(&e.detail, DETAIL_CHARS),
            })
            .collect()
    }

    fn compact(&mut self) -> io::Result<()> {
        let last = self.next - 1;
        self.list.retain(|e| e.seq > self.seen || e.seq == last);
        let mut b = Vec::new();
        for e in &self.list {
            b.extend(serde_json::to_vec(e)?);
            b.push(b'\n');
        }
        crate::store::write_bytes(&self.path, &b, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_go_on_and_half_lines_are_skipped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        let mut e = Events::load(p.clone()).unwrap();
        e.add(1, "a", "system", true, "x".into()).unwrap();
        e.add(2, "b", "system", true, String::new()).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"{\"seq\":3,\"ti")
            .unwrap();
        let mut e = Events::load(p.clone()).unwrap();
        e.add(3, "c", "vault", false, String::new()).unwrap();
        let mut e = Events::load(p).unwrap();
        assert_eq!(e.after(1).iter().map(|x| x.seq).collect::<Vec<_>>(), [2, 3]);
        assert!(e.after(3).is_empty());
    }

    #[test]
    fn a_page_is_bounded_and_fits_what_the_client_reads() {
        let mut e = Events {
            next: 1,
            ..Events::default()
        };
        for _ in 0..PAGE + 3 {
            let long = "\u{1}\"\n\u{10ffff}".repeat(20_000);
            e.add(i64::MAX, &long, &long, false, long.clone()).unwrap();
        }
        let page = e.after(0);
        assert_eq!(page.len(), PAGE);
        assert!(page[0].detail.chars().count() <= DETAIL_CHARS);
        assert!(!page[0].detail.chars().any(char::is_control));
        let line = serde_json::to_vec(&crate::proto::Response::Events(page)).unwrap();
        assert!((line.len() as u64) < crate::proto::MAX_LINE * 64);
        assert_eq!(e.after(PAGE as u64).len(), 3);
    }

    #[test]
    fn events_from_before_the_opening_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        let mut stored = Events::load(p.clone()).unwrap();
        stored.add(1, "a", "system", true, String::new()).unwrap();
        let mut early = Events::default();
        early.add(2, "b", "console", false, String::new()).unwrap();
        let mut e = Events::load(p.clone()).unwrap();
        e.take_over(early).unwrap();
        let again = Events::load(p).unwrap().after(0);
        let got: Vec<_> = again.iter().map(|x| (x.seq, x.action.as_str())).collect();
        assert_eq!(got, [(1, "a"), (2, "b")]);
    }

    #[test]
    fn only_stored_events_are_dropped() {
        let d = tempfile::tempdir().unwrap();
        let mut e = Events::load(d.path().join("e")).unwrap();
        e.path = PathBuf::new();
        for _ in 0..KEEP * 2 {
            e.add(0, "a", "system", true, String::new()).unwrap();
        }
        e.path = d.path().join("e");
        e.add(0, "a", "system", true, String::new()).unwrap();
        assert_eq!(
            e.list.len(),
            KEEP * 2 + 1,
            "nothing is dropped before the server has it"
        );
        e.after(100);
        e.add(0, "a", "system", true, String::new()).unwrap();
        assert_eq!(e.list.len(), KEEP * 2 + 2 - 100);
        assert_eq!(
            Events::load(d.path().join("e")).unwrap().next,
            KEEP as u64 * 2 + 3
        );
    }
}
