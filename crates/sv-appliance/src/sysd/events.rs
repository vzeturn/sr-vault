//! Events that the server copies into its audit chain. They stay here until the server has asked for later ones.
use crate::proto::Event;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const KEEP: usize = 5000;

#[derive(Debug, Default)]
pub struct Events {
    path: PathBuf,
    list: Vec<Event>,
    next: u64,
    /// Highest number the server has said it stored.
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
            action: action.into(),
            by: by.into(),
            ok,
            detail,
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
        if self.list.len() > KEEP * 2 && self.seen > 0 {
            self.compact()?;
        }
        Ok(())
    }

    /// Asking with `after` says that everything up to it is in the audit chain.
    pub fn after(&mut self, after: u64) -> Vec<Event> {
        self.seen = self.seen.max(after.min(self.next.saturating_sub(1)));
        self.list
            .iter()
            .filter(|e| e.seq > after)
            .take(500)
            .cloned()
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
