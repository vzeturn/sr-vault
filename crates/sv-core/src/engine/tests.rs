//! How the queue counts what waits.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::vault::Vault;

/// Tells how many bytes still count as waiting at the moment the answer is given.
struct Probe(Arc<AtomicUsize>, SyncSender<usize>);
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.1.send(self.0.load(Ordering::Acquire));
    }
}

/// Otherwise a caller who writes one value after the other is told `Busy` by his own last value.
#[test]
fn the_bytes_are_given_back_before_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::open(&dir.path().join("vault"), Options::default()).unwrap();
    v.init(&Context::system("test"), ShareOptions::default())
        .unwrap();
    let all = v.shared.waiting.clone();
    let (seen, told) = sync_channel(1);
    let probe = Probe(all.clone(), seen);
    let waiting = Waiting::take(&all, 100, 100).unwrap();
    let (work, answer) = wrap(false, Some(waiting), move |_| Ok(probe));
    // Nobody takes the answer, so it is dropped in the moment it is sent.
    drop(answer);
    let queue = v.writer.queue().unwrap();
    assert!(queue.try_send(Job::Shared(work)).is_ok());
    assert_eq!(told.recv_timeout(Duration::from_secs(60)), Ok(0));
    assert_eq!(all.load(Ordering::Acquire), 0);
}
