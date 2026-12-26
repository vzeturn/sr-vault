//! docs/tests/sv-server.md, M6 to M11 and M13.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::limits::{Limiter, Pool};
use crate::wipe::FileBody;
use http_body_util::BodyExt as _;
use std::os::unix::fs::PermissionsExt as _;

fn config(dir: &Path) -> Config {
    let c = Config {
        data_dir: dir.join("data"),
        temp_dir: dir.join("temp"),
        temp_on_data_disk: true,
        ..Config::default()
    };
    crate::tls::private_dir(&c.data_dir).unwrap();
    c
}
fn files(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}
fn code(r: Result<Temporary, Fail>) -> &'static str {
    r.map_or_else(|f| f.code, |_| "")
}

/// M6
#[test]
fn a_bad_directory_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(dir.path());
    c.temp_on_data_disk = false;
    let e = Temp::open(&c).err().unwrap().to_string();
    assert!(e.contains("file system of data_dir"), "{e}");

    c.temp_on_data_disk = true;
    Temp::open(&c).unwrap();
    std::fs::set_permissions(&c.temp_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(Temp::open(&c).is_err());

    // A link leads to a place that somebody else chose.
    std::fs::remove_dir(&c.temp_dir).unwrap();
    let other = dir.path().join("other");
    crate::tls::private_dir(&other).unwrap();
    std::os::unix::fs::symlink(&other, &c.temp_dir).unwrap();
    assert!(Temp::open(&c).is_err());

    c.temp_dir = dir.path().join("file");
    std::fs::write(&c.temp_dir, "").unwrap();
    assert!(Temp::open(&c).is_err());
}

/// M7
#[test]
fn what_a_crash_left_there_is_removed_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    Temp::open(&c).unwrap();
    std::fs::write(c.temp_dir.join("sr-vault-abc"), "old").unwrap();
    std::fs::write(c.temp_dir.join("other"), "").unwrap();
    Temp::open(&c).unwrap();
    assert!(c.temp_dir.join("other").exists());
    assert_eq!(files(&c.temp_dir), 1);
}

/// M8
#[test]
fn a_few_in_all_and_one_for_each_person() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    let temp = Temp::open(&c).unwrap();
    let mut held: Vec<_> = (0..JOBS)
        .map(|n| temp.begin(Kind::Export, &n.to_string()).unwrap())
        .collect();
    assert_eq!(code(temp.begin(Kind::Export, "0")), "conflict");
    assert_eq!(code(temp.begin(Kind::Export, "x")), "overloaded");
    // The other kind has places of its own.
    held.push(temp.begin(Kind::Upload, "0").unwrap());
    drop(held.remove(0));
    assert_eq!(code(temp.begin(Kind::Export, "x")), "");
    drop(held);
    assert!(temp.state().running.is_empty());
    assert_eq!(files(&c.temp_dir), 0);
}

/// M9
#[test]
fn the_space_has_an_end_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(dir.path());
    c.temp_bytes = 1024 * 1024;
    let temp = Temp::open(&c).unwrap();
    let part = vec![0; 256 * 1024];
    let begin = |kind, who| temp.begin(kind, who).unwrap();
    let mut a = begin(Kind::Export, "a");
    a.write_all(&part).unwrap();
    a.write_all(&part).unwrap();
    // Half of all is the most for one export.
    let e = a.write_all(&[0]).unwrap_err();
    assert!(a.full());
    assert_eq!(broken(e).code, "too_much");
    let mut b = begin(Kind::Upload, "a");
    b.write_all(&part).unwrap();
    b.write_all(&part).unwrap();
    assert!(b.write_all(&[0]).is_err());
    assert_eq!(temp.used(), 1024 * 1024);
    drop(a);
    b.write_all(&part).unwrap();
    drop(b);
    assert_eq!(temp.used(), 0);

    c.limits.download_ms = 1;
    let temp = Temp::open(&c).unwrap();
    let mut late = temp.begin(Kind::Export, "a").unwrap();
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(broken(late.write_all(&[0]).unwrap_err()).status, 408);
}

/// M13
#[test]
fn a_backup_that_comes_back_is_not_counted_here_but_leaves_the_reserve() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(dir.path());
    (c.temp_bytes, c.disk_reserve_mib) = (1024 * 1024, 0);
    let temp = Temp::open(&c).unwrap();
    let mut file = temp.begin(Kind::Restore, "a").unwrap();
    assert_eq!(code(temp.begin(Kind::Restore, "a")), "conflict");
    file.write_all(&vec![0; 3 * 1024 * 1024]).unwrap();
    assert_eq!((temp.used(), files(&c.temp_dir)), (0, 0));
    assert_eq!(file.path().parent(), Some(c.data_dir.as_path()));
    assert_eq!(broken(file.expect(u64::MAX).unwrap_err()).code, "disk_full");
    drop(file);
    assert_eq!(files(&c.data_dir), 0);

    c.disk_reserve_mib = 1 << 40;
    let temp = Temp::open(&c).unwrap();
    assert_eq!(code(temp.begin(Kind::Restore, "a")), "disk_full");
    assert!(temp.state().running.is_empty());
}

/// M10
#[tokio::test]
async fn a_file_goes_out_whole_and_gives_everything_back_at_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    let temp = Temp::open(&c).unwrap();
    let limiter = Limiter::new(&c.limits);
    for size in [0, 1, 64 * 1024, 200_001] {
        let want: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let mut file = temp.begin(Kind::Export, "a").unwrap();
        file.write_all(&want).unwrap();
        let place = limiter.enter(Pool::Ui, "192.0.2.1".parse().unwrap());
        let (said, out) = file.outgoing(Some(Arc::new(place.unwrap()))).unwrap();
        assert_eq!(said, size as u64);
        let mut body = FileBody::new(out);
        assert_eq!(limiter.pool(Pool::Ui).used(), 1);
        let mut got = Vec::new();
        while let Some(frame) = body.frame().await {
            got.extend(frame.unwrap().into_data().unwrap());
        }
        assert!(got == want, "{size}");
        // The body is still there, as when hyper waits for the last bytes to go.
        assert_eq!((limiter.pool(Pool::Ui).used(), temp.used()), (0, 0));
        assert_eq!(files(&c.temp_dir), 0);
    }
}

/// M11
#[tokio::test]
async fn a_file_that_is_too_slow_ends_with_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(dir.path());
    c.limits.download_ms = 300;
    let temp = Temp::open(&c).unwrap();
    let mut file = temp.begin(Kind::Export, "a").unwrap();
    file.write_all(&vec![7; 200_000]).unwrap();
    let mut body = FileBody::new(file.outgoing(None).unwrap().1);
    body.frame().await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!((temp.used(), files(&c.temp_dir)), (0, 0));
    assert!(body.frame().await.unwrap().is_err());
}
