//! docs/tests/outside.md, O1 to O9: a fake SFTP server in memory.
use super::*;
use russh_sftp::protocol::{Attrs, Data, FileAttributes, Handle, SftpHandle, Status, Version};
use russh_sftp::server;
use std::sync::{Arc, Mutex};

#[derive(Default, Clone, Copy, PartialEq)]
enum Fault {
    #[default]
    None,
    DiskFull,
    Endless,
    Silent,
    NoRead,
}

#[derive(Default)]
struct Files {
    held: BTreeMap<String, Vec<u8>>,
    links: Vec<String>,
    removed: usize,
}

struct Fake {
    files: Arc<Mutex<Files>>,
    fault: Fault,
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

impl server::Handler for Fake {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _: u32,
        _: std::collections::HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let mut files = self.files.lock().map_err(|_| StatusCode::Failure)?;
        let taken = files.held.contains_key(&filename) || files.links.contains(&filename);
        if flags.contains(OpenFlags::WRITE) {
            if taken && flags.contains(OpenFlags::EXCLUDE) {
                return Err(StatusCode::Failure);
            }
            files.held.insert(filename.clone(), Vec::new());
        } else if self.fault == Fault::NoRead {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(Handle {
            id,
            handle: filename.into(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        if self.fault == Fault::DiskFull {
            return Err(StatusCode::Failure);
        }
        let mut files = self.files.lock().map_err(|_| StatusCode::Failure)?;
        let name = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let file = files.held.get_mut(&name).ok_or(StatusCode::NoSuchFile)?;
        let at = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        file.resize(at.max(file.len()), 0);
        file.splice(at..(at + data.len()).min(file.len()), data);
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        if self.fault == Fault::Endless {
            let data = vec![7; len as usize];
            return Ok(Data { id, data });
        }
        if self.fault == Fault::Silent {
            std::future::pending::<()>().await;
        }
        let files = self.files.lock().map_err(|_| StatusCode::Failure)?;
        let name = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let file = files.held.get(&name).ok_or(StatusCode::NoSuchFile)?;
        let at = usize::try_from(offset).map_err(|_| StatusCode::Failure)?;
        let rest = file
            .get(at..)
            .filter(|r| !r.is_empty())
            .ok_or(StatusCode::Eof)?;
        let data = rest.iter().take(len as usize).copied().collect();
        Ok(Data { id, data })
    }

    async fn close(&mut self, id: u32, _: SftpHandle) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let files = self.files.lock().map_err(|_| StatusCode::Failure)?;
        let mut attrs = FileAttributes::default();
        if files.links.contains(&path) {
            attrs.size = Some(4);
            attrs.permissions = Some(0o120_777);
        } else {
            let file = files.held.get(&path).ok_or(StatusCode::NoSuchFile)?;
            attrs.size = Some(file.len() as u64);
            attrs.permissions = Some(0o100_600);
        }
        Ok(Attrs { id, attrs })
    }

    async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Status, Self::Error> {
        let mut files = self.files.lock().map_err(|_| StatusCode::Failure)?;
        if files.held.contains_key(&to) || files.links.contains(&to) {
            return Err(StatusCode::Failure);
        }
        let data = files.held.remove(&from).ok_or(StatusCode::NoSuchFile)?;
        files.held.insert(to, data);
        Ok(ok(id))
    }

    async fn remove(&mut self, id: u32, _: String) -> Result<Status, Self::Error> {
        self.files.lock().map_err(|_| StatusCode::Failure)?.removed += 1;
        Ok(ok(id))
    }
}

async fn remote(fault: Fault, files: &Arc<Mutex<Files>>) -> Remote {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let files = files.clone();
    server::run(theirs, Fake { files, fault }).await;
    Remote::over(ours, "in", Duration::from_secs(2))
        .await
        .unwrap()
}

async fn put(remote: &Remote, name: &str, content: &[u8]) -> Result<bool, Failed> {
    let mut sha = Sha::new(&SHA256);
    sha.update(content);
    let sha256 = hex(sha.finish().as_ref());
    let mut data = std::io::Cursor::new(content.to_vec());
    remote
        .put(name, 1, &mut data, content.len() as u64, &sha256)
        .await
}

fn held(files: &Arc<Mutex<Files>>, name: &str) -> Option<Vec<u8>> {
    files.lock().unwrap().held.get(name).cloned()
}

/// O1
#[tokio::test]
async fn a_new_file_arrives_whole_and_a_second_time_changes_nothing() {
    let files = Arc::default();
    let r = remote(Fault::None, &files).await;
    let content = vec![3; 200_000];
    assert_eq!(put(&r, "a.svbak", &content).await, Ok(true));
    assert_eq!(put(&r, "a.svbak", &content).await, Ok(true));
    assert_eq!(held(&files, "in/a.svbak"), Some(content));
    assert_eq!(files.lock().unwrap().held.len(), 1);
}

/// O2
#[tokio::test]
async fn a_name_that_is_taken_is_never_written_over_and_nothing_is_removed() {
    let files: Arc<Mutex<Files>> = Arc::default();
    files
        .lock()
        .unwrap()
        .held
        .insert("in/a".into(), b"old".to_vec());
    let r = remote(Fault::None, &files).await;
    assert_eq!(put(&r, "a", b"new").await.unwrap_err().step, "rename");
    assert_eq!(held(&files, "in/a"), Some(b"old".to_vec()));
    assert_eq!(files.lock().unwrap().removed, 0);
}

/// O3
#[tokio::test]
async fn a_symlink_at_the_target_or_at_the_part_is_not_followed() {
    let files: Arc<Mutex<Files>> = Arc::default();
    files.lock().unwrap().links = vec!["in/a".into(), "in/b.1.part".into()];
    let r = remote(Fault::None, &files).await;
    assert_eq!(put(&r, "a", b"x").await.unwrap_err().step, "rename");
    assert_eq!(
        put(&r, "b", b"x").await.unwrap_err().step,
        "create the file"
    );
    assert!(files.lock().unwrap().held.is_empty());
}

/// O4
#[tokio::test]
async fn names_and_directories_with_dots_are_refused() {
    let files = Arc::default();
    let r = remote(Fault::None, &files).await;
    for name in ["../a", "a/b", "..", "", "a\nb"] {
        assert_eq!(put(&r, name, b"x").await.unwrap_err().step, "name");
    }
    assert!(!good_directory("a/../b"));
    assert!(good_directory("/upload/vault") && good_directory(""));
    let (ours, _theirs) = tokio::io::duplex(64);
    assert!(
        Remote::over(ours, "../x", Duration::from_secs(1))
            .await
            .is_err()
    );
}

/// O5
#[tokio::test]
async fn a_full_disk_says_so_and_leaves_no_file_of_the_final_name() {
    let files = Arc::default();
    let r = remote(Fault::DiskFull, &files).await;
    let e = put(&r, "a", &[1; 100_000]).await.unwrap_err();
    assert_eq!(e.step, "write");
    assert_eq!(held(&files, "in/a"), None);
}

/// O6
#[tokio::test]
async fn endless_data_and_silence_end() {
    for fault in [Fault::Endless, Fault::Silent] {
        let files = Arc::default();
        let r = remote(fault, &files).await;
        let e = put(&r, "a", b"four").await.unwrap_err();
        assert_eq!(e.step, "read back");
    }
}

/// O7
#[tokio::test]
async fn a_server_that_lets_nothing_be_read_keeps_the_file_unchecked() {
    let files = Arc::default();
    let r = remote(Fault::NoRead, &files).await;
    assert_eq!(put(&r, "a", b"four").await, Ok(false));
    // O11: its own file does not block it, another size still does.
    assert_eq!(put(&r, "a", b"four").await, Ok(false));
    assert_eq!(put(&r, "a", b"other").await.unwrap_err().step, "rename");
}

/// O8
#[tokio::test]
async fn the_test_writes_one_kibibyte_under_a_new_name() {
    let files: Arc<Mutex<Files>> = Arc::default();
    let r = remote(Fault::None, &files).await;
    assert_eq!(r.test(5).await, Ok(true));
    assert_eq!(
        held(&files, "in/sr-vault-test-5.bin").map(|f| f.len()),
        Some(1024)
    );
}

/// O9
#[test]
fn a_new_key_has_its_public_line_and_no_two_are_the_same() {
    let (a, line) = new_key().unwrap();
    let (b, _) = new_key().unwrap();
    assert_ne!(*a, *b);
    assert!(line.starts_with("ssh-ed25519 ") && line.ends_with(" sr-vault"));
    assert_eq!(public_line(&a), Some(line));
}

/// O10: a server with another host key gets no password and no byte.
#[tokio::test]
async fn nobody_signs_in_without_a_confirmed_key() {
    let place = Place {
        host: "127.0.0.1".into(),
        port: 1,
        user: "u".into(),
        directory: String::new(),
        host_key: String::new(),
        local: false,
    };
    let how = SignIn::Password(Secret::new("made-up".to_owned()));
    let e = Remote::connect(&place, how, Duration::from_secs(2)).await;
    assert_eq!(e.err().map(|e| e.step), Some("sign in"));
}
