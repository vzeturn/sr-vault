//! The TPM opens the vault after a restart (AU1..AU5 in docs/tests/sv-server.md). A made-up TPM stands for the real one.
use crate::people::Person;
use crate::support::{OWNER, PASSWORD, Reply, Server};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use sv_core::{AutoUnseal, AutoUnsealError, SecretBytes};

/// Keeps the keys and gives out numbers, as long as it is the same machine.
#[derive(Default)]
struct MadeUpTpm {
    keys: Mutex<Vec<Vec<u8>>>,
    other_machine: AtomicBool,
}
impl AutoUnseal for MadeUpTpm {
    fn seal(&self, root_key: &[u8]) -> Result<Vec<u8>, AutoUnsealError> {
        let mut keys = self.keys.lock().unwrap();
        keys.push(root_key.to_vec());
        Ok(vec![keys.len() as u8 - 1])
    }
    fn unseal(&self, blob: &[u8]) -> Result<SecretBytes, AutoUnsealError> {
        let keys = self.keys.lock().unwrap();
        let key = blob.first().and_then(|n| keys.get(usize::from(*n)));
        match self.other_machine.load(Ordering::SeqCst) {
            true => Err(AutoUnsealError),
            false => key.cloned().map(SecretBytes::new).ok_or(AutoUnsealError),
        }
    }
}

const PATH: &str = "/api/v1/settings/auto-unseal";

async fn state(s: &Server) -> (bool, bool, bool) {
    let r = s.client().get("/api/v1/status").await.is(200).json();
    let is = |n: &str| r[n].as_bool().unwrap();
    (is("sealed"), is("auto_unseal"), is("auto_unseal_possible"))
}

// AU1, AU2, AU3, AU4
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_switches_it_and_a_restart_shows_it() {
    let tpm = Arc::new(MadeUpTpm::default());
    let (a, b, c) = (tpm.clone(), tpm.clone(), tpm.clone());
    let s = Server::with_hooks(|_| {}, move |h| h.auto_unseal = Some(a)).await;
    let owner = s.owner().await;
    assert_eq!(state(&s).await, (false, false, true));

    // AU2: not without a fresh second factor.
    s.clock.advance(11 * 60_000);
    let refused = owner.put(PATH, &json!({"on": true})).await;
    refused.fails(403, "step_up_required");
    assert!(!state(&s).await.1);

    owner.step_up(&s).await;
    owner.put(PATH, &json!({"on": true})).await.is(200);
    owner.put(PATH, &json!({"on": false})).await.is(200);
    assert_eq!(state(&s).await, (false, false, true));
    owner.put(PATH, &json!({"on": true})).await.is(200);

    // AU1
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(b)).await;
    assert_eq!(state(&s).await, (false, true, true));

    // AU3: another machine opens nothing.
    tpm.other_machine.store(true, Ordering::SeqCst);
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(c)).await;
    assert_eq!(state(&s).await, (true, true, true));

    // AU4: without any TPM it stays closed.
    let s = s.again().await;
    assert_eq!(state(&s).await, (true, true, false));
}

// AU8
#[tokio::test(flavor = "multi_thread")]
async fn attack_a_server_that_starts_again_does_not_undo_a_seal_by_hand() {
    let tpm = Arc::new(MadeUpTpm::default());
    let (a, b, c) = (tpm.clone(), tpm.clone(), tpm);
    let s = Server::with_hooks(|_| {}, move |h| h.auto_unseal = Some(a)).await;
    let owner = s.owner().await;
    owner.put(PATH, &json!({"on": true})).await.is(200);
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(b)).await;
    assert_eq!(state(&s).await, (true, true, true));

    // The machine starts again: its memory is empty.
    std::fs::remove_file(sv_server::temp::sealed_by_hand(&s.app().config)).unwrap();
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(c)).await;
    assert_eq!(state(&s).await, (false, true, true));
}

// A17
#[tokio::test(flavor = "multi_thread")]
async fn attack_a_session_from_before_a_seal_by_hand_is_dead() {
    const ME: &str = "/api/v1/auth/me";
    let tpm = Arc::new(MadeUpTpm::default());
    let (a, b, c) = (tpm.clone(), tpm.clone(), tpm);
    let s = Server::with_hooks(|_| {}, move |h| h.auto_unseal = Some(a)).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let first = s.enrol("local", OWNER, PASSWORD, &code).await;
    first.put(PATH, &json!({"on": true})).await.is(200);
    let again = |p: &Person, s: &Server, r: &Reply| Person::from(&s.client(), r, p.totp.clone());

    // A restart alone ends nothing.
    let r = s.sign_in("local", OWNER, PASSWORD, &first).await.is(200);
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(b)).await;
    let owner = again(&first, &s, &r);
    owner.get(ME).await.is(200);

    // Opened again with the shares.
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    assert!(!state(&s).await.0);
    owner.get(ME).await.fails(401, "unauthenticated");

    // Opened again by the TPM: the restart of the machine emptied its memory.
    let r = s.sign_in("local", OWNER, PASSWORD, &first).await.is(200);
    let owner = again(&first, &s, &r);
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    std::fs::remove_file(sv_server::temp::sealed_by_hand(&s.app().config)).unwrap();
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(c)).await;
    assert!(!state(&s).await.0);
    again(&first, &s, &r)
        .get(ME)
        .await
        .fails(401, "unauthenticated");

    // Once only: the sessions after it live.
    let r = s.sign_in("local", OWNER, PASSWORD, &first).await.is(200);
    let s = s.again().await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    again(&first, &s, &r).get(ME).await.is(200);
}

// A17
#[tokio::test(flavor = "multi_thread")]
async fn attack_a_seal_ends_the_sessions_also_when_the_disk_took_no_mark() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let first = s.enrol("local", OWNER, PASSWORD, &code).await;
    let r = s.sign_in("local", OWNER, PASSWORD, &first).await.is(200);
    first.post("/api/v1/seal", &json!({})).await.is(200);
    std::fs::remove_file(sv_server::setup::sessions_over_mark(
        &s.app().config.data_dir,
    ))
    .unwrap();

    let s = s.again().await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let before = Person::from(&s.client(), &r, first.totp.clone());
    before
        .get("/api/v1/auth/me")
        .await
        .fails(401, "unauthenticated");
    assert!(!sv_server::temp::sealed_by_hand(&s.app().config).exists());
}

// AU5
#[tokio::test(flavor = "multi_thread")]
async fn a_setup_with_the_tpm_opens_by_itself_and_one_without_is_refused() {
    let input = |s: &Server| {
        json!({ "setup_code": s.setup_code(), "shares": 5, "threshold": 3,
            "auto_unseal": true, "owner_username": OWNER, "owner_password": PASSWORD })
    };
    let s = Server::start().await;
    let r = s.client().post("/api/v1/init", &input(&s)).await.is(400);
    assert!(r.text().contains("TPM"));

    let tpm = Arc::new(MadeUpTpm::default());
    let (a, b) = (tpm.clone(), tpm);
    let s = Server::with_hooks(|_| {}, move |h| h.auto_unseal = Some(a)).await;
    let r = s.client().post("/api/v1/init", &input(&s)).await.is(200);
    let shares: Vec<String> = serde_json::from_value(r.json()["shares"].clone()).unwrap();
    s.shares("/api/v1/init/confirm", &shares[..3]).await;
    let s = s.again_with(|_| {}, move |h| h.auto_unseal = Some(b)).await;
    assert_eq!(state(&s).await, (false, true, true));
}
