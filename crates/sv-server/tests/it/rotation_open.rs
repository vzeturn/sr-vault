//! Rotations that are not finished: what may be done with them, and who goes on with them. No server is reached.
use crate::people::Person;
use crate::rotation::login;
use crate::support::Server;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_core::{Context, NewVersion, SecretValues};
use sv_rotate::store::{RotationStore, StageChange, StoredRotation};
use sv_server::services::accounts::RunRow;
use sv_server::services::link::Link;
use sv_server::services::{LINK, RUN, Trusted, change, put, work};
use sv_types::{Capability, RotationState, ServiceState};

const HOUR: i64 = 3_600_000;

pub struct Bench {
    pub s: Server,
    pub owner: Person,
    pub service: String,
}
impl Bench {
    pub async fn new() -> Self {
        let s = Server::with_directory().await;
        let owner = s.owner().await;
        let all = [
            Capability::List,
            Capability::Reveal,
            Capability::Write,
            Capability::Rotate,
        ];
        s.give(&owner, "sql", &all);
        let admin = login(&s, "sql/admin", "made_up_admin");
        let trial = login(&s, "sql/trial", "made_up_trial");
        owner.step_up(&s).await;
        // `.test` never resolves.
        let service = json!({"name": "made-up", "driver": "mssql", "version": "2022",
            "way": "rotation_account", "instances": [{"host": "db.example.test", "port": 1433,
            "named_instance": null}], "options": {}, "admin_secret": admin,
            "trial_secret": trial, "revision": 0});
        let made = owner.post("/api/v1/services", &service).await.is(200);
        let service = made.json()["id"].as_str().unwrap().to_owned();
        // The worker says what it found at the start; only then is something left half done here.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        Self { s, owner, service }
    }
    /// A login with rotation on, bound as if it had been proven.
    pub fn bound(&self, name: &str, days: u32) -> String {
        let id = login(&self.s, &format!("sql/{name}"), name);
        let link = Link {
            service: self.service.clone(),
            account: name.into(),
            database: None,
            checked_at: Some(self.s.now()),
            checked_version: Some(1),
            epoch: 0,
            denied: false,
            held: false,
            config: Some(
                serde_json::from_value(json!({"driver": "mssql", "strategy": "single_user",
                "target_id": self.service, "interval_days": days, "window": null,
                "password_length": 32, "after_reveal": false}))
                .unwrap(),
            ),
            managed_since: self.s.now(),
            last_reveal: None,
        };
        self.write(LINK, &id, &link);
        id
    }
    /// The service as after a good check and a good trial.
    pub fn ready(&self) {
        let trust = json!({"instance": "db.example.test:1433", "kind": "certificate",
            "fingerprint": "0".repeat(64), "ca_subject": null, "not_after": null,
            "confirmed_by": "test", "confirmed_at": 0});
        let shown: sv_types::ServiceTrust = serde_json::from_value(trust).unwrap();
        let ctx = Context::system("test");
        change(self.s.app(), &ctx, &self.service, None, |row| {
            row.trust = vec![Trusted {
                shown: shown.clone(),
                ca_pem: None,
            }];
            (row.epoch, row.state) = (0, ServiceState::Ready);
            row.ready_for = Some(row.settings());
            Ok(())
        })
        .unwrap_or_else(|_| panic!("the service is not ready"));
    }
    fn write<T: serde::Serialize>(&self, collection: &str, id: &str, row: &T) {
        let op = put(collection, id, row, None).unwrap();
        let vault = &self.s.app().vault;
        vault
            .kv_write(&Context::system("test"), vec![op], Vec::new())
            .unwrap();
    }
    pub async fn load(&self, id: &str) -> StoredRotation {
        self.s.app().services.store.load(id).await.unwrap()
    }
    /// As the engine does it: the record knows the revision that its own commit makes.
    pub async fn commit(&self, id: &str, stored: &mut StoredRotation, change: StageChange) {
        stored.run.revision = stored.revision + 1;
        let store = &self.s.app().services.store;
        stored.revision = store
            .commit(id, stored.revision, &stored.run, change)
            .await
            .unwrap();
    }
    /// The change was sent, no answer came, and the proof failed too: the new value may be in force.
    pub async fn unanswered(&self, id: &str) -> StoredRotation {
        let mut stored = self.load(id).await;
        stored.run.state = RotationState::Set;
        stored.run.run_id = "run-1".into();
        stored.run.last_success = Some(self.s.now() - 48 * HOUR);
        let new = stored
            .current
            .clone()
            .unwrap()
            .with("password", "made-up-2");
        self.commit(id, &mut stored, StageChange::PutPending(new))
            .await;
        stored.run.state = RotationState::Failed;
        stored.run.failures = 1;
        stored.run.last_attempt = Some(self.s.now());
        stored.run.last_error = Some("unreachable".into());
        self.commit(id, &mut stored, StageChange::Keep).await;
        stored
    }
    async fn refuses_to_let_go(&self, id: &str) {
        let secret = format!("/api/v1/secrets/{id}");
        self.owner
            .delete(&format!("{secret}/rotation"))
            .await
            .fails(409, "rotation_running");
        let none = json!({"service_id": null, "options": {}});
        self.owner
            .post(&format!("{secret}/service"), &none)
            .await
            .fails(409, "rotation_running");
    }
    fn waiting(&self) -> u64 {
        work::counts(self.s.app()).unwrap().0
    }
    fn interrupted(&self) -> usize {
        let all = self.s.audit("rotation.run");
        let cut = |r: &&sv_types::AuditRecord| {
            r.details.get("problem").is_some_and(|p| p == "interrupted")
        };
        all.iter().filter(cut).count()
    }
}

/// Failed, but the value that waits may be the one in force: nobody lets go of it, and the timer goes on.
#[tokio::test]
async fn failed_with_a_value_that_may_be_live() {
    let b = Bench::new().await;
    for (name, days) in [("app_month", 30), ("app_never", 0)] {
        let id = b.bound(name, days);
        let mut stored = b.unanswered(&id).await;
        b.refuses_to_let_go(&id).await;
        assert_eq!(b.waiting(), 0, "{name}: not before the back-off");
        // The end of the run is known, so it was not cut off.
        work::look(b.s.app()).unwrap();
        assert_eq!(b.interrupted(), 0);
        let now = b.load(&id).await;
        assert_eq!(now.run.last_error.as_deref(), Some("unreachable"));

        stored.run.last_attempt = Some(b.s.now() - 12 * HOUR);
        b.commit(&id, &mut stored, StageChange::Keep).await;
        assert_eq!(b.waiting(), 1, "{name}: after the back-off");

        // No server has it: nothing is open any more, and it may be switched off.
        b.commit(&id, &mut stored, StageChange::AbandonPending)
            .await;
        assert_eq!(b.waiting(), 0, "{name}: after the end");
        b.owner
            .delete(&format!("/api/v1/secrets/{id}/rotation"))
            .await
            .is(204);
    }
}

/// A row of an older version does not say whether the value may be live: what was last seen decides.
#[tokio::test]
async fn failed_in_an_older_version() {
    let b = Bench::new().await;
    for (name, held, open) in [("app_one", "Unknown", true), ("app_two", "Old", false)] {
        let id = b.bound(name, 30);
        b.unanswered(&id).await;
        let item = b.s.app().vault.kv_get(RUN, &id).unwrap().unwrap();
        let mut row: Value = serde_json::from_slice(item.value.expose()).unwrap();
        row.as_object_mut().unwrap().remove("live");
        row["record"]["memos"] = json!([{"instance": "db.example.test:1433", "held": held}]);
        b.write(RUN, &id, &row);
        if open {
            b.refuses_to_let_go(&id).await;
        } else {
            b.owner
                .delete(&format!("/api/v1/secrets/{id}/rotation"))
                .await
                .is(204);
        }
    }
}

/// A failure before any value was made leaves nothing open.
#[tokio::test]
async fn failed_without_a_value() {
    let b = Bench::new().await;
    let id = b.bound("app_one", 30);
    let mut stored = b.load(&id).await;
    stored.run.state = RotationState::Failed;
    stored.run.last_error = Some("config".into());
    b.commit(&id, &mut stored, StageChange::Keep).await;
    b.owner
        .delete(&format!("/api/v1/secrets/{id}/rotation"))
        .await
        .is(204);
}

/// The mark on a run that was cut off is written by the vault: for the next run nobody edited the secret.
/// If somebody did, that stays to be seen.
#[tokio::test]
async fn a_mark_is_no_edit() {
    let b = Bench::new().await;
    for edited in [false, true] {
        let id = b.bound(if edited { "app_two" } else { "app_one" }, 30);
        let mut stored = b.load(&id).await;
        stored.run.state = RotationState::Pending;
        b.commit(&id, &mut stored, StageChange::Keep).await;
        if edited {
            let values = BTreeMap::from([
                ("username".to_owned(), "app_two".to_owned()),
                ("password".to_owned(), "made-up-3".to_owned()),
            ]);
            let new = NewVersion {
                values: SecretValues::new(values),
                stages: vec!["AWSCURRENT".into()],
                token: None,
            };
            let vault = &b.s.app().vault;
            vault
                .put_version(&Context::system("test"), &id, new, None)
                .unwrap();
        }
        b.refuses_to_let_go(&id).await;
        let marked = b.load(&id).await;
        assert_eq!(marked.run.last_error.as_deref(), Some("interrupted"));
        assert_eq!(marked.revision != marked.run.revision, edited);
    }
    assert_eq!(b.interrupted(), 2);
}

/// A run that cannot be read is said, not passed over, and does not keep the timer from the others.
#[tokio::test]
async fn a_run_that_cannot_be_read() {
    let b = Bench::new().await;
    let mut ids = [b.bound("app_one", 30), b.bound("app_two", 30)];
    ids.sort();
    for id in &ids {
        let mut stored = b.load(id).await;
        stored.run.state = RotationState::Pending;
        b.commit(id, &mut stored, StageChange::Keep).await;
    }
    // It names a value that is not there.
    let ctx = Context::system("test");
    let vault = &b.s.app().vault;
    let item = vault.kv_get(RUN, &ids[0]).unwrap().unwrap();
    let mut row: RunRow = serde_json::from_slice(item.value.expose()).unwrap();
    row.retained.push(("gone".into(), 99));
    b.write(RUN, &ids[0], &row);
    let answer = b
        .owner
        .delete(&format!("/api/v1/secrets/{}/rotation", ids[0]))
        .await;
    assert_eq!(answer.status, 500);
    work::look(b.s.app()).unwrap();
    assert_eq!(b.interrupted(), 1, "the other one is said");

    // Only a deleted secret is left as it is.
    vault.delete_secret(&ctx, &ids[0], None).unwrap();
    work::look(b.s.app()).unwrap();
    assert_eq!(b.interrupted(), 1);
}
