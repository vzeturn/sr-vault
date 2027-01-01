//! Rotation: who may do what, and what is refused without any connection.
use crate::support::Server;
use serde_json::{Value, json};
use sv_core::Context;
use sv_rotate::store::{RotationStore, StageChange};
use sv_server::services::check::{ReportRow, report_key};
use sv_server::services::link::Link;
use sv_server::services::{LINK, REPORT, change, put, work};
use sv_types::{Capability, RotationState, SecretInput};

pub fn login(s: &Server, name: &str, username: &str) -> String {
    let input: SecretInput = serde_json::from_value(json!({
        "name": name, "kind": "login", "sensitivity": "normal", "description": "",
        "tags": {}, "expires_at": null, "require_reason": false, "require_approval": false,
        "values": {"username": username, "password": "Made-up-1!"},
    }))
    .unwrap();
    let ctx = Context::system("test");
    s.app()
        .vault
        .create_secret(&ctx, input, None)
        .unwrap()
        .meta
        .id
}

#[tokio::test]
async fn rights_and_refusals() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    let person = s.person("bob").await;
    s.give(
        &person,
        "sql",
        &[Capability::List, Capability::Reveal, Capability::Write],
    );
    s.give(
        &owner,
        "sql",
        &[
            Capability::List,
            Capability::Reveal,
            Capability::Write,
            Capability::Rotate,
        ],
    );
    let id = login(&s, "sql/app", "app_one");
    let trial = login(&s, "sql/trial", "made_up_trial");
    let barred = login(&s, "sql/barred", " [SA] ");
    let hidden = login(&s, "other/admin", "made_up_admin");

    let at = |end: &str| format!("/api/v1/secrets/{id}/{end}");
    let config = json!({"driver": "mssql", "strategy": "single_user", "target_id": "",
                        "interval_days": 30, "window": null, "password_length": 32,
                        "after_reveal": false});
    person.put(&at("rotation"), &config).await.is(403);
    person.delete(&at("rotation")).await.is(403);
    person.post(&at("rotate"), &json!({})).await.is(403);
    person
        .post(&at("service"), &json!({"service_id": null, "options": {}}))
        .await
        .is(403);
    person.get(&at("consumers")).await.is(403);
    let view: Value = person.get(&at("rotation")).await.is(200).json();
    assert_eq!(view["history"], json!([]));
    let view: Value = owner.get(&at("rotation")).await.is(200).json();
    assert_eq!(view["history"][0]["outcome"], "denied", "{view}");
    assert!(
        s.audit("rotation.on")
            .iter()
            .any(|r| r.actor_display.to_lowercase().contains("bob"))
    );
    owner
        .post(&at("rotate"), &json!({}))
        .await
        .fails(409, "no_service");

    owner.step_up(&s).await;
    // `.test` never resolves: no step below can reach any server.
    let mut service = json!({"name": "made-up", "driver": "webhook", "version": "2022",
        "way": "rotation_account", "instances": [{"host": "db.example.test", "port": 1433,
        "named_instance": null}], "options": {}, "admin_secret": id, "trial_secret": trial,
        "revision": 0});
    let all = "/api/v1/services";
    owner
        .post(all, &service)
        .await
        .fails(400, "kind_not_available");
    service["driver"] = json!("mssql");
    service["way"] = json!("own");
    owner
        .post(all, &service)
        .await
        .fails(400, "kind_not_available");
    service["way"] = json!("rotation_account");

    // A fixed name, written another way, is refused as the account of a trial.
    let mut refused = service.clone();
    refused["trial_secret"] = json!(barred);
    owner.post(all, &refused).await.fails(409, "denied");
    // A login that this person may not reveal is not sent to a server of their choice.
    let mut theft = service.clone();
    theft["admin_secret"] = json!(hidden);
    assert!(!owner.post(all, &theft).await.status.is_success());

    let made: Value = owner.post(all, &service).await.is(200).json();
    let one = format!("{all}/{}", made["id"].as_str().unwrap());
    // Active Directory is a kind that can be chosen; nothing is trusted there either.
    let mut directory = service.clone();
    directory["name"] = json!("made-up directory");
    directory["driver"] = json!("active_directory");
    directory["instances"] =
        json!([{"host": "dc.example.test", "port": 636, "named_instance": null}]);
    owner.post(all, &directory).await.is(200);
    // Nothing is trusted yet: a probe only reports, no step signs in.
    owner
        .post(&format!("{one}/probe"), &json!({}))
        .await
        .is(200);
    for step in ["check", "trial"] {
        owner
            .post(&format!("{one}/{step}"), &json!({}))
            .await
            .fails(409, "service_not_ready");
    }
    let trust = json!({"instance": "db.example.test:1433", "fingerprint": "00", "ca_pem": null});
    owner
        .post(&format!("{one}/trust"), &trust)
        .await
        .fails(409, "unreachable");
    let mut changed = service.clone();
    changed["revision"] = made["revision"].clone();
    changed["admin_secret"] = json!(hidden);
    assert!(!owner.put(&one, &changed).await.status.is_success());
    owner.delete(&one).await.is(204);

    let names = json!({"denied_accounts": ["kept_out"]});
    let list = "/api/v1/rotation/denied";
    owner.put(list, &names).await.is(200);
    let kept = owner.get(list).await.json().to_string();
    assert!(kept.contains("\"kept_out\""), "{kept}");
}

/// What was cut off with the process is said at the next thing that looks, and only once.
#[tokio::test]
async fn stopped_work_is_said() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    s.give(
        &owner,
        "sql",
        &[
            Capability::List,
            Capability::Reveal,
            Capability::Write,
            Capability::Rotate,
        ],
    );
    let id = login(&s, "sql/app", "app_one");
    let trial = login(&s, "sql/trial", "made_up_trial");
    owner.step_up(&s).await;
    let service = json!({"name": "made-up", "driver": "mssql", "version": "2022",
        "way": "rotation_account", "instances": [{"host": "db.example.test", "port": 1433,
        "named_instance": null}], "options": {}, "admin_secret": id, "trial_secret": trial,
        "revision": 0});
    let made: Value = owner
        .post("/api/v1/services", &service)
        .await
        .is(200)
        .json();
    let service = made["id"].as_str().unwrap().to_owned();
    // The worker says what it found at the start; only then is something left half done here.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    let app = s.app();
    let ctx = Context::system("test");
    let link = Link {
        service: service.clone(),
        account: "app_one".into(),
        database: None,
        checked_at: Some(s.now()),
        checked_version: Some(1),
        epoch: 0,
        denied: false,
        held: false,
        config: None,
        managed_since: s.now(),
        last_reveal: None,
    };
    let link = Link {
        config: Some(
            serde_json::from_value(json!({"driver": "mssql", "strategy": "single_user",
            "target_id": service, "interval_days": 30, "window": null, "password_length": 32,
            "after_reveal": false}))
            .unwrap(),
        ),
        ..link
    };
    let op = put(LINK, &id, &link, None).unwrap();
    app.vault.kv_write(&ctx, vec![op], Vec::new()).unwrap();
    let mut stored = app.services.store.load(&id).await.unwrap();
    stored.run.state = RotationState::Pending;
    app.services
        .store
        .commit(&id, stored.revision, &stored.run, StageChange::Keep)
        .await
        .unwrap();

    let secret = format!("/api/v1/secrets/{id}");
    for _ in 0..2 {
        owner
            .delete(&format!("{secret}/rotation"))
            .await
            .fails(409, "rotation_running");
        owner
            .post(
                &format!("{secret}/service"),
                &json!({"service_id": null, "options": {}}),
            )
            .await
            .fails(409, "rotation_running");
    }
    let stored = app.services.store.load(&id).await.unwrap();
    assert_eq!(stored.run.last_error.as_deref(), Some("interrupted"));
    let said = |action: &str| {
        let all = s.audit(action);
        let cut = |d: &std::collections::BTreeMap<String, String>| {
            d.get("problem").is_some_and(|p| p == "interrupted")
        };
        all.iter().filter(|r| cut(&r.details)).count()
    };
    assert_eq!(said("rotation.run"), 1);
    let view: Value = owner
        .get(&format!("{secret}/rotation"))
        .await
        .is(200)
        .json();
    assert_eq!(view["history"][0]["action"], "rotation.run", "{view}");
    assert_eq!(view["history"][0]["problem"], "interrupted");

    // A trial that was open when the process ended. Nothing was checked, so nothing is tried again.
    let report: ReportRow = ReportRow {
        shown: serde_json::from_value(json!({"id": "r1", "kind": "trial", "passed": false,
            "state": "prepared", "by": "test", "started_at": s.now(), "finished_at": 0,
            "instances": [{"instance": "db.example.test:1433", "server_version": null,
            "duration_ms": 0, "lines": []}]}))
        .unwrap(),
        trial: None,
        settings: String::new(),
    };
    let op = put(REPORT, &report_key(&service, "r1"), &report, None).unwrap();
    app.vault.kv_write(&ctx, vec![op], Vec::new()).unwrap();
    change(app, &ctx, &service, None, |r| {
        r.open_trial = Some("r1".into());
        Ok(())
    })
    .unwrap();
    {
        let _running = app.services.service_alone(&service).unwrap();
        work::look(app).unwrap();
        assert_eq!(said("service.trial"), 0);
    }
    work::look(app).unwrap();
    work::look(app).unwrap();
    let all = format!("/api/v1/services/{service}/reports");
    let reports: Value = owner.get(&all).await.is(200).json();
    let lines = reports["items"][0]["instances"][0]["lines"]
        .as_array()
        .unwrap();
    assert_eq!(lines.len(), 1, "{reports}");
    assert_eq!(lines[0]["code"], "interrupted");
    assert_eq!(lines[0]["state"], "warning");
    assert_eq!(said("service.trial"), 1);
}
