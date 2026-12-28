//! In-memory API with made-up data, for work on the screens and for screenshots. Never part of a release build.
//! ?mock=setup | sealed | signin | empty | error | noperm | offline | confirm | damaged | compared | auto | autosaml | onlysso | mslink | mskey | onlylocal | msoff | mstested | msfail | msnoway | lateclock | slowrestart in the address chooses the situation.
mod answer;
mod auth;
mod data;
mod extra;
mod probe;
mod ready;
mod second;
mod setup;

use crate::api::{Answer, Fail, Verb};
use data::Store;
use std::cell::{Cell, RefCell};
use zeroize::Zeroizing;

thread_local! { static STORE: RefCell<Option<Store>> = const { RefCell::new(None) }; }

thread_local! { static SENT: RefCell<Vec<(String, String)>> = const { RefCell::new(vec![]) }; }
/// What the page sent to addresses that begin like this, one body a line. An empty one was sent without a body.
fn sent(start: &str) -> String {
    let bodies = |all: &Vec<(String, String)>| {
        let found = all.iter().filter(|(path, _)| path.starts_with(start));
        found.map(|(_, body)| format!("{body}\n")).collect()
    };
    SENT.with(|s| bodies(&s.borrow()))
}

thread_local! { static AHEAD: Cell<i64> = const { Cell::new(0) }; }

/// How far the clock of the page was moved, so that a test need not wait for a countdown.
pub fn ahead() -> i64 {
    AHEAD.with(Cell::get)
}
fn later(ms: i64) {
    AHEAD.with(|a| a.set(a.get() + ms));
}

thread_local! { static EVERY_PART: Cell<bool> = const { Cell::new(true) }; }
/// False with "parts=release" in the address: then the page has what a release has.
pub fn every_part() -> bool {
    EVERY_PART.with(Cell::get)
}

/// Reads the situation before the page tidies its address.
pub fn open() {
    EVERY_PART.with(|e| e.set(param("parts") != "release"));
    probe::open();
    let now = crate::util::pc_now();
    STORE.with(|s| *s.borrow_mut() = Some(Store::new(&scene(), now)));
}

fn scene() -> String {
    param("mock")
}

fn param(name: &str) -> String {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    search
        .trim_start_matches('?')
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
        .unwrap_or_default()
        .to_owned()
}

pub async fn exchange(verb: Verb, path: &str, json: &str) -> Answer {
    SENT.with(|s| s.borrow_mut().push((path.to_owned(), json.to_owned())));
    // Long enough to see the loading state.
    let wait = js_sys::Promise::new(&mut |done, _| {
        if let Some(w) = web_sys::window()
            && w.set_timeout_with_callback_and_timeout_and_arguments_0(&done, 120)
                .is_err()
        {
            leptos::logging::warn!("no timer");
        }
    });
    if wasm_bindgen_futures::JsFuture::from(wait).await.is_err() {
        return Err(Fail::new("offline"));
    }
    let now = crate::util::pc_now();
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        let store = s.get_or_insert_with(|| Store::new(&scene(), now));
        if store.scene == "offline" {
            return Err(Fail::new("offline"));
        }
        // The server ends: asked about the restore, the old one says once that it is done; then nothing answers for
        // a moment, then the new one does.
        if store.second.away > 0 {
            if !(matches!(verb, Verb::Get) && path.ends_with("/restore")) {
                return Err(Fail::new("offline"));
            }
            store.second.away = store.second.away.saturating_sub(1);
            if store.second.away < second::AWAY - 1 && store.second.away > 0 {
                return Err(Fail::new("offline"));
            }
        }
        let (status, body) = store.handle(verb, path, json, now);
        Ok((status, Zeroizing::new(body.into_bytes())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sv_types::admin::{BackupInfo, BackupSettings};
    use sv_types::*;

    const NOW: i64 = 1_800_000_000_000;

    fn call<T: serde::de::DeserializeOwned>(
        s: &mut Store,
        verb: Verb,
        path: &str,
        body: serde_json::Value,
    ) -> Result<T, String> {
        let (status, text) = s.handle(verb, path, &body.to_string(), NOW);
        if status >= 300 {
            return Err(crate::api::classify(status, text.as_bytes()).code);
        }
        crate::api::decode(text.as_bytes()).map_err(|e| format!("{path}: {e:?}"))
    }
    fn get<T: serde::de::DeserializeOwned>(s: &mut Store, path: &str) -> Result<T, String> {
        call(s, Verb::Get, path, serde_json::Value::Null)
    }

    #[test]
    fn every_page_gets_its_type() -> Result<(), String> {
        let s = &mut Store::new("", NOW);
        get::<Status>(s, "/status")?;
        get::<Me>(s, "/auth/me")?;
        get::<AuthMethods>(s, "/auth/methods")?;
        get::<Brand>(s, "/brand")?;
        get::<Dashboard>(s, "/dashboard")?;
        get::<Page<Approval>>(s, "/approvals")?;
        get::<Page<Machine>>(s, "/machines")?;
        get::<Page<RotationTarget>>(s, "/rotation-targets")?;
        get::<Page<AuditRecord>>(s, "/audit?action=secret.reveal")?;
        get::<ChainReport>(s, "/audit/verify")?;
        get::<Page<ChangeRequest>>(s, "/changes")?;
        get::<Page<Person>>(s, "/people")?;
        get::<Page<Grant>>(s, "/grants")?;
        get::<Page<LocalAccount>>(s, "/local-accounts")?;
        get::<UpdateInfo>(s, "/update")?;
        get::<Vec<BackupInfo>>(s, "/backups")?;
        get::<Vec<Folder>>(s, "/folders")?;
        get::<SamlSettings>(s, "/settings/saml")?;
        get::<LdapSettings>(s, "/settings/ldap")?;
        get::<SessionSettings>(s, "/settings/session")?;
        get::<NtpSettings>(s, "/settings/ntp")?;
        get::<FirewallSettings>(s, "/settings/firewall")?;
        get::<SyslogSettings>(s, "/settings/syslog")?;
        get::<BackupSettings>(s, "/settings/backup")?;
        get::<NetworkState>(s, "/settings/network")?;
        get::<MicrosoftStatus>(s, "/settings/microsoft")?;
        get::<Page<MicrosoftLinkInfo>>(s, "/auth/microsoft/links")?;
        get::<SsoSettings>(s, "/settings/sso")?;
        get::<Page<MicrosoftKeyInfo>>(s, "/auth/microsoft/keys")?;
        get::<Readiness>(s, "/readiness")?;
        get::<TlsInfo>(s, "/tls")?;
        let all: Page<SecretMeta> = get(s, "/secrets?limit=200")?;
        for m in all.items {
            get::<Vec<VersionInfo>>(s, &format!("/secrets/{}/versions", m.id))?;
            get::<Option<RotationConfig>>(s, &format!("/secrets/{}/rotation", m.id))?;
        }
        Ok(())
    }

    #[test]
    fn a_reveal_needs_what_the_secret_asks_for() -> Result<(), String> {
        let s = &mut Store::new("", NOW);
        let all: Page<SecretMeta> = get(s, "/secrets?limit=200")?;
        let find = |f: &dyn Fn(&SecretMeta) -> bool| {
            all.items
                .iter()
                .find(|m| f(m))
                .cloned()
                .ok_or("no such sample")
        };
        let ask = |m: &SecretMeta, reason: Option<&str>| serde_json::json!({ "fields": m.fields, "reason": reason, "version": null });
        let mut reveal = |m: &SecretMeta, reason| {
            call::<Revealed>(
                s,
                Verb::Post,
                &format!("/secrets/{}/reveal", m.id),
                ask(m, reason),
            )
        };
        let plain = find(&|m| {
            !m.require_reason && !m.require_approval && m.sensitivity == Sensitivity::Normal
        })?;
        assert_eq!(reveal(&plain, None)?.values.len(), plain.fields.len());
        let with_reason = find(&|m| {
            m.require_reason && !m.require_approval && m.sensitivity != Sensitivity::Critical
        })?;
        assert_eq!(reveal(&with_reason, None), Err("reason_required".into()));
        assert!(reveal(&with_reason, Some("a long reason")).is_ok());
        let two = find(&|m| m.require_approval)?;
        assert_eq!(
            reveal(&two, Some("a long reason")),
            Err("approval_required".into())
        );
        let critical = find(&|m| m.sensitivity == Sensitivity::Critical && !m.require_approval)?;
        assert_eq!(
            reveal(&critical, Some("a long reason")),
            Err("step_up_required".into())
        );
        Ok(())
    }

    #[test]
    fn after_many_wrong_codes_two_in_a_row_are_needed() -> Result<(), String> {
        let s = &mut Store::new("signin", NOW);
        let mut send = |code: &str, next: Option<&str>| {
            let body = serde_json::json!({ "ticket": "t", "code": code, "next_code": next });
            call::<Me>(s, Verb::Post, "/auth/totp", body).map(|m| m.wrong_codes)
        };
        assert_eq!(send("111111", None), Err("two_codes_needed".into()));
        assert_eq!(send("111111", Some("000000")), Err("bad_code".into()));
        assert_eq!(send("111111", Some("222222")), Ok(3));
        assert_eq!(send("222222", None), Ok(0));
        // The number is told once, not with every refresh.
        assert_eq!(get::<Me>(s, "/auth/me")?.wrong_codes, 0);
        Ok(())
    }

    #[test]
    fn one_run_at_a_time_and_a_changed_key_is_not_accepted() -> Result<(), String> {
        let s = &mut Store::new("", NOW);
        let all = serde_json::json!({ "checks": [], "targets": [] });
        let run: ReadinessRun = call(s, Verb::Post, "/readiness/run", all.clone())?;
        let second: Result<ReadinessRun, _> = call(s, Verb::Post, "/readiness/run", all);
        assert_eq!(second.map(|r| r.id), Err("conflict".into()));
        let same: ReadinessRun = get(s, &format!("/readiness/runs/{}", run.id))?;
        assert_eq!(same.state, ReadinessRunState::Running);

        let with = |fingerprint: &str, code: &str| serde_json::json!({ "fingerprint": fingerprint, "accept": true, "code": code });
        let decide = |fingerprint: &str| with(fingerprint, "654321");
        let path = "/auth/microsoft/keys/made-up-key-3";
        let no: Result<(), _> = call(s, Verb::Post, path, decide("x"));
        assert_eq!(no, Err("step_up_required".into()));
        call::<Me>(
            s,
            Verb::Post,
            "/auth/step-up",
            serde_json::json!({ "code": "123456" }),
        )?;
        let no: Result<(), _> = call(s, Verb::Post, path, decide("x"));
        assert_eq!(no, Err("conflict".into()));
        let keys: Page<MicrosoftKeyInfo> = get(s, "/auth/microsoft/keys")?;
        let print = keys.items[0].fingerprint.clone();
        let no: Result<(), _> = call(s, Verb::Post, path, with(&print, "000000"));
        assert_eq!(no, Err("bad_code".into()));
        call::<()>(s, Verb::Post, path, decide(&print))
    }

    #[test]
    fn microsoft_is_switched_on_only_after_a_test_and_with_a_way_back() -> Result<(), String> {
        let after = |scene: &str, enabled: bool| -> Result<bool, String> {
            let s = &mut Store::new(scene, NOW);
            let code = serde_json::json!({ "code": "123456" });
            call::<Me>(s, Verb::Post, "/auth/step-up", code)?;
            let now: MicrosoftStatus = get(s, "/settings/microsoft")?;
            let new = MicrosoftSettings {
                enabled,
                ..now.settings
            };
            let done: Result<MicrosoftStatus, String> =
                call(s, Verb::Put, "/settings/microsoft", serde_json::json!(new));
            done.map(|x| x.settings.enabled)
        };
        assert_eq!(after("mstested", true), Ok(true));
        assert_eq!(after("msoff", true), Err("conflict".into()));
        assert_eq!(after("msnoway", true), Err("conflict".into()));
        assert_eq!(after("", false), Ok(false));
        Ok(())
    }

    #[test]
    fn situations() {
        assert!(
            get::<Status>(&mut Store::new("setup", NOW), "/status").is_ok_and(|s| !s.initialised)
        );
        assert!(get::<Status>(&mut Store::new("sealed", NOW), "/status").is_ok_and(|s| s.sealed));
        assert_eq!(
            get::<Me>(&mut Store::new("signin", NOW), "/auth/me"),
            Err("unauthenticated".into())
        );
        assert!(
            get::<Page<SecretMeta>>(&mut Store::new("empty", NOW), "/secrets")
                .is_ok_and(|p| p.items.is_empty())
        );
        assert_eq!(
            get::<Dashboard>(&mut Store::new("error", NOW), "/dashboard"),
            Err("internal".into())
        );
        assert_eq!(
            get::<Page<Grant>>(&mut Store::new("noperm", NOW), "/grants"),
            Err("forbidden".into())
        );
        assert_eq!(
            get::<Page<Grant>>(&mut Store::new("", NOW), "/no-such-path"),
            Err("not_found".into())
        );
    }
}
