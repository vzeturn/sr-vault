//! "Use in code" of the made-up vault: the sample, and the applications that read a secret.
use super::answer::{Out, ok};
use super::data::Store;
use sv_samples::{Engine, Lang, Way};
use sv_types::*;

impl Store {
    pub fn sample<'a>(&self, i: usize, q: impl Fn(&str) -> &'a str) -> Out {
        let m = &self.secrets[i];
        let fields: Vec<&str> = m.fields.iter().map(String::as_str).collect();
        let engine = m.rotation.as_ref().and_then(|r| Engine::of(r.driver));
        let made = sv_samples::sample(&sv_samples::Request {
            lang: Lang::from_key(q("lang")).ok_or((400, "invalid"))?,
            way: Way::from_key(q("way")).ok_or((400, "invalid"))?,
            kind: m.kind,
            engine: engine.or(Engine::from_key(q("engine"))),
            origin: "https://vault.corp.example",
            name: &m.name,
            fields: &fields,
            rotating: m.rotation.is_some(),
        })
        .map_err(|why| (409, why.key()))?;
        ok(&SecretSample {
            file: made.file,
            code: made.code,
            install: made.install,
            notes: made.notes.iter().map(|n| n.key().to_owned()).collect(),
        })
    }

    pub fn uses(&self, i: usize) -> Out {
        let name = &self.secrets[i].name;
        let may: Vec<&str> = self
            .grants
            .iter()
            .filter(|g| g.subject_kind == SubjectKind::Machine)
            .filter(|g| {
                let below = name.strip_prefix(g.folder.as_str());
                g.folder.strip_prefix('#') == Some(name)
                    || below.is_some_and(|r| r.is_empty() || r.starts_with('/'))
            })
            .map(|g| g.subject.as_str())
            .collect();
        let machines = self
            .machines
            .iter()
            .filter(|m| may.contains(&m.id.as_str()));
        let readers: Vec<SecretReader> = machines
            .map(|m| SecretReader {
                id: m.id.clone(),
                name: m.name.clone(),
                enabled: m.enabled,
                allowed_cidrs: m.allowed_cidrs.clone(),
                last_used: m.last_used,
            })
            .collect();
        let event = |n: i64, good: bool, action: &str, why: Option<&str>| SecretUse {
            time: crate::util::pc_now() - n * 60_000,
            who_id: readers.last().map(|r| r.id.clone()).unwrap_or_default(),
            who: readers.last().map(|r| r.name.clone()).unwrap_or_default(),
            kind: ActorKind::Machine,
            source_ip: Some("192.0.2.10".into()),
            action: action.into(),
            outcome: if good {
                Outcome::Success
            } else {
                Outcome::Denied
            },
            why: why.map(Into::into),
        };
        let mut events = if readers.is_empty() {
            Vec::new()
        } else {
            vec![
                event(1, true, "secret.use", None),
                event(1, true, "auth.machine", None),
                event(9, false, "auth.machine", Some("address_not_allowed")),
            ]
        };
        if let Some(me) = &self.me {
            events.push(SecretUse {
                who_id: me.id.clone(),
                who: me.display.clone(),
                kind: ActorKind::User,
                ..event(30, true, "secret.reveal", None)
            });
        }
        ok(&SecretUses {
            readers,
            events,
            more: false,
        })
    }
}
