//! From a verified sign-in to the actor that the policy and the audit know.
use std::net::IpAddr;
use sv_auth::Principal;
use sv_auth::session::Session;
use sv_core::{Actor, Context};
use sv_types::{ActorKind, AuthMethod, SubjectKind};

/// The id is the identity of the sign-in part ("saml:...", "ldap:...", "local:..."), which is never given to somebody
/// else and does not change when two identities are linked. So a link never takes or gives a grant. Whether two actors
/// are one person is asked with `People::same_or_unlinked_person`, never by comparing names.
#[must_use]
pub fn actor(p: &Principal) -> Actor {
    let mut a = match p.method {
        AuthMethod::Saml | AuthMethod::Ldap | AuthMethod::BreakGlass => {
            Actor::user(&p.id, &p.display, p.method)
        }
        _ => Actor::machine(machine_id(&p.id), &p.display, p.method),
    };
    match p.group_kind() {
        Some(SubjectKind::SamlGroup) => a.saml_groups.clone_from(&p.groups),
        Some(SubjectKind::LdapGroup) => a.ldap_groups.clone_from(&p.groups),
        _ => {}
    }
    a
}

/// "machine:ID" of the sign-in part is the plain ID of the machine list and of grants.
#[must_use]
pub fn machine_id(principal_id: &str) -> &str {
    principal_id
        .strip_prefix("machine:")
        .unwrap_or(principal_id)
}

/// Somebody who has not shown who they are. No grant can name the empty id.
#[must_use]
pub fn nobody() -> Actor {
    Actor {
        kind: ActorKind::User,
        id: String::new(),
        display: "unknown".into(),
        method: None,
        saml_groups: Vec::new(),
        ldap_groups: Vec::new(),
    }
}

#[must_use]
pub fn context(actor: Actor, ip: IpAddr, session_id: Option<&str>, request_id: &str) -> Context {
    Context {
        actor,
        source_ip: Some(ip.to_string()),
        session_id: session_id.map(str::to_owned),
        request_id: request_id.to_owned(),
    }
}

/// Work of the server itself that a request asked for.
#[must_use]
pub fn system_for(component: &str, of: &Context) -> Context {
    Context {
        actor: Actor::system(component),
        ..of.clone()
    }
}

/// The context of a request after its session is known.
#[must_use]
pub fn signed_in(of: &Context, session: &Session) -> Context {
    Context {
        actor: actor(&session.principal),
        session_id: Some(session.session_id.clone()),
        ..of.clone()
    }
}

/// The subject of a grant for groups and machines in the form that [`actor`] gives. People: [`crate::people::find`].
#[must_use]
pub fn subject(kind: SubjectKind, text: &str) -> String {
    let text = text.trim();
    match kind {
        SubjectKind::LdapGroup => sv_auth::ldap::group_key(text),
        SubjectKind::Machine => machine_id(text).to_lowercase(),
        SubjectKind::SamlGroup | SubjectKind::User => text.to_owned(),
    }
}

/// Begins the id of every break-glass account.
pub const LOCAL: &str = "local:";

/// Id of the actor that a break-glass account becomes.
#[must_use]
pub fn local_id(account_id: &str) -> String {
    format!("{LOCAL}{account_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(method: AuthMethod, id: &str) -> Principal {
        let login = "ann@corp.example".to_owned();
        Principal::new(
            id.into(),
            method,
            login,
            "Made Up".into(),
            vec!["g1".into()],
        )
    }

    #[test]
    fn a_link_changes_nothing_for_grants() {
        let mut p = person(AuthMethod::Saml, "saml:i|1");
        let before = actor(&p);
        p.person = "ldap:d|2".into();
        assert_eq!(actor(&p), before);
        assert_eq!(before.id, "saml:i|1");
    }

    #[test]
    fn groups_go_to_their_own_kind() {
        let a = actor(&person(AuthMethod::Saml, "saml:i|1"));
        assert_eq!((a.saml_groups.len(), a.ldap_groups.len()), (1, 0));
        let b = actor(&person(AuthMethod::Ldap, "ldap:d|2"));
        assert_eq!((b.saml_groups.len(), b.ldap_groups.len()), (0, 1));
        let c = actor(&person(AuthMethod::BreakGlass, &local_id("3")));
        assert!(c.saml_groups.is_empty() && c.ldap_groups.is_empty());
    }

    #[test]
    fn a_machine_is_known_by_its_plain_id() {
        let a = actor(&person(AuthMethod::MachineSecret, "machine:abc"));
        assert_eq!((a.kind, a.id.as_str()), (ActorKind::Machine, "abc"));
        assert_eq!(subject(SubjectKind::Machine, "machine:ABC"), "abc");
    }
}
