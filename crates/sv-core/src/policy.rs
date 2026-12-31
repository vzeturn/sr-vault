//! Who may do what. Pure functions over grants: deny by default, no I/O, no clock of its own.
use crate::model::Actor;
use std::collections::BTreeSet;
use sv_types::*;

pub const ALL_CAPABILITIES: [Capability; 6] = [
    Capability::List,
    Capability::Reveal,
    Capability::Use,
    Capability::Write,
    Capability::Rotate,
    Capability::Manage,
];

/// A secret name: path segments of ASCII letters, digits and `_ + = . @ -`, no empty, "." or ".." segment.
pub fn valid_name(name: &str) -> bool {
    let segment = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+=.@-".contains(&b))
    };
    name.len() <= 512 && name.split('/').all(segment)
}

/// Before a name in the folder of a grant: this one secret, and nothing below its name. No name can hold the mark, so
/// a version that does not know it finds a malformed folder and gives nothing.
const ONE: char = '#';

/// The folder of a grant that means one secret.
pub fn one_secret(name: &str) -> String {
    format!("{ONE}{name}")
}

/// The name in the folder of such a grant.
pub fn is_one_secret(folder: &str) -> Option<&str> {
    folder.strip_prefix(ONE)
}

/// A folder of a grant or filter: "/" for everything, a valid name, or a marked name for one secret.
pub fn valid_folder(folder: &str) -> bool {
    folder == "/" || valid_name(is_one_secret(folder).unwrap_or(folder))
}

/// True when `folder` is `name` itself or a parent of it, on whole segments. A malformed folder covers nothing.
pub fn covers(folder: &str, name: &str) -> bool {
    if !valid_folder(folder) || !valid_name(name) {
        return false;
    }
    if let Some(one) = is_one_secret(folder) {
        return one == name;
    }
    folder == "/"
        || name
            .strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The end instant itself is already over.
pub fn active(grant: &Grant, now: TimeMs) -> bool {
    grant.expires_at.is_none_or(|end| now < end)
}

/// Groups count only for people, machine grants only for machines.
pub fn names_actor(grant: &Grant, actor: &Actor) -> bool {
    let s = &grant.subject;
    if s.is_empty() {
        return false;
    }
    match (grant.subject_kind, actor.kind) {
        (SubjectKind::User, ActorKind::User) | (SubjectKind::Machine, ActorKind::Machine) => {
            *s == actor.id
        }
        (SubjectKind::SamlGroup, ActorKind::User) => actor.saml_groups.contains(s),
        (SubjectKind::LdapGroup, ActorKind::User) => {
            actor.ldap_groups.iter().any(|g| g.eq_ignore_ascii_case(s))
        }
        _ => false,
    }
}

/// The active grants of one actor, to test many names cheaply.
pub struct Rights<'a> {
    system: bool,
    grants: Vec<&'a Grant>,
}

impl<'a> Rights<'a> {
    pub fn new(grants: impl IntoIterator<Item = &'a Grant>, actor: &Actor, now: TimeMs) -> Self {
        let system = actor.kind == ActorKind::System;
        Self {
            system,
            grants: grants
                .into_iter()
                .filter(|g| !system && active(g, now) && names_actor(g, actor))
                .collect(),
        }
    }
    /// The server itself may do everything except show a value to a person.
    pub fn on(&self, name: &str) -> BTreeSet<Capability> {
        if self.system {
            return ALL_CAPABILITIES
                .into_iter()
                .filter(|c| *c != Capability::Reveal)
                .collect();
        }
        self.grants
            .iter()
            .filter(|g| covers(&g.folder, name))
            .flat_map(|g| g.capabilities.iter().copied())
            .collect()
    }
    /// Capabilities that reach all that a grant with this folder reaches, for giving such a grant. A right on one
    /// secret does not reach what is below its name.
    pub fn on_folder(&self, folder: &str) -> BTreeSet<Capability> {
        if let Some(one) = is_one_secret(folder) {
            return self.on(one);
        }
        if self.system && folder != "/" {
            return self.on(folder);
        }
        self.grants
            .iter()
            .filter(|g| is_one_secret(&g.folder).is_none())
            .filter(|g| (g.folder == "/" && folder == "/") || covers(&g.folder, folder))
            .flat_map(|g| g.capabilities.iter().copied())
            .collect()
    }
    /// System roles give no capability on secrets by themselves.
    pub fn roles(&self) -> BTreeSet<SystemRole> {
        self.grants.iter().filter_map(|g| g.system_role).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(folder: &str) -> Grant {
        Grant {
            id: String::new(),
            subject_kind: SubjectKind::User,
            subject: "u1".into(),
            subject_display: String::new(),
            folder: folder.into(),
            capabilities: vec![Capability::Manage],
            system_role: None,
            expires_at: None,
        }
    }

    /// May somebody with a right on `have` give one on `asked`?
    fn gives(have: &str, asked: &str) -> bool {
        let grant = on(have);
        let actor = Actor::user("u1", "", AuthMethod::Local);
        let rights = Rights::new([&grant], &actor, 0);
        rights.on_folder(asked).contains(&Capability::Manage)
    }

    #[test]
    fn a_marked_name_is_one_secret() {
        let one = one_secret("erp/db");
        assert!(valid_folder(&one));
        assert!(covers(&one, "erp/db"));
        for other in ["erp/db/before", "erp/db2", "erp", "#erp/db", "", "/"] {
            assert!(!covers(&one, other), "{other}");
        }
        for broken in [
            "#", "#/", "##erp/db", "#erp/", "#erp//db", "#../db", "erp/#db",
        ] {
            assert!(!valid_folder(broken), "{broken}");
            assert!(!covers(broken, "erp/db"), "{broken}");
        }
    }

    #[test]
    fn nobody_gives_more_than_they_reach() {
        assert!(gives("/", "/") && gives("/", "erp") && gives("/", "#erp/db"));
        assert!(gives("erp", "erp/db") && gives("erp", "#erp/db"));
        assert!(gives("#erp/db", "#erp/db"));
        // The folder with the name of the secret is wider than the secret.
        assert!(!gives("#erp/db", "erp/db") && !gives("#erp/db", "erp/db/x"));
        assert!(!gives("#erp/db", "#erp/db/x") && !gives("#erp/db", "/"));
        assert!(!gives("erp", "/") && !gives("erp", "#crm"));
    }
}
