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

/// A folder of a grant or filter: "/" for everything, or a valid name.
pub fn valid_folder(folder: &str) -> bool {
    folder == "/" || valid_name(folder)
}

/// True when `folder` is `name` itself or a parent of it, on whole segments. A malformed folder covers nothing.
pub fn covers(folder: &str, name: &str) -> bool {
    if !valid_folder(folder) || !valid_name(name) {
        return false;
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
    /// Capabilities that reach a whole folder, for giving grants on it.
    pub fn on_folder(&self, folder: &str) -> BTreeSet<Capability> {
        if folder != "/" {
            return self.on(folder);
        }
        self.grants
            .iter()
            .filter(|g| g.folder == "/")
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

    fn grant(kind: SubjectKind, subject: &str, folder: &str) -> Grant {
        Grant {
            id: String::new(),
            subject_kind: kind,
            subject: subject.into(),
            subject_display: String::new(),
            folder: folder.into(),
            capabilities: vec![Capability::Reveal],
            system_role: None,
            expires_at: None,
        }
    }
    fn can(g: &Grant, a: &Actor, name: &str) -> bool {
        Rights::new([g], a, 100)
            .on(name)
            .contains(&Capability::Reveal)
    }
    fn ann() -> Actor {
        Actor::user("u-ann", "Ann", AuthMethod::Saml)
    }

    #[test]
    fn whole_segments_only() {
        let g = grant(SubjectKind::User, "u-ann", "erp");
        for yes in ["erp", "erp/a", "erp/prod/sql"] {
            assert!(can(&g, &ann(), yes), "{yes}");
        }
        for no in [
            "erp2", "erp2/a", "erpx/a", "ERP/a", "er", "x/erp", "", "erp/", "erp//a", "erp/../b",
        ] {
            assert!(!can(&g, &ann(), no), "{no}");
        }
    }

    #[test]
    fn malformed_folders_cover_nothing() {
        for bad in ["", "erp/", "/erp", "erp//a", ".", "..", "e*", " ", "//"] {
            let g = grant(SubjectKind::User, "u-ann", bad);
            assert!(!can(&g, &ann(), "erp/a"), "{bad:?}");
        }
        assert!(can(
            &grant(SubjectKind::User, "u-ann", "/"),
            &ann(),
            "erp/a"
        ));
    }

    #[test]
    fn nothing_without_a_grant() {
        assert!(Rights::new([], &ann(), 0).on("erp/a").is_empty());
        assert!(Rights::new([], &ann(), 0).roles().is_empty());
    }

    #[test]
    fn ends_at_the_instant() {
        let mut g = grant(SubjectKind::User, "u-ann", "/");
        for (end, ok) in [(101, true), (100, false), (99, false)] {
            g.expires_at = Some(end);
            assert_eq!(can(&g, &ann(), "erp/a"), ok, "{end}");
        }
    }

    #[test]
    fn subject_kinds_do_not_mix() {
        let mut user = ann();
        user.saml_groups = vec!["dba".into()];
        user.ldap_groups = vec!["CN=Ops,DC=x".into()];
        let machine = Actor::machine("u-ann", "m", AuthMethod::MachineSecret);
        let mut fake = Actor::machine("m1", "m", AuthMethod::MachineSecret);
        fake.saml_groups = vec!["dba".into()];
        assert!(can(&grant(SubjectKind::SamlGroup, "dba", "/"), &user, "a"));
        assert!(can(
            &grant(SubjectKind::LdapGroup, "cn=ops,dc=X", "/"),
            &user,
            "a"
        ));
        assert!(can(
            &grant(SubjectKind::Machine, "u-ann", "/"),
            &machine,
            "a"
        ));
        for (kind, subject, actor) in [
            (SubjectKind::User, "u-ann", &machine),
            (SubjectKind::Machine, "u-ann", &user),
            (SubjectKind::SamlGroup, "dba", &fake),
            (SubjectKind::SamlGroup, "CN=Ops,DC=x", &user),
            (SubjectKind::LdapGroup, "dba", &user),
            (SubjectKind::User, "", &user),
            (SubjectKind::User, "dba", &user),
        ] {
            assert!(
                !can(&grant(kind, subject, "/"), actor, "a"),
                "{kind:?} {subject}"
            );
        }
    }

    #[test]
    fn roles_alone_and_the_system_cannot_reveal() {
        for role in [
            SystemRole::Owner,
            SystemRole::Admin,
            SystemRole::Operator,
            SystemRole::Auditor,
        ] {
            let mut g = grant(SubjectKind::User, "u-ann", "/");
            g.capabilities.clear();
            g.system_role = Some(role);
            let r = Rights::new([&g], &ann(), 0);
            assert!(r.on("erp/a").is_empty());
            assert!(r.roles().contains(&role));
        }
        let system = Rights::new([], &Actor::system("rotation"), 0);
        assert!(!system.on("a").contains(&Capability::Reveal));
        assert!(system.on("a").contains(&Capability::Use));
    }
}
