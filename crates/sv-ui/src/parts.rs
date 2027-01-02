//! Which parts of the interface this release has. This is the only place that decides it: menus, pages, buttons, addresses and
//! calls to the server all ask here. A part goes on together with its routes; tests/rotation.rs compares both.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    /// Changing passwords at their target system.
    Rotation,
    /// Accounts of services that take their password from the vault.
    Services,
    /// Code samples for applications.
    Samples,
    /// The check of the environment, with the recommendations that follow from it.
    Readiness,
    /// Sign-in with an app registration in Microsoft Entra.
    Microsoft,
    Network,
    Clock,
    Firewall,
    Certificate,
    Update,
    Backup,
    Restore,
    /// New recovery shares.
    Rekey,
}

pub const ALL: [Part; 13] = [
    Part::Rotation,
    Part::Services,
    Part::Samples,
    Part::Readiness,
    Part::Microsoft,
    Part::Network,
    Part::Clock,
    Part::Firewall,
    Part::Certificate,
    Part::Update,
    Part::Backup,
    Part::Restore,
    Part::Rekey,
];

/// True when this release has the part.
pub const fn released(p: Part) -> bool {
    match p {
        // Not in 0.1.0.
        Part::Services => false,
        Part::Rotation
        | Part::Readiness
        | Part::Samples
        | Part::Microsoft
        | Part::Network
        | Part::Certificate
        | Part::Backup
        | Part::Restore => true,
        // The server has no route for them yet.
        Part::Clock | Part::Firewall | Part::Update | Part::Rekey => false,
    }
}

/// What the pages ask. The made-up API shows every part, so that work on the others goes on; with
/// "?parts=release" it shows what a release has. A release build cannot do that.
#[cfg(not(feature = "mock"))]
pub const fn on(p: Part) -> bool {
    released(p)
}
#[cfg(feature = "mock")]
pub fn on(p: Part) -> bool {
    released(p) || crate::mock::every_part()
}

/// For things that belong to no part, too.
pub fn has(p: Option<Part>) -> bool {
    p.is_none_or(on)
}
