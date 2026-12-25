//! Events that somebody has to be told about, beside the normal audit record.

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Alert {
    /// Too many wrong codes in a row. The factor works again after an administrator has reset it.
    FactorBlocked {
        factor: String,
    },
    /// The same for a break-glass account: it is not blocked, but every sign-in needs two codes now.
    FactorSlowed {
        factor: String,
    },
    /// Somebody who has the password is guessing, or a phone has the wrong time.
    WrongCodes {
        factor: String,
        /// Wrong codes since the last good one.
        count: u32,
    },
    /// Many wrong passwords for a break-glass account, over all addresses together: somebody is guessing.
    /// Raised again each time the number has doubled.
    WrongPasswords {
        /// Name of the account.
        account: String,
        /// Since the last day without a wrong password. Starts again when the server starts.
        count: u32,
    },
    /// Tell the person: if it was not they who enrolled, the account is in wrong hands.
    FactorEnrolled {
        person: String,
        login: String,
    },
    PersonsLinked {
        identity: String,
        person: String,
        /// None: through the claim of the identity provider. The directory account itself: the person
        /// linked it with a full sign-in. Tell the person.
        by: Option<String>,
    },
    PersonsUnlinked {
        identity: String,
        by: String,
    },
    /// Microsoft has a key that is not accepted yet. An administrator should confirm it.
    SigningKeyReported {
        kid: String,
        fingerprint: String,
        by: String,
    },
    SigningKeyAccepted {
        kid: String,
        fingerprint: String,
        /// One administrator who confirmed it, or the ones who reported it.
        by: Vec<String>,
    },
    SigningKeyRemoved {
        kid: String,
        fingerprint: String,
        by: Vec<String>,
    },
    /// Sign-ins with a key that is not accepted. Raised at most every ten minutes.
    SigningKeyUnknown {
        kid: String,
    },
}

impl Alert {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::FactorBlocked { .. } => "factor_blocked",
            Self::FactorSlowed { .. } => "factor_slowed",
            Self::WrongCodes { .. } => "wrong_codes",
            Self::WrongPasswords { .. } => "wrong_passwords",
            Self::FactorEnrolled { .. } => "factor_enrolled",
            Self::PersonsLinked { .. } => "persons_linked",
            Self::PersonsUnlinked { .. } => "persons_unlinked",
            Self::SigningKeyReported { .. } => "signing_key_reported",
            Self::SigningKeyAccepted { .. } => "signing_key_accepted",
            Self::SigningKeyRemoved { .. } => "signing_key_removed",
            Self::SigningKeyUnknown { .. } => "signing_key_unknown",
        }
    }
}

/// Where alerts go. Must not block for long.
pub trait AlertSink: Send + Sync {
    fn raise(&self, alert: Alert);
}

/// Keeps the alerts for a look at them.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Kept(pub std::sync::Mutex<Vec<Alert>>);

#[cfg(test)]
impl AlertSink for Kept {
    fn raise(&self, alert: Alert) {
        if let Ok(mut all) = self.0.lock() {
            all.push(alert);
        }
    }
}
