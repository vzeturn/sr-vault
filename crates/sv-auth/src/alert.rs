//! Events that somebody has to be told about, beside the normal audit record.

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Alert {
    /// Too many wrong codes in a row. The factor works again after an administrator has reset it.
    FactorBlocked {
        factor: String,
    },
    /// The same for a break-glass account: it is not blocked, but only one try in a long time is allowed.
    FactorSlowed {
        factor: String,
    },
    /// Tell the person: if it was not they who enrolled, the account is in wrong hands.
    FactorEnrolled {
        person: String,
        login: String,
    },
    PersonsLinked {
        identity: String,
        person: String,
        /// None: through the claim of the identity provider.
        by: Option<String>,
    },
    PersonsUnlinked {
        identity: String,
        by: String,
    },
}

impl Alert {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::FactorBlocked { .. } => "factor_blocked",
            Self::FactorSlowed { .. } => "factor_slowed",
            Self::FactorEnrolled { .. } => "factor_enrolled",
            Self::PersonsLinked { .. } => "persons_linked",
            Self::PersonsUnlinked { .. } => "persons_unlinked",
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
