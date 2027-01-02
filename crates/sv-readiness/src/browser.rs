//! The report of a browser. It holds yes, no and numbers only: no text and no state, so a browser that
//! lies can change a hint, but not a text, not a blocking point and not a proof.
use crate::facts::{Check, Fact, Fault, Observation, Source};
use serde::{Deserialize, Serialize};
use sv_types::{Id, TimeMs};

/// Body of POST /readiness/browser. A missing field is "not tested".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BrowserReport {
    /// The sign-in address of Microsoft answered.
    pub sign_in_page: Option<bool>,
    /// The tenant has an OpenID configuration.
    pub tenant: Option<bool>,
    /// Number of signing keys that were read.
    pub keys: Option<u32>,
    /// Clock of the browser minus clock of the vault.
    pub clock_offset_ms: Option<i64>,
    /// Why the test sign-in failed. That it passed is something only the vault can say, after it
    /// has checked the token.
    pub test_sign_in_fault: Option<Fault>,
    pub certificate_trusted: Option<bool>,
}

/// Nobody has a clock that is wrong by more than this; a larger number is an attack or a mistake.
const MAX_OFFSET_MS: i64 = 400 * 86_400_000;
const MAX_KEYS: u32 = 100;

impl BrowserReport {
    /// `reporter`: the signed-in administrator. `at`: clock of the vault, never of the browser.
    pub fn observations(&self, reporter: &Id, at: TimeMs) -> Vec<Observation> {
        let offset = self
            .clock_offset_ms
            .filter(|o| (-MAX_OFFSET_MS..=MAX_OFFSET_MS).contains(o));
        let facts = [
            self.sign_in_page
                .map(|reachable| Fact::MsSignInPage { reachable }),
            self.tenant.map(|found| Fact::MsTenant { found }),
            self.keys.map(|n| Fact::MsKeys {
                count: n.min(MAX_KEYS),
            }),
            offset.map(|offset_ms| Fact::MsClock { offset_ms }),
            self.certificate_trusted
                .map(|trusted| Fact::CertBrowser { trusted }),
        ];
        let mut out: Vec<Observation> = facts
            .into_iter()
            .flatten()
            .map(|f| Observation::fact(Source::Browser, at, f).by(reporter.clone()))
            .collect();
        if let Some(fault) = self.test_sign_in_fault {
            out.push(
                Observation::fault(Check::MsTestSignIn, Source::Browser, at, fault)
                    .by(reporter.clone()),
            );
        }
        out
    }
}
