//! Memory of the types that carry a secret is overwritten when they are dropped. Every field takes part, so nobody has
//! to say which one is the secret. A field type without a rule here does not compile.
use crate::*;
use zeroize::Zeroize;

pub trait Wipe {
    fn wipe(&mut self);
}

impl Wipe for String {
    fn wipe(&mut self) {
        self.zeroize();
    }
}
impl<T: Wipe> Wipe for Option<T> {
    fn wipe(&mut self) {
        if let Some(inner) = self {
            inner.wipe();
        }
        *self = None;
    }
}
impl<T: Wipe> Wipe for Vec<T> {
    fn wipe(&mut self) {
        self.iter_mut().for_each(Wipe::wipe);
        self.clear();
    }
}
impl Wipe for BTreeMap<String, String> {
    fn wipe(&mut self) {
        for (mut k, mut v) in std::mem::take(self) {
            k.wipe();
            v.wipe();
        }
    }
}

/// Types with nothing to hide.
macro_rules! nothing_to_wipe { ($($t:ty),* $(,)?) => { $(
    impl Wipe for $t {
        fn wipe(&mut self) {}
    }
)* }; }
nothing_to_wipe!(
    bool,
    u8,
    u16,
    u32,
    u64,
    i64,
    AuthMethod,
    CredentialInstance,
    LdapMode,
    Machine,
    MicrosoftLink,
    NetworkPending,
    SecretKind,
    Sensitivity,
    Status,
    SystemRole,
    recovery::WaysBack,
);

/// `Drop` for a struct: wipes the named fields. Used by the macros that make the types with secrets. "only" leaves the
/// `Drop` out, for [`SecretInput`].
macro_rules! wiped {
    (only $n:ident { $($f:ident),* }) => {
        impl $crate::wipe::Wipe for $n {
            fn wipe(&mut self) {
                $( $crate::wipe::Wipe::wipe(&mut self.$f); )*
            }
        }
    };
    ($n:ident { $($f:ident),* }) => {
        $crate::wipe::wiped!(only $n { $($f),* });
        impl Drop for $n {
            fn drop(&mut self) {
                $crate::wipe::Wipe::wipe(self);
            }
        }
        impl zeroize::ZeroizeOnDrop for $n {}
    };
}
pub(crate) use wiped;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    /// Every field that can hold text is empty afterwards. The memory itself is the work of `zeroize`.
    #[test]
    fn every_field_with_text_is_wiped() {
        let text = || "made up".to_owned();
        let map = || BTreeMap::from([(text(), text())]);
        let mut a = MachineCredentials {
            role_id: text(),
            secret_id: text(),
            access_key_id: text(),
            secret_access_key: text(),
        };
        a.wipe();
        assert!(a.secret_id.is_empty() && a.secret_access_key.is_empty());
        let mut b = Revealed {
            version: 1,
            values: map(),
        };
        b.wipe();
        assert!(b.values.is_empty());
        let mut c = InitResult {
            shares: vec![text(), text()],
        };
        c.wipe();
        assert!(c.shares.is_empty());
        let mut d = TotpAnswer {
            ticket: text(),
            code: text(),
            next_code: Some(text()),
        };
        d.wipe();
        assert!(d.ticket.is_empty() && d.code.is_empty() && d.next_code.is_none());
        let mut e: SecretInput = serde_json::from_value(serde_json::json!({
            "name": "a", "kind": "login", "sensitivity": "normal", "description": "b", "tags": { "c": "d" },
            "expires_at": null, "require_reason": false, "require_approval": false, "values": { "e": "f" },
        }))
        .unwrap();
        e.wipe();
        assert!(e.values.is_none() && e.name.is_empty() && e.tags.is_empty());
    }

    /// Red as long as one of the types that hold a secret does not wipe itself.
    #[test]
    fn the_types_with_secrets_wipe_themselves() {
        fn on_drop<T: ZeroizeOnDrop>() -> bool {
            std::mem::needs_drop::<T>()
        }
        let all = [
            on_drop::<Revealed>(),
            on_drop::<Me>(),
            on_drop::<PasswordSignIn>(),
            on_drop::<TotpAnswer>(),
            on_drop::<NextFactor>(),
            on_drop::<MachineCredentials>(),
            on_drop::<LdapSettings>(),
            on_drop::<InitRequest>(),
            on_drop::<InitResult>(),
            on_drop::<UnsealRequest>(),
            on_drop::<TotpEnrolRequest>(),
            on_drop::<TotpEnrolment>(),
            on_drop::<StepUpRequest>(),
            on_drop::<MachineSignIn>(),
            on_drop::<MachineToken>(),
            on_drop::<AppSecret>(),
            on_drop::<LocalAccountInput>(),
            on_drop::<TlsImport>(),
            on_drop::<NetworkChange>(),
            on_drop::<NetworkConfirm>(),
            on_drop::<EnrolCode>(),
            on_drop::<ChangeInput>(),
            on_drop::<MicrosoftRedeem>(),
            on_drop::<MicrosoftFinish>(),
            on_drop::<MicrosoftSignIn>(),
            on_drop::<MicrosoftLinkRequest>(),
            on_drop::<MicrosoftRedeemRequest>(),
            on_drop::<MicrosoftStart>(),
            on_drop::<MicrosoftLinkFactor>(),
            on_drop::<MicrosoftLinkDecision>(),
            on_drop::<MicrosoftKeyDecision>(),
            on_drop::<SignedIn>(),
            on_drop::<CredentialCheckRequest>(),
            on_drop::<CredentialCheck>(),
        ];
        assert!(all.iter().all(|x| *x));
    }
}
