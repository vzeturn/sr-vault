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
