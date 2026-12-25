//! One error type. Texts are fixed: they never hold values, names, shares or tokens.

/// Every failure of the core. `code()` is stable and safe to send to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the vault is sealed")]
    Sealed,
    #[error("the vault is not initialised")]
    NotInitialised,
    #[error("the vault is already initialised")]
    AlreadyInitialised,
    #[error("the vault is already unsealed")]
    AlreadyUnsealed,
    /// The text is not a share or has a typing error. Nothing was counted.
    #[error("the share has a typing error")]
    BadShare,
    /// A well formed share of another vault or of an older set of shares.
    #[error("the share belongs to another set")]
    WrongShareSet,
    #[error("this share was already given")]
    RepeatedShare,
    #[error("not enough shares")]
    TooFewShares,
    /// Enough shares, but together they do not open the vault.
    #[error("the shares do not open the vault")]
    WrongShares,
    /// Also returned when the caller may not know that the record exists.
    #[error("not found")]
    NotFound,
    #[error("not allowed")]
    Denied,
    #[error("a reason is required")]
    ReasonRequired,
    #[error("an approval by a second person is required")]
    ApprovalRequired,
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// The record changed since the caller read it.
    #[error("the record was changed by someone else")]
    StaleRevision,
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    /// Too much work waiting. Nothing was done; the caller may try again.
    #[error("the vault is busy")]
    Busy,
    /// Changes are switched off (disk almost full). Reveals and audit still work.
    #[error("changes are switched off")]
    ReadOnly,
    /// The disk refused a write or read, or did not answer in time. The vault answers nothing more until it is
    /// opened again.
    #[error("storage failure")]
    Storage,
    /// Stored data was changed, moved or damaged.
    #[error("stored data failed its integrity check")]
    Integrity,
    #[error("the data was written by a newer version")]
    NewerSchema,
    #[error("automatic unseal is not possible")]
    AutoUnseal,
    #[error("cryptographic failure")]
    Crypto,
    /// Nobody proved yet that the recovery shares were written down: no secret can be stored. See
    /// `Vault::confirm_share`.
    #[error("the recovery shares are not confirmed yet")]
    SharesNotConfirmed,
    /// The stored state cannot be proven. Secrets, grants and approvals are closed until
    /// `Vault::accept_state`.
    #[error("the stored state must be confirmed with recovery shares")]
    Recovery,
    /// Too many refused attempts of this caller in a short time.
    #[error("too many refused attempts, try again later")]
    Limited,
    /// Almost no space left. Seal, unseal, export and prune still work; nothing else is recorded, so
    /// nothing else is answered. Mostly it comes before anything is written, and nothing is lost. When the
    /// disk refused a write in the middle, `SealStatus::failed` is set too and the vault must be opened
    /// again; every later call then answers `Storage`.
    #[error("the disk is full")]
    DiskFull,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// Stable code for the API answer.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Sealed => "sealed",
            Error::NotInitialised => "not_initialised",
            Error::AlreadyInitialised => "already_initialised",
            Error::AlreadyUnsealed => "already_unsealed",
            Error::BadShare => "bad_share",
            Error::WrongShareSet => "wrong_share_set",
            Error::RepeatedShare => "repeated_share",
            Error::TooFewShares => "too_few_shares",
            Error::WrongShares => "wrong_shares",
            Error::NotFound => "not_found",
            Error::Denied => "denied",
            Error::ReasonRequired => "reason_required",
            Error::ApprovalRequired => "approval_required",
            Error::Conflict(_) => "conflict",
            Error::StaleRevision => "stale_revision",
            Error::Invalid(_) => "invalid",
            Error::Busy => "busy",
            Error::ReadOnly => "read_only",
            Error::Storage => "storage",
            Error::Integrity => "integrity",
            Error::NewerSchema => "newer_schema",
            Error::AutoUnseal => "auto_unseal",
            Error::Crypto => "crypto",
            Error::SharesNotConfirmed => "shares_not_confirmed",
            Error::Recovery => "recovery",
            Error::Limited => "limited",
            Error::DiskFull => "disk_full",
        }
    }
}

impl Error {
    /// What a caller hears when the storage failed: no room, or anything else.
    pub(crate) fn of_storage(self) -> Self {
        match self {
            Error::DiskFull => Error::DiskFull,
            _ => Error::Storage,
        }
    }
}

macro_rules! storage_errors { ($($t:ty),* $(,)?) => { $(
    impl From<$t> for Error {
        fn from(e: $t) -> Self {
            use std::io::ErrorKind::{QuotaExceeded, StorageFull};
            // redb errors name pages and files, never record content.
            tracing::error!(error = %e, "storage failure");
            match redb::Error::from(e) {
                redb::Error::Io(e) if matches!(e.kind(), StorageFull | QuotaExceeded) => {
                    Error::DiskFull
                }
                _ => Error::Storage,
            }
        }
    }
)* } }
storage_errors!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError,
);

/// Files beside the database, and the target of a backup or export: when that one is full, the disk of the
/// vault is not.
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        tracing::error!(error = %e, "storage failure");
        Error::Storage
    }
}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Error::Crypto
    }
}
