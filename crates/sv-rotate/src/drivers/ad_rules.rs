//! What the Active Directory driver decides, without a connection: names and filters, the value of
//! `unicodePwd`, which accounts are never changed and what an answer of the server means. Anything
//! that cannot be read counts against the change.
use crate::driver::{DenyList, DriverError, TestOutcome, is_invisible};
use crate::tls;
use sv_types::TimeMs;
use zeroize::Zeroizing;

const NORMAL_ACCOUNT: u32 = 0x200;
const DISABLED: u32 = 0x2;
const CANNOT_CHANGE: u32 = 0x40;
const SMARTCARD_REQUIRED: u32 = 0x4_0000;
/// Temporary duplicate, and the trust accounts of domains, workstations and servers.
const NOT_A_PERSON: u32 = 0x100 | 0x800 | 0x1000 | 0x2000;
const LOCKED: u32 = 0x10;
const MACHINE_CLASSES: [&str; 4] = [
    "computer",
    "msDS-ManagedServiceAccount",
    "msDS-GroupManagedServiceAccount",
    "msDS-DelegatedManagedServiceAccount",
];
/// Administrator, Guest, krbtgt.
const FIXED_RIDS: [u32; 3] = [500, 501, 502];
/// Administrators, Account, Server, Print and Backup Operators, Replicator: S-1-5-32-x.
const BUILTIN_GROUPS: [u32; 6] = [544, 548, 549, 550, 551, 552];
/// Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, Group Policy Creator
/// Owners, Read-only Domain Controllers, Key Admins, Enterprise Key Admins: S-1-5-21-a-b-c-x.
const DOMAIN_GROUPS: [u32; 8] = [512, 516, 518, 519, 520, 521, 526, 527];
const MAX_NAME: usize = 256;

/// An account as the directory shows it. None: the attribute was not there.
#[derive(Debug, Clone, Default)]
pub(super) struct Account {
    pub dn: String,
    pub sam: Option<String>,
    pub upn: Option<String>,
    pub classes: Vec<String>,
    /// userAccountControl
    pub control: Option<u32>,
    /// msDS-User-Account-Control-Computed
    pub computed: Option<u32>,
    pub admin_count: Option<String>,
    pub sid: Option<Vec<u8>>,
    /// primaryGroupID
    pub primary_group: Option<String>,
    /// accountExpires, in the time of Windows. None: never.
    pub expires: Option<String>,
}

/// The groups of an account, by SID.
#[derive(Debug, Clone, Default)]
pub(super) struct Groups {
    /// tokenGroups of the account: what a sign-in of it would carry.
    pub token: Vec<Vec<u8>>,
    /// objectSid of every group that has the account as a member, also through other groups.
    pub chain: Vec<Option<Vec<u8>>>,
}

pub(super) fn refused(code: &'static str, message: &str) -> DriverError {
    DriverError::refused(code, message)
}

/// The only way a value gets into a search filter.
pub(super) fn escape(value: &str) -> String {
    ldap3::ldap_escape(value).into_owned()
}

/// `DC=example,DC=test` is `example.test`.
pub(super) fn domain_of(naming_context: &str) -> Option<String> {
    let parts: Option<Vec<&str>> = naming_context
        .split(',')
        .map(|p| {
            let (key, value) = p.split_once('=')?;
            (key.trim().eq_ignore_ascii_case("dc") && !value.is_empty()).then_some(value)
        })
        .collect();
    parts.map(|p| p.join(".").to_ascii_lowercase())
}

/// The search for one account, by sAMAccountName or userPrincipalName.
pub(super) fn filter(name: &str, domain: &str) -> Result<String, DriverError> {
    let bad = || {
        refused(
            "config",
            "write the account as its name, or as name@domain; a domain before a backslash, \
             control characters and empty names are not accepted",
        )
    };
    let hidden = name.chars().any(|c| c.is_control() || is_invisible(c));
    if name.trim().is_empty() || name.len() > MAX_NAME || name.contains('\\') || hidden {
        return Err(bad());
    }
    let (short, suffix) = match name.rsplit_once('@') {
        Some((short, suffix)) if !short.is_empty() && !suffix.is_empty() => (short, suffix),
        Some(_) => return Err(bad()),
        None => (name, domain),
    };
    Ok(if suffix.eq_ignore_ascii_case(domain) {
        // A name of this domain may be the one or the other. Two entries are refused later.
        format!(
            "(|(sAMAccountName={})(userPrincipalName={}))",
            escape(short),
            escape(&format!("{short}@{domain}"))
        )
    } else {
        format!("(userPrincipalName={})", escape(name))
    })
}

/// The name a simple bind takes: a bare account name gets the domain.
pub(super) fn bind_name(user: &str, domain: &str) -> String {
    if user.contains(['@', '\\', '=']) {
        user.to_owned()
    } else {
        format!("{user}@{domain}")
    }
}

/// The one name of an account: without the domain, in small letters. Blanks count: "a b" and "ab"
/// are two accounts. (`DenyList::fold` drops them, which is right for a list of refusals only.)
pub(super) fn account_name(asked: &str) -> String {
    let name = match asked.split_once('@') {
        Some((head, _)) if !head.is_empty() => head,
        _ => asked,
    };
    name.to_lowercase()
}

/// The vault lets one secret own an account, and knows it by `account_name`. So a
/// userPrincipalName is accepted only when it names the account as its sAMAccountName does.
pub(super) fn one_spelling(asked: &str, sam: &str) -> Result<(), DriverError> {
    if account_name(asked) == account_name(sam) {
        Ok(())
    } else {
        Err(refused(
            "config",
            "the sign-in name of this account differs from its sAMAccountName; write the \
             account by its sAMAccountName",
        ))
    }
}

/// The value of unicodePwd: the password in quotes, UTF-16, little end first.
pub(super) fn unicode_pwd(password: &str) -> Zeroizing<Vec<u8>> {
    // Room for all of it at once: a buffer that grows would leave copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(2 * password.len() + 4));
    let quoted = "\""
        .encode_utf16()
        .chain(password.encode_utf16())
        .chain("\"".encode_utf16());
    for unit in quoted {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// The identifier authority and the sub authorities of a binary SID.
fn parts(sid: &[u8]) -> Option<(u64, Vec<u32>)> {
    let (head, rest) = sid.split_at_checked(8)?;
    let count = usize::from(*head.get(1)?);
    if head.first() != Some(&1) || count == 0 || rest.len() != 4 * count {
        return None;
    }
    let authority = head.get(2..8)?;
    let authority = authority.iter().fold(0, |a, b| a << 8 | u64::from(*b));
    let subs = rest.as_chunks::<4>().0.iter();
    let subs = subs.map(|c| u32::from_le_bytes(*c)).collect();
    Some((authority, subs))
}

/// None: the SID cannot be read.
fn protected_group(sid: &[u8]) -> Option<bool> {
    let (authority, subs) = parts(sid)?;
    Some(
        authority == 5
            && match subs.as_slice() {
                [32, rid] => BUILTIN_GROUPS.contains(rid),
                [21, _, _, _, rid] => DOMAIN_GROUPS.contains(rid),
                _ => false,
            },
    )
}

fn unread() -> DriverError {
    refused(
        "missing_right",
        "the rotation account cannot read what decides whether this account may be changed",
    )
}
fn privileged() -> DriverError {
    refused(
        "privileged_account",
        "krbtgt, accounts marked adminCount and members of the administrator and operator \
         groups of the domain are never changed",
    )
}
fn denied() -> DriverError {
    refused(
        "denied_account",
        "built-in, computer, trust and managed service accounts and the rotation account \
         itself are never changed",
    )
}

/// May anybody change this account? `me` is the SID of the rotation account.
pub(super) fn never_changed(
    deny: &DenyList,
    account: &Account,
    groups: &Groups,
    me: &[u8],
) -> Result<(), DriverError> {
    let (Some(sam), Some(control), Some(sid), Some(primary)) = (
        &account.sam,
        account.control,
        &account.sid,
        &account.primary_group,
    ) else {
        return Err(unread());
    };
    deny.check(sam)?;
    if let Some(upn) = &account.upn {
        deny.check(upn)?;
    }
    if sam.to_ascii_lowercase().starts_with("krbtgt") {
        return Err(privileged());
    }
    let rid = parts(sid).and_then(|(_, subs)| subs.last().copied());
    let rid = rid.ok_or_else(unread)?;
    let has = |class: &str| {
        account
            .classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case(class))
    };
    if !has("user")
        || MACHINE_CLASSES.iter().any(|c| has(c))
        || sam.ends_with('$')
        || control & NOT_A_PERSON != 0
        || control & NORMAL_ACCOUNT == 0
        || FIXED_RIDS.contains(&rid)
        || sid == me
    {
        return Err(denied());
    }
    if account.admin_count.as_deref().is_some_and(|v| v != "0") {
        return Err(privileged());
    }
    let primary: u32 = primary.parse().map_err(|_| unread())?;
    if DOMAIN_GROUPS.contains(&primary) {
        return Err(privileged());
    }
    // Every account is at least in its primary group: an empty list was not readable.
    if groups.token.is_empty() {
        return Err(unread());
    }
    let chain = groups.chain.iter().map(Option::as_deref);
    for group in groups.token.iter().map(|g| Some(g.as_slice())).chain(chain) {
        if group.and_then(protected_group).ok_or_else(unread)? {
            return Err(privileged());
        }
    }
    Ok(())
}

/// Between 1601 and 1970, in the units of Windows (100 ns).
const WINDOWS_EPOCH: i64 = 116_444_736_000_000_000;

pub(super) fn expired(account: &Account, now: TimeMs) -> bool {
    match account.expires.as_deref() {
        None | Some("0" | "9223372036854775807") => false,
        Some(text) => text
            .parse::<i64>()
            .map_or(true, |t| (t - WINDOWS_EPOCH) / 10_000 <= now),
    }
}

pub(super) fn enabled(account: &Account, now: TimeMs) -> Option<bool> {
    account
        .control
        .map(|c| c & DISABLED == 0 && !expired(account, now))
}

pub(super) fn locked(account: &Account) -> Option<bool> {
    account.computed.map(|c| c & LOCKED != 0)
}

/// Would a new password of this account be of any use?
pub(super) fn usable(account: &Account, now: TimeMs) -> Result<(), DriverError> {
    let (Some(control), Some(locked)) = (account.control, locked(account)) else {
        return Err(unread());
    };
    let off = |message: &str| Err(refused("account_disabled", message));
    if control & DISABLED != 0 {
        return off("the account is disabled");
    }
    if expired(account, now) {
        return off("the account has expired, and a new password does not change that date");
    }
    if control & SMARTCARD_REQUIRED != 0 {
        return off("the account signs in with a smart card only");
    }
    if control & CANNOT_CHANGE != 0 {
        return off("the account is set to \"user cannot change password\"");
    }
    if locked {
        return Err(refused("account_locked", "the account is locked"));
    }
    Ok(())
}

/// What a simple bind answered. Only "data 52e" says that the password is wrong.
pub(super) fn bind_outcome(rc: u32, text: &str) -> TestOutcome {
    match rc {
        0 => TestOutcome::Accepted,
        49 => {
            let data = text.split_once("data ").map(|(_, rest)| {
                rest.split(|c: char| !c.is_ascii_hexdigit())
                    .next()
                    .unwrap_or_default()
            });
            let why = match data {
                Some("52e") => return TestOutcome::Rejected,
                Some("525") => "the domain controller knows no account of this name",
                Some("530" | "531") => "sign-in is not allowed at this time or from this machine",
                Some("532") => "the password has expired",
                Some("533") => "the account is disabled",
                Some("701") => "the account has expired",
                Some("773") => "the password must be changed at the next sign-in",
                Some("775") => "the account is locked",
                _ => "the sign-in was refused without a known reason",
            };
            TestOutcome::Blocked(why.to_owned())
        }
        _ => TestOutcome::Unreachable(format!("the sign-in got result code {rc}")),
    }
}

/// What the answer to the change means. `text` is already free of secret values.
pub(super) fn modify_result(rc: u32, text: &str) -> Result<(), DriverError> {
    let said = tls::plain(&format!(
        "the domain controller refused (code {rc}): {text}"
    ));
    let code = match rc {
        0 => return Ok(()),
        // Only these prove that nothing was changed.
        50 => "missing_right",
        19 | 53 => "password_policy",
        32 => "account_not_found",
        8 | 10 | 13 | 16..=18 | 20 | 21 | 34 | 49 | 65 | 68 => "refused",
        _ => return Err(DriverError::unknown(said)),
    };
    Err(DriverError::refused(code, said))
}

/// currentTime of the rootDSE, for example "20270101021500.0Z".
pub(super) fn time_of(text: &str) -> Option<TimeMs> {
    let digits = text.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |from: usize, to: usize| digits.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (n(0, 4)?, n(4, 6)?, n(6, 8)?);
    let (hour, minute, second) = (n(8, 10)?, n(10, 12)?, n(12, 14)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    // Days since 1970 of a date of the Gregorian calendar, with years that start in March.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}
