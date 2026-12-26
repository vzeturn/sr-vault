//! Recovery shares: Shamir split of the unseal key, printable form, and the plain seal record.
use crate::{
    crypto::{Key, Place, hex, open_box, root_check, seal_box, sha256, unhex},
    error::{Error, Result},
    model::{Share, ShareOptions},
};
use data_encoding::{Encoding, Specification};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use zeroize::Zeroizing;

/// Stored in clear: it holds only wrapped keys.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SealConfig {
    pub vault_id: String,
    /// Tells shares of different sets apart, so that a wrong one is named at once.
    pub set_id: u32,
    pub threshold: u8,
    pub shares: u8,
    /// Newest last. Two entries while a root key rotation is not finished.
    pub roots: Vec<WrappedRoot>,
    /// Enough shares of this set were entered back once.
    pub confirmed: bool,
    /// The next set, printed but not entered back yet. It opens nothing before that.
    pub pending: Option<Box<SealConfig>>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct WrappedRoot {
    pub epoch: u32,
    pub by_shares: String,
    pub by_auto: Option<String>,
    /// Tells whether the machine gave back this root key.
    pub check: String,
}

const PREFIX: &str = "SRV1-";
const RAW: usize = 1 + 4 + 1 + 32;
const CHECK: usize = 4;

/// Crockford base32: no I, L, O, U; these are read as 1, 1 and 0.
static BASE32: LazyLock<Option<Encoding>> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.translate.from.push_str("abcdefghjkmnpqrstvwxyzOoIiLl");
    spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ001111");
    spec.ignore.push_str("- \r\n\t");
    spec.encoding().ok()
});

/// One decoded share: set | threshold | x | y.
#[derive(Clone)]
pub(crate) struct RawShare(Zeroizing<Vec<u8>>);
impl RawShare {
    pub fn set_id(&self) -> u32 {
        u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }
    pub fn x(&self) -> u8 {
        self.0[5]
    }

    pub fn parse(text: &str) -> Result<Self> {
        let base32 = BASE32.as_ref().ok_or(Error::Crypto)?;
        let text = text.trim();
        let start = text.get(..PREFIX.len()).ok_or(Error::BadShare)?;
        if text.len() > 200 || !start.eq_ignore_ascii_case(PREFIX) {
            return Err(Error::BadShare);
        }
        let mut raw = Zeroizing::new(
            base32
                .decode(&text.as_bytes()[PREFIX.len()..])
                .map_err(|_| Error::BadShare)?,
        );
        if raw.len() != RAW + CHECK || raw[RAW..] != checksum(&raw[..RAW])[..] || raw[5] == 0 {
            return Err(Error::BadShare);
        }
        raw.truncate(RAW);
        Ok(Self(raw))
    }

    fn print(&self) -> Result<Share> {
        let base32 = BASE32.as_ref().ok_or(Error::Crypto)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(RAW + CHECK));
        raw.extend_from_slice(&self.0);
        raw.extend(checksum(&self.0));
        let letters = Zeroizing::new(base32.encode(&raw));
        let mut out = Zeroizing::new(String::with_capacity(letters.len() * 2));
        out.push_str(PREFIX);
        for (i, c) in letters.chars().enumerate() {
            if i > 0 && i % 5 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        Ok(Share(out))
    }
}

fn checksum(raw: &[u8]) -> [u8; CHECK] {
    let mut data = Zeroizing::new(Vec::with_capacity(raw.len() + 16));
    data.extend_from_slice(b"sv/v1/share");
    data.extend_from_slice(raw);
    let h = sha256(&data);
    [h[0], h[1], h[2], h[3]]
}

pub(crate) fn check_options(o: ShareOptions) -> Result<()> {
    if o.threshold < 2 || o.threshold > o.shares || o.shares > 16 {
        return Err(Error::Invalid(
            "shares: threshold 2 or more, at most 16 shares",
        ));
    }
    Ok(())
}

/// A new unseal key, its shares and the root keys wrapped by it.
pub(crate) fn new_config(
    vault_id: String,
    options: ShareOptions,
    roots: &[(u32, &Key, Option<String>)],
) -> Result<(SealConfig, Vec<Share>)> {
    let mut id = [0; 4];
    aws_lc_rs::rand::fill(&mut id)?;
    config_of(id, vault_id, options, roots)
}

fn config_of(
    id: [u8; 4],
    vault_id: String,
    options: ShareOptions,
    roots: &[(u32, &Key, Option<String>)],
) -> Result<(SealConfig, Vec<Share>)> {
    check_options(options)?;
    let unseal = Key::random()?;
    let mut config = SealConfig {
        vault_id,
        set_id: u32::from_be_bytes(id),
        threshold: options.threshold,
        shares: options.shares,
        roots: Vec::new(),
        confirmed: false,
        pending: None,
    };
    for (epoch, root, by_auto) in roots {
        config.add_root(&unseal, *epoch, root, by_auto.clone())?;
    }
    let raw: Vec<RawShare> = blahaj::Sharks(options.threshold)
        .dealer(unseal.bytes())
        .take(usize::from(options.shares))
        .map(|s| {
            let mut v = Zeroizing::new(Vec::with_capacity(RAW));
            v.extend(id);
            v.push(options.threshold);
            v.extend_from_slice(&Zeroizing::new(Vec::from(&s)));
            RawShare(v)
        })
        .collect();
    // The split is only trusted after it was joined again, from both ends.
    let n = usize::from(options.threshold);
    for part in [&raw[..n], &raw[raw.len() - n..]] {
        if join(part, options.threshold)?.bytes() != unseal.bytes() {
            return Err(Error::Crypto);
        }
    }
    let printed = raw.iter().map(RawShare::print).collect::<Result<_>>()?;
    Ok((config, printed))
}

/// The shares must have different x; blahaj gives a wrong answer otherwise.
fn join(shares: &[RawShare], threshold: u8) -> Result<Key> {
    let parts = shares
        .iter()
        .take(usize::from(threshold))
        .map(|s| blahaj::Share::try_from(&s.0[5..]).map_err(|_| Error::BadShare))
        .collect::<Result<Vec<_>>>()?;
    let secret = blahaj::Sharks(threshold)
        .recover(&parts)
        .map_err(|_| Error::TooFewShares)?;
    Key::from_slice(&Zeroizing::new(secret))
}

impl SealConfig {
    fn place(&self) -> Vec<u8> {
        let mut v = self.vault_id.as_bytes().to_vec();
        v.extend(self.set_id.to_be_bytes());
        v
    }
    pub fn add_root(
        &mut self,
        unseal: &Key,
        epoch: u32,
        root: &Key,
        by_auto: Option<String>,
    ) -> Result<()> {
        let id = self.place();
        let place = Place {
            table: "seal",
            id: &id,
            version: epoch,
        };
        self.roots.push(WrappedRoot {
            epoch,
            by_shares: hex(&seal_box(unseal, epoch, place, root.bytes())?),
            by_auto,
            check: root_check(root, &self.vault_id, epoch)?,
        });
        Ok(())
    }
    /// Joins the shares and proves the result on every wrapped root key.
    pub fn open(&self, shares: &[RawShare]) -> Result<(Key, Vec<(u32, Key)>)> {
        if self.threshold < 2 || self.roots.is_empty() || self.roots.len() > 2 {
            return Err(Error::Integrity);
        }
        if shares.len() < usize::from(self.threshold) {
            return Err(Error::TooFewShares);
        }
        let unseal = join(shares, self.threshold)?;
        let id = self.place();
        let mut roots = Vec::new();
        for r in &self.roots {
            let place = Place {
                table: "seal",
                id: &id,
                version: r.epoch,
            };
            let root =
                open_box(&unseal, place, &unhex(&r.by_shares)?).map_err(|_| Error::WrongShares)?;
            roots.push((r.epoch, Key::from_slice(&root)?));
        }
        Ok((unseal, roots))
    }
    /// Parses texts given all at once.
    pub fn open_texts(&self, texts: &[&str]) -> Result<(Key, Vec<(u32, Key)>)> {
        let mut shares: Vec<RawShare> = Vec::new();
        for t in texts {
            let s = RawShare::parse(t)?;
            self.accept(&shares, &s)?;
            shares.push(s);
        }
        self.open(&shares)
    }
    pub fn accept(&self, given: &[RawShare], new: &RawShare) -> Result<()> {
        if new.set_id() != self.set_id {
            return Err(Error::WrongShareSet);
        }
        if given.iter().any(|g| g.x() == new.x()) {
            return Err(Error::RepeatedShare);
        }
        Ok(())
    }
    /// Leaves only what the shares prove by opening the root keys: no automatic unseal, no waiting new set.
    pub fn only_proven(&mut self) {
        self.pending = None;
        self.roots.iter_mut().for_each(|r| r.by_auto = None);
    }
    pub fn auto(&self) -> bool {
        !self.roots.is_empty() && self.roots.iter().all(|r| r.by_auto.is_some())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{
        engine::{rd, wr},
        model::{Context, Options},
        vault::Vault,
    };

    fn made() -> (SealConfig, Vec<Share>, Key) {
        let root = Key::random().unwrap();
        let o = ShareOptions::default();
        let (c, s) = new_config("v".into(), o, &[(1, &root, None)]).unwrap();
        (c, s, root)
    }

    /// A record that somebody wrote under our names, with shares of his own.
    #[test]
    fn shares_of_a_forged_record_prove_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::system("test");
        let v = Vault::open(&dir.path().join("vault"), Options::default()).unwrap();
        let o = ShareOptions::default();
        let ours = v.init(&ctx, o).unwrap();
        let texts = |s: &[Share]| s.iter().map(|s| s.expose().to_owned()).collect::<Vec<_>>();
        let record = || rd(&v.shared.config).clone().unwrap();
        let (ours, record) = (texts(&ours), record());
        let root = Key::random().unwrap();
        let names = (record.set_id.to_be_bytes(), record.vault_id.clone());
        let (forged, theirs) = config_of(names.0, names.1, o, &[(1, &root, None)]).unwrap();
        let theirs = texts(&theirs);
        let refs = |s: &[String]| s.join(" ");
        let prove = |s: &str| v.proves_shares(&s.split(' ').collect::<Vec<_>>());
        // The forged record is whole in itself.
        let given = refs(&theirs[..3]);
        assert!(
            forged
                .open_texts(&given.split(' ').collect::<Vec<_>>())
                .is_ok()
        );
        assert!(prove(&given).is_err());
        // Not even when it stands in our own place.
        *wr(&v.shared.config) = Some(forged);
        assert_eq!(prove(&given), Err(Error::Integrity));
        *wr(&v.shared.config) = Some(record);
        assert_eq!(prove(&refs(&ours[..2])), Err(Error::TooFewShares));
        assert_eq!(prove(&refs(&ours[..3])), Ok(()));
    }

    #[test]
    fn any_one_wrong_letter_is_found() {
        let (_, shares, _) = made();
        let text = shares[0].expose();
        for at in 5..text.len() {
            if text.as_bytes()[at] == b'-' {
                continue;
            }
            for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ!uU".chars() {
                if text[at..].starts_with(c) {
                    continue;
                }
                let wrong = format!("{}{c}{}", &text[..at], &text[at + 1..]);
                assert!(RawShare::parse(&wrong).is_err(), "letter {at}");
            }
            // Two neighbours exchanged.
            let mut b = text.as_bytes().to_vec();
            if at + 1 < b.len() && b[at + 1] != b'-' && b[at] != b[at + 1] {
                b.swap(at, at + 1);
                assert!(RawShare::parse(std::str::from_utf8(&b).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn people_may_write_it_their_way() {
        let (c, shares, root) = made();
        let texts: Vec<String> = [
            shares[0].expose().to_lowercase(),
            format!(
                "SRV1-{}",
                shares[1].expose()[5..].replace('0', "o").replace('1', "l")
            ),
            format!("  SRV1-{}\n", shares[2].expose()[5..].replace('-', " ")),
        ]
        .into();
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let (_, roots) = c.open_texts(&texts).unwrap();
        assert_eq!(roots[0].1.bytes(), root.bytes());
    }

    #[test]
    fn a_forged_share_with_a_good_checksum_does_not_open() {
        let (c, shares, _) = made();
        let mut raw = RawShare::parse(shares[0].expose()).unwrap();
        raw.0[20] ^= 1;
        let forged = raw.print().unwrap();
        let texts = [forged.expose(), shares[1].expose(), shares[2].expose()];
        assert_eq!(c.open_texts(&texts).err(), Some(Error::WrongShares));
        // Threshold and plain record changed on disk: still nothing opens.
        let mut weak = c.clone();
        weak.threshold = 2;
        assert_eq!(weak.open_texts(&texts[1..]).err(), Some(Error::WrongShares));
        weak.threshold = 1;
        assert_eq!(weak.open_texts(&texts[1..]).err(), Some(Error::Integrity));
    }
}
