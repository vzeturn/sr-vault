//! The update file of a release, as somebody downloads it. Run by hand with the released file, see docs/tests/sv-appliance.md.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::io;
use sv_appliance::bundle::{Bundle, BundleError};

/// Reads everything, as the update does.
fn whole(bundle: &[u8], key: &[u8]) -> Result<(), BundleError> {
    let mut b = Bundle::open(bundle, key)?;
    for f in b.manifest.files.clone() {
        b.next_file(&f, &mut io::sink())?;
    }
    b.finish()?;
    Ok(())
}

#[test]
#[ignore = "needs a released update file in SV_RELEASED_UPDATE"]
fn the_released_update_is_accepted_and_one_changed_byte_is_refused() {
    let path = std::env::var_os("SV_RELEASED_UPDATE").expect("SV_RELEASED_UPDATE names a file");
    let mut bundle = std::fs::read(path).unwrap();
    // The public half of the key of all releases. The key itself is the last 32 bytes.
    let der = include_bytes!("../../../docs/release-key.der");
    let key = &der[der.len() - 32..];
    whole(&bundle, key).unwrap();

    let manifest = u32::from_be_bytes(bundle[10..14].try_into().unwrap()) as usize;
    let last = bundle.len() - 1;
    for (what, at, reason) in [
        ("magic", 0, "not an SR Vault update file"),
        ("manifest", 14 + manifest / 2, "signature is not valid"),
        ("signature", 14 + manifest + 10, "signature is not valid"),
        (
            "first byte of a file",
            14 + manifest + 64,
            "checksum is wrong",
        ),
        ("middle", last / 2, "checksum is wrong"),
        ("last byte", last, "checksum is wrong"),
    ] {
        bundle[at] ^= 1;
        let refused = whole(&bundle, key).expect_err(what);
        assert!(refused.to_string().contains(reason), "{what}: {refused}");
        bundle[at] ^= 1;
    }
    whole(&bundle, key).unwrap();
}
