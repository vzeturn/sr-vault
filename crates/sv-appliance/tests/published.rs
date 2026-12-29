//! The update file of a release, as somebody downloads it. Run by hand with the released file, see docs/tests/sv-appliance.md.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::io;
use sv_appliance::bundle::{Bundle, BundleError};

/// Reads everything, as the update does.
fn whole(bundle: &[u8], key: &[u8]) -> Result<String, BundleError> {
    let mut b = Bundle::open(bundle, key)?;
    for f in b.manifest.files.clone() {
        b.next_file(&f, &mut io::sink())?;
    }
    let version = b.manifest.version.to_string();
    b.finish()?;
    Ok(version)
}

#[test]
#[ignore = "needs a released update file in SV_RELEASED_UPDATE"]
fn the_released_update_is_accepted_and_one_changed_byte_is_refused() {
    let path = std::env::var_os("SV_RELEASED_UPDATE").expect("SV_RELEASED_UPDATE names a file");
    let mut bundle = std::fs::read(path).unwrap();
    // The public half of the key of all releases. The key itself is the last 32 bytes.
    let der = include_bytes!("../../../docs/release-key.der");
    let key = &der[der.len() - 32..];
    println!("accepted: {}", whole(&bundle, key).unwrap());

    let manifest = u32::from_be_bytes(bundle[10..14].try_into().unwrap()) as usize;
    let last = bundle.len() - 1;
    for (what, at) in [
        ("magic", 0),
        ("manifest", 14 + manifest / 2),
        ("signature", 14 + manifest + 10),
        ("first byte of a file", 14 + manifest + 64),
        ("middle", last / 2),
        ("last byte", last),
    ] {
        bundle[at] ^= 1;
        let refused = whole(&bundle, key).expect_err(what);
        println!("{what}, byte {at}: {refused}");
        bundle[at] ^= 1;
    }
    whole(&bundle, key).unwrap();
}
