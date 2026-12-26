//! The folder for temporary files of the real server, on the installed appliance.
#![cfg(feature = "bins")]
#![allow(clippy::unwrap_used)]
use std::path::{Path, PathBuf};

/// The settings that sv-sysd writes and the service unit must agree: the server runs as sv-vault under
/// ProtectSystem=strict, so it cannot make a folder in /run by itself, and it does not start without this one.
#[test]
fn the_service_unit_gives_the_server_its_folder_for_temporary_files() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sr-vaultd.toml");
    std::fs::write(&file, sv_appliance::render::vaultd(None)).unwrap();
    let config = sv_server::Config::load(&file).unwrap();
    let temp: &Path = &config.temp_dir;

    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../xtask/rootfs/etc/systemd/system/sr-vaultd.service"
    );
    let unit = std::fs::read_to_string(unit).unwrap();
    let values = |key: &str| -> Vec<String> {
        let lines = unit.lines().filter_map(|l| l.strip_prefix(key));
        lines
            .flat_map(|l| l.split_whitespace().map(str::to_owned))
            .collect()
    };
    assert!(values("ProtectSystem=").contains(&"strict".to_owned()));

    // Made by systemd for this user. The server refuses one that others can open, and the default mode is 0755.
    let made = values("RuntimeDirectory=")
        .iter()
        .any(|d| Path::new("/run").join(d) == temp)
        && values("RuntimeDirectoryMode=").contains(&"0700".to_owned());
    // Or a tmpfs of its own, or a folder that the server may write to and that is not on the disk of the vault.
    let own = values("TemporaryFileSystem=")
        .iter()
        .any(|m| m.split(':').next().map(Path::new) == Some(temp));
    let open: Vec<PathBuf> = values("ReadWritePaths=")
        .iter()
        .map(|p| PathBuf::from(p.trim_start_matches(['-', '+'])))
        .chain(
            values("PrivateTmp=")
                .contains(&"yes".to_owned())
                .then(|| "/tmp".into()),
        )
        .collect();
    let written = !temp.starts_with(sv_appliance::DATA) && open.iter().any(|p| temp.starts_with(p));
    assert!(
        made || own || written,
        "nothing gives the server {}",
        temp.display()
    );
}
