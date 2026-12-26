//! UEFI firmware that can start from a pvscsi disk, as the firmware of VMware does. The package of Debian leaves that driver out, so the
//! same source is built with it. Takes about five minutes; the file is kept in build/firmware. Only the test uses it.
use crate::docker::Container;
use crate::vm::DEBIAN;
use crate::{Res, jobs, root, say};
use std::fs;
use std::path::PathBuf;

/// Runs in the container. The options are those of debian/rules for OVMF_CODE_4M.secboot.fd, and PVSCSI_ENABLE.
const BUILD: &str = r#"
printf 'Types: deb-src\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' > /etc/apt/sources.list.d/source.sources
apt-get update
apt-get install -y --no-install-recommends dpkg-dev gcc g++ make nasm acpica-tools uuid-dev python3
cd /b
apt-get source edk2
cd edk2-*/
export PYTHON3_ENABLE=TRUE
. ./edksetup.sh
make -j "$SV_JOBS" -C BaseTools ARCH=X64
build -n "$SV_JOBS" -a X64 -t GCC5 -b RELEASE -p OvmfPkg/OvmfPkgX64.dsc \
  -DFD_SIZE_4MB -DSECURE_BOOT_ENABLE=TRUE -DSMM_REQUIRE=TRUE -DBUILD_SHELL=FALSE -DTPM2_ENABLE=TRUE -DPVSCSI_ENABLE=TRUE \
  --pcd PcdUninstallMemAttrProtocol=TRUE
cp Build/OvmfX64/RELEASE_GCC5/FV/OVMF_CODE.fd /b/code.fd
"#;

pub fn with_pvscsi() -> Res<PathBuf> {
    let to = root().join("build/firmware/OVMF_CODE_pvscsi.fd");
    if to.is_file() {
        return Ok(to);
    }
    say("building the UEFI firmware with the driver for pvscsi (once)");
    fs::create_dir_all(root().join("build/firmware"))?;
    let host = std::env::var("SV_VM_HOST").ok().filter(|h| !h.is_empty());
    let cpus = format!("--cpus={}", jobs());
    let args = [cpus.as_str(), "--memory=4g", "-v", "/b"];
    let c = Container::start("firmware", DEBIAN, host, &args, "/b")?;
    let env = [("DEBIAN_FRONTEND", "noninteractive"), ("SV_JOBS", &jobs())];
    c.quiet(&env, &["bash", "-ec", BUILD])?;
    // A name of its own until the file is complete.
    let part = to.with_extension("part");
    c.copy_out("/b/code.fd", &part)?;
    fs::rename(part, &to)?;
    Ok(to)
}
