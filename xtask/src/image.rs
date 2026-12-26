//! Builds the programs and the signed system image (kernel, initramfs, squashfs root) in a container.
use crate::docker::Container;
use crate::rootfs::*;
use crate::{Res, jobs, root, say, sbom, sign::Key, ui};
use semver::Version;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use sv_appliance::bundle::{self, Entry, Manifest, ORDER, Part};

/// What stands at /usr/bin/sr-vaultd. The two test forms never get into a file that `iso` or `update-bundle` makes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Server {
    Real,
    /// Healthy test server.
    Stub,
    /// Ends at once with an error.
    Broken,
}

pub struct Builder {
    pub box_: Container,
    pub key: Key,
    out: PathBuf,
}

/// Kernel, initrd, squashfs, manifest and signature in one folder of this machine.
pub struct Image {
    pub dir: PathBuf,
    pub version: Version,
}

const R: &str = "/w/rootfs";
/// The initramfs without the hash of the root file system, which is different in every image.
const INITRD_BASE: &str = "/w/image/initrd.base";

impl Builder {
    pub fn new() -> Res<Self> {
        let key = Key::load()?;
        let out = root().join("build");
        fs::create_dir_all(&out)?;
        say("starting the build container");
        let cpus = format!("--cpus={}", jobs());
        let (cargo, target, work) = match crate::docker::host_dir() {
            Some(d) => (
                format!("{d}/cargo:/usr/local/cargo/registry"),
                format!("{d}/target:/target"),
                format!("{d}/w:/w"),
            ),
            None => (
                "sv-test-cargo:/usr/local/cargo/registry".into(),
                "sv-test-target:/target".into(),
                "/w".into(),
            ),
        };
        // mmdebstrap mounts /proc in the new root and makes device files.
        let args = [
            "--privileged",
            &cpus,
            "--memory=8g",
            "-v",
            &cargo,
            "-v",
            &target,
            "-v",
            &work,
        ];
        let box_ = Container::start("build", BUILDER, None, &args, "/w")?;
        let b = Self { box_, key, out };
        b.prepare()?;
        b.programs()?;
        b.root_fs()?;
        Ok(b)
    }

    fn prepare(&self) -> Res<()> {
        let c = &self.box_;
        let list = self.out.join("sources.list");
        fs::write(&list, sources().join("\n") + "\n")?;
        c.run(&["rm", "-rf", "/etc/apt/sources.list.d"])?;
        c.copy_in(&list, "/etc/apt/sources.list")?;
        c.quiet(&[], &["apt-get", "update"])?;
        let mut a = vec![
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "--allow-downgrades",
        ];
        a.extend(TOOLS);
        c.quiet(&[("DEBIAN_FRONTEND", "noninteractive")], &a)
    }

    fn programs(&self) -> Res<()> {
        say("building the programs");
        let c = &self.box_;
        let git = Command::new("git")
            .current_dir(root())
            .args(["ls-files", "--cached", "--others", "--exclude-standard"])
            .output()?;
        let files: String = String::from_utf8(git.stdout)?
            .lines()
            .filter(|f| root().join(f).is_file())
            .map(|f| format!("{f}\n"))
            .collect();
        c.run(&["mkdir", "-p", "/src", "/w/image"])?;
        c.send_files(&root(), &files, "/src")?;
        let jobs = jobs();
        let mut env = vec![
            ("CARGO_TARGET_DIR", "/target"),
            ("CARGO_BUILD_JOBS", &jobs),
            // The toolchain file also asks for the browser target, which is not needed here.
            ("RUSTUP_TOOLCHAIN", TOOLCHAIN),
            (
                "RUSTFLAGS",
                "--remap-path-prefix=/src=sr-vault --remap-path-prefix=/usr/local/cargo=cargo",
            ),
            ("SOURCE_DATE_EPOCH", EPOCH),
        ];
        if ui::exists() {
            ui::build(c, &env, TOOLCHAIN)?;
            env.push(("SV_UI_DIST", ui::DIST));
        } else {
            say("this source has no browser interface yet: the image goes without it");
        }
        let manifest = "--manifest-path=/src/Cargo.toml";
        c.run_env(
            &env,
            &[
                "cargo",
                "build",
                manifest,
                "--release",
                "--locked",
                "-p",
                "sv-server",
                "-p",
                "sv-appliance",
                "--bins",
                "--example",
                "stub-vaultd",
            ],
        )?;
        let tree = |of: &[&str]| {
            let fixed = [
                "cargo", "tree", manifest, "--locked", "-e", "normal", "--prefix", "none", "-f",
                "{p}|{l}",
            ];
            c.output(&[&fixed, of].concat())
        };
        let mut crates = tree(&["-p", "sv-server", "-p", "sv-appliance"])?;
        if ui::exists() {
            crates += "\n";
            crates += &tree(&["-p", "sv-ui", "--target", "wasm32-unknown-unknown"])?;
        }
        fs::write(self.out.join("crates.txt"), crates)?;
        Ok(())
    }

    fn root_fs(&self) -> Res<()> {
        say("building the root file system");
        let c = &self.box_;
        let env = [
            ("SOURCE_DATE_EPOCH", EPOCH),
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("INITRD", "No"),
        ];
        let include = format!("--include={}", PACKAGES.join(","));
        let sources = sources();
        let mut a = vec![
            "mmdebstrap",
            "--quiet",
            "--mode=root",
            "--variant=essential",
            "--aptopt=Acquire::Check-Valid-Until \"false\"",
            &include,
            "trixie",
            R,
        ];
        a.extend(sources.iter().map(String::as_str));
        // The unpacked packages are the slowest step and change only with these inputs.
        let key = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, a.join("\n").as_bytes());
        let cached = format!(
            "/target/base-{}.tar",
            sv_appliance::secret::hex(&key.as_ref()[..8])
        );
        if c.succeeds(&["test", "-f", &cached]) {
            c.run(&["mkdir", R])?;
            c.run(&[
                "tar",
                "-x",
                "--numeric-owner",
                "--xattrs",
                "--xattrs-include=*",
                "-p",
                "-f",
                &cached,
                "-C",
                R,
            ])?;
        } else {
            c.quiet(&env, &a)?;
            let half = format!("{cached}.new");
            c.run(&[
                "tar",
                "-c",
                "--numeric-owner",
                "--xattrs",
                "--xattrs-include=*",
                "-f",
                &half,
                "-C",
                R,
                ".",
            ])?;
            c.run(&["mv", &half, &cached])?;
        }

        // Our files over it, all owned by root.
        let overlay = root().join("xtask/rootfs");
        let mut list = Vec::new();
        walk(&overlay, &overlay, &mut list)?;
        c.run(&["mkdir", "-p", "/w/overlay"])?;
        c.send_files(&overlay, &list.join("\n"), "/w/overlay")?;
        c.run(&["chmod", "-R", "u=rwX,go=rX", "/w/overlay"])?;
        c.run(&["cp", "-a", "/w/overlay/.", R])?;

        let mut debs = c.output(&[
            "dpkg-query",
            &format!("--admindir={R}/var/lib/dpkg"),
            "-W",
            "-f",
            "${Package}\t${Version}\t${Architecture}\n",
        ])?;
        c.run(&["mkdir", "-p", "/w/unpack", "/w/image"])?;
        for (package, files) in UNPACKED {
            let url = c.output(&["apt-get", "download", "--print-uris", package])?;
            let name = url
                .split_whitespace()
                .nth(1)
                .ok_or("no package file")?
                .to_owned();
            c.quiet(
                &[],
                &[
                    "env",
                    "-C",
                    "/w/unpack",
                    "apt-get",
                    "download",
                    "-o",
                    "APT::Sandbox::User=root",
                    package,
                ],
            )?;
            let deb = format!("/w/unpack/{name}");
            c.run(&["dpkg-deb", "-x", &deb, &format!("/w/unpack/{package}")])?;
            debs += &c.output(&[
                "dpkg-deb",
                "-W",
                "--showformat=${Package}\t${Version}\t${Architecture}\n",
                &deb,
            ])?;
            for (from, to) in *files {
                c.run(&[
                    "install",
                    "-D",
                    "-m",
                    "0644",
                    &format!("/w/unpack/{package}/{from}"),
                    &format!("{R}/{to}"),
                ])?;
            }
            let doc = format!("usr/share/doc/{package}/copyright");
            let from = format!("/w/unpack/{package}/{doc}");
            if c.succeeds(&["test", "-f", &from]) {
                c.run(&["install", "-D", "-m", "0644", &from, &format!("{R}/{doc}")])?;
            }
        }
        fs::write(self.out.join("debian.txt"), debs)?;

        for (bin, to) in [
            ("sv-sysd", "usr/sbin"),
            ("sv-installer", "usr/sbin"),
            ("sv-console", "usr/bin"),
        ] {
            c.run(&[
                "install",
                "-m",
                "0755",
                &format!("/target/release/{bin}"),
                &format!("{R}/{to}/{bin}"),
            ])?;
        }
        self.put("closed.nft", sv_appliance::firewall::CLOSED.as_bytes())?;
        self.put("update.pub", self.key.public())?;
        self.finish_root()
    }

    fn put(&self, name: &str, data: &[u8]) -> Res<()> {
        let f = self.out.join(name);
        fs::write(&f, data)?;
        self.box_.copy_in(&f, "/w/image/one-file")?;
        self.box_.run(&[
            "install",
            "-D",
            "-o",
            "0",
            "-g",
            "0",
            "-m",
            "0644",
            "/w/image/one-file",
            &format!("{R}/usr/lib/sv/{name}"),
        ])
    }

    fn finish_root(&self) -> Res<()> {
        let c = &self.box_;
        let r = |p: &str| format!("{R}/{p}");
        let kernel = c.output(&["ls", &r("usr/lib/modules")])?.trim().to_owned();
        if kernel.is_empty() || kernel.contains(char::is_whitespace) {
            return Err(format!("expected exactly one kernel, found: {kernel}").into());
        }
        let out: Vec<String> = MODULES_OUT
            .iter()
            .map(|m| r(&format!("usr/lib/modules/{kernel}/kernel/{m}")))
            .collect();
        let mut a = vec!["rm", "-rf"];
        a.extend(out.iter().map(String::as_str));
        c.run(&a)?;
        let env = [("SOURCE_DATE_EPOCH", EPOCH)];
        let inside = |args: &[&str]| -> Res<()> { c.quiet(&env, &[&["chroot", R], args].concat()) };
        c.run(&["mount", "-t", "proc", "proc", &r("proc")])?;
        inside(&["depmod", &kernel])?;
        inside(&["systemd-sysusers"])?;
        // No password fits "*", and there is no shell behind the account.
        c.run(&[
            "sed",
            "-i",
            "s|^root:.*|root:*:0:0:root:/root:/usr/sbin/nologin|",
            &r("etc/passwd"),
        ])?;
        c.run(&[
            "find",
            &r("etc"),
            "-maxdepth",
            "1",
            "-name",
            "shadow",
            "-exec",
            "sed",
            "-i",
            "s|^root:[^:]*:|root:*:|",
            "{}",
            ";",
        ])?;
        for unit in MASKED {
            c.run(&[
                "ln",
                "-sf",
                "/dev/null",
                &r(&format!("etc/systemd/system/{unit}")),
            ])?;
        }
        inside(&["systemctl", "--root=/", "preset-all"])?;
        inside(&["update-initramfs", "-c", "-k", &kernel])?;
        let initrd = format!("/boot/initrd.img-{kernel}");
        let inner = c.output(&["chroot", R, "lsinitramfs", &initrd])?;
        let modules = r(&format!("usr/lib/modules/{kernel}"));
        let builtin = c.output(&["cat", &format!("{modules}/modules.builtin")])?;
        let system = c.output(&["find", &modules, "-name", "*.ko*"])?;
        for (wanted, files, place) in [
            (BOOT_DRIVERS, &inner, "initramfs"),
            (SYSTEM_DRIVERS, &system, "system"),
        ] {
            let gone = missing_drivers(wanted, files, &builtin);
            if !gone.is_empty() {
                return Err(format!("drivers missing in the {place}: {}", gone.join(", ")).into());
            }
        }
        c.run(&["umount", &r("proc")])?;
        c.run(&[
            "mv",
            &r(&format!("boot/vmlinuz-{kernel}")),
            "/w/image/vmlinuz",
        ])?;
        c.run(&["mv", &r(&format!("boot/initrd.img-{kernel}")), INITRD_BASE])?;
        c.run(&["chmod", "0644", "/w/image/vmlinuz", INITRD_BASE])?;
        let gone: Vec<String> = REMOVED.iter().map(|p| r(p)).collect();
        let mut a = vec!["rm", "-rf"];
        a.extend(gone.iter().map(String::as_str));
        c.run(&a)?;
        c.run(&[
            "find",
            &r("usr/share/doc"),
            "(",
            "-type",
            "f",
            "-o",
            "-type",
            "l",
            ")",
            "!",
            "-name",
            "copyright*",
            "-delete",
        ])?;
        c.run(&[
            "find",
            &r("usr/bin"),
            &r("usr/sbin"),
            "(",
            "-name",
            "apt-*",
            "-o",
            "-name",
            "perl5*",
            "-o",
            "-name",
            "debconf*",
            ")",
            "-delete",
        ])?;
        // No program in the image may raise its rights.
        c.run(&[
            "find",
            &r("usr"),
            "-type",
            "f",
            "-perm",
            "/6000",
            "-exec",
            "chmod",
            "ug-s",
            "{}",
            "+",
        ])?;
        c.run(&["mkdir", "-p", &r("boot"), &r("data")])?;
        for (target, link) in [
            ("/run/sv/resolv.conf", "etc/resolv.conf"),
            ("/run/sv/localtime", "etc/localtime"),
        ] {
            c.run(&["ln", "-sfn", target, &r(link)])?;
        }
        c.run(&[
            "rm",
            "-f",
            &r("etc/machine-id"),
            &r("etc/timezone"),
            &r("var/lib/dbus/machine-id"),
        ])?;
        c.run(&["touch", &r("etc/machine-id")])
    }

    /// Adds the hash tree of dm-verity behind the root file system, and its hash to the initramfs. The TPM holds the hash of the
    /// initramfs, so a changed root file system cannot be started with the key of the data partition.
    fn seal_root(&self, squash: &str) -> Res<()> {
        let c = &self.box_;
        let size = c.output(&["stat", "-c", "%s", squash])?.trim().to_owned();
        c.quiet(
            &[],
            &[
                "veritysetup",
                "format",
                "--hash=sha256",
                "--data-block-size=4096",
                "--hash-block-size=4096",
                // Fixed, so that the same sources give the same image.
                "--salt=-",
                "--uuid=5afe0000-0000-4000-8000-000000000001",
                "--root-hash-file=/w/image/root.hash",
                &format!("--hash-offset={size}"),
                squash,
                squash,
            ],
        )?;
        let hash = c.output(&["cat", "/w/image/root.hash"])?;
        let hash = hash.trim();
        if hash.len() != 64 || size.parse::<u64>()? % 4096 != 0 {
            return Err(format!("unexpected root hash {hash:?} or size {size}").into());
        }
        let part = self.out.join("root.cpio");
        fs::write(&part, cpio("sv", "root", &format!("{hash} {size}\n")))?;
        c.copy_in(&part, "/w/image/root.cpio")?;
        let initrd = format!("/w/image/{}", Part::Initrd.file_name());
        c.run(&["cp", INITRD_BASE, &initrd])?;
        // The kernel finds a further archive only at a multiple of four bytes.
        c.run(&["truncate", "-s", "%4", &initrd])?;
        c.quiet(
            &[],
            &[
                "dd",
                "if=/w/image/root.cpio",
                &format!("of={initrd}"),
                "oflag=append",
                "conv=notrunc",
            ],
        )
    }

    /// Writes the variable part (version, server program), packs the root and signs the manifest.
    pub fn image(&self, version: &Version, server: Server) -> Res<Image> {
        say(&format!("packing the system image {version}"));
        let c = &self.box_;
        let from = match server {
            Server::Real => "/target/release/sr-vaultd",
            Server::Stub => "/target/release/examples/stub-vaultd",
            Server::Broken => "/usr/bin/false",
        };
        c.run(&[
            "install",
            "-m",
            "0755",
            from,
            &format!("{R}/usr/bin/sr-vaultd"),
        ])?;
        self.put("version", format!("{version}\n").as_bytes())?;
        // Links in the image are absolute and point nowhere in the container.
        let there = |p: &str| {
            ["-e", "-L"]
                .iter()
                .any(|t| c.succeeds(&["test", t, &format!("{R}/{p}")]))
        };
        for p in NEEDED {
            if !there(p) {
                return Err(format!("{p} is missing in the image").into());
            }
        }
        for p in FORBIDDEN {
            if there(p) {
                return Err(format!("{p} must not be in the image").into());
            }
        }
        let loose = c.output(&["find", R, "-xdev", "-type", "f", "-perm", "/6002"])?;
        if !loose.trim().is_empty() {
            return Err(format!("files with set-id or world-writable mode: {loose}").into());
        }
        let squash = format!("/w/image/{}", Part::Root.file_name());
        let jobs = jobs();
        c.quiet(
            &[("SOURCE_DATE_EPOCH", EPOCH)],
            &[
                "mksquashfs",
                R,
                &squash,
                "-noappend",
                "-comp",
                "zstd",
                "-Xcompression-level",
                // Test images live only for some minutes.
                if server == Server::Real { "19" } else { "3" },
                "-b",
                "256K",
                "-processors",
                &jobs,
                "-no-progress",
                "-no-exports",
            ],
        )?;
        self.seal_root(&squash)?;

        let dir = self.out.join(format!("image-{version}"));
        fs::create_dir_all(&dir)?;
        let mut files = Vec::new();
        for part in ORDER {
            let to = dir.join(part.file_name());
            c.copy_out(&format!("/w/image/{}", part.file_name()), &to)?;
            let e: Entry = bundle::entry_of(part, &mut fs::File::open(&to)?)?;
            files.push(e);
        }
        let m = Manifest {
            format: 1,
            version: version.clone(),
            arch: bundle::ARCH.into(),
            files,
        };
        let bytes = serde_json::to_vec(&m)?;
        let signature = self.key.sign(&bundle::signed_bytes(&bytes));
        bundle::verify_manifest(&bytes, &signature, self.key.public())?;
        fs::write(dir.join("manifest.json"), bytes)?;
        fs::write(dir.join("manifest.sig"), signature)?;
        let read = |n: &str| fs::read_to_string(self.out.join(n));
        let bom = sbom::cyclonedx(
            &version.to_string(),
            &read("debian.txt")?,
            &read("crates.txt")?,
        );
        fs::write(dir.join("sbom.cdx.json"), serde_json::to_vec_pretty(&bom)?)?;
        Ok(Image {
            dir,
            version: version.clone(),
        })
    }
}

impl Image {
    /// One stream for the update page or a medium.
    pub fn write_bundle(&self, to: &std::path::Path) -> Res<()> {
        let mut out = fs::File::create(to)?;
        let head = bundle::header(
            &fs::read(self.dir.join("manifest.json"))?,
            &fs::read(self.dir.join("manifest.sig"))?,
        )?;
        std::io::Write::write_all(&mut out, &head)?;
        for p in ORDER {
            std::io::copy(&mut fs::File::open(self.dir.join(p.file_name()))?, &mut out)?;
        }
        out.sync_all()?;
        Ok(())
    }
}

/// Archive for the kernel (cpio, "newc") with one folder and one file in it, owned by root and without times.
fn cpio(folder: &str, name: &str, content: &str) -> Vec<u8> {
    let mut o = Vec::new();
    let file = format!("{folder}/{name}");
    for (i, (path, mode, data)) in [
        (folder, 0o040_755, ""),
        (&file, 0o100_644, content),
        ("TRAILER!!!", 0, ""),
    ]
    .into_iter()
    .enumerate()
    {
        let fields = [
            i + 1,
            mode,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            path.len() + 1,
            0,
        ];
        o.extend(b"070701");
        o.extend(fields.iter().flat_map(|f| format!("{f:08x}").into_bytes()));
        for part in [&[path.as_bytes(), &[0]].concat(), data.as_bytes()] {
            o.extend(part);
            o.resize(o.len().next_multiple_of(4), 0);
        }
    }
    o
}

fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) -> Res<()> {
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            walk(base, &p, out)?;
        } else if p.file_name().is_some_and(|n| n != ".DS_Store") {
            out.push(
                p.strip_prefix(base)?
                    .to_str()
                    .ok_or("file name")?
                    .to_owned(),
            );
        }
    }
    out.sort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::cpio;

    #[test]
    fn archive_for_the_kernel() {
        let a = cpio("sv", "root", "abc 1\n");
        assert_eq!(a.len() % 4, 0);
        let text = String::from_utf8_lossy(&a);
        assert_eq!(text.matches("070701").count(), 3);
        // Header of 110 bytes, name with a zero, content, each filled up to four bytes.
        let file = &a[116..];
        assert_eq!(&file[54..62], b"00000006");
        assert_eq!(&file[94..102], b"00000008");
        assert_eq!(&file[110..118], b"sv/root\0");
        assert_eq!(&file[120..126], b"abc 1\n");
        assert!(text[244..].starts_with("070701") && text.ends_with("TRAILER!!!\0\0\0\0"));
    }
}
