//! Thin layer over the docker command line client: argument lists only, no shell.
use crate::Res;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};

pub struct Container {
    pub name: String,
    host: Option<String>,
    /// Folder that is emptied before and after the work; it can be a folder of the docker host.
    scratch: &'static str,
}

fn base(host: Option<&str>) -> Command {
    let mut c = Command::new("docker");
    if let Some(h) = host {
        // Wins over a context as well.
        c.env("DOCKER_HOST", h).env_remove("DOCKER_CONTEXT");
    }
    c
}

fn finish(mut c: Command, what: &str) -> Res<()> {
    let s = c.stdin(Stdio::null()).status()?;
    if s.success() {
        Ok(())
    } else {
        Err(format!("{what}: {s}").into())
    }
}

impl Container {
    /// Starts an idle container. `args` are options of docker run.
    pub fn start(
        kind: &str,
        image: &str,
        host: Option<String>,
        args: &[&str],
        scratch: &'static str,
    ) -> Res<Self> {
        let me = Self {
            scratch,
            name: format!("srvault-{kind}-{}", std::process::id()),
            host,
        };
        let mut c = base(me.host.as_deref());
        c.args(["run", "-d", "--rm", "--init", "--name", &me.name])
            .args(args)
            .args([image, "sleep", "infinity"])
            .stdout(Stdio::null());
        finish(c, "docker run")?;
        me.empty_scratch()?;
        Ok(me)
    }

    /// Another idle container in the network of this one: what listens there on the loopback is reached from here too.
    pub fn beside(&self, kind: &str, image: &str, dockerfile: &str) -> Res<Self> {
        build_image(self.host.as_deref(), image, dockerfile)?;
        let network = format!("container:{}", self.name);
        let args = ["--network", &network, "--memory=768m"];
        Self::start(kind, image, self.host.clone(), &args, "/tmp")
    }

    fn empty_scratch(&self) -> Res<()> {
        self.quiet(
            &[],
            &["find", self.scratch, "-xdev", "-mindepth", "1", "-delete"],
        )
    }

    fn docker(&self) -> Command {
        base(self.host.as_deref())
    }

    fn exec(&self, env: &[(&str, &str)], args: &[&str], interactive: bool) -> Command {
        let mut c = self.docker();
        c.arg("exec");
        if interactive {
            c.arg("-i");
        }
        for (k, v) in env {
            c.arg("-e").arg(format!("{k}={v}"));
        }
        c.arg(&self.name).args(args);
        c
    }

    pub fn run(&self, args: &[&str]) -> Res<()> {
        self.run_env(&[], args)
    }
    pub fn run_env(&self, env: &[(&str, &str)], args: &[&str]) -> Res<()> {
        finish(self.exec(env, args, false), &args.join(" "))
    }
    /// Runs without output; only the end of it is shown on failure.
    pub fn quiet(&self, env: &[(&str, &str)], args: &[&str]) -> Res<()> {
        self.output_env(env, args).map(drop)
    }
    pub fn output(&self, args: &[&str]) -> Res<String> {
        self.output_env(&[], args)
    }
    fn output_env(&self, env: &[(&str, &str)], args: &[&str]) -> Res<String> {
        let o = self.exec(env, args, false).stdin(Stdio::null()).output()?;
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        if o.status.success() {
            return Ok(out);
        }
        let all = out + &String::from_utf8_lossy(&o.stderr);
        let lines: Vec<&str> = all.lines().collect();
        Err(format!(
            "{}: {}\n{}",
            args.join(" "),
            o.status,
            lines[lines.len().saturating_sub(40)..].join("\n")
        )
        .into())
    }
    pub fn succeeds(&self, args: &[&str]) -> bool {
        self.output(args).is_ok()
    }

    /// Takes the container off its network. It keeps only its own loopback interface.
    pub fn cut_network(&self) -> Res<()> {
        let mut c = self.docker();
        c.args(["network", "disconnect", "bridge", &self.name]);
        finish(c, "docker network disconnect")
    }

    /// Program with open standard input and output.
    pub fn spawn(&self, args: &[&str]) -> Res<Child> {
        Ok(self
            .exec(&[], args, true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?)
    }

    pub fn copy_in(&self, from: &Path, to: &str) -> Res<()> {
        let mut c = self.docker();
        c.args(["cp", "-q"])
            .arg(from)
            .arg(format!("{}:{to}", self.name));
        finish(c, "docker cp")
    }
    pub fn copy_out(&self, from: &str, to: &Path) -> Res<()> {
        let mut c = self.docker();
        c.args(["cp", "-q"])
            .arg(format!("{}:{from}", self.name))
            .arg(to);
        finish(c, "docker cp")
    }

    /// Writes a tar of `names` in the folder `dir` of the container into the file `to`. Holes stay holes.
    pub fn pack(&self, dir: &str, names: &[&str], to: &Path) -> Res<()> {
        let mut args = vec!["tar", "-c", "--sparse", "-f", "-", "-C", dir];
        args.extend(names);
        let mut c = self.exec(&[], &args, false);
        c.stdout(std::fs::File::create(to)?);
        finish(c, "tar of the files of the container")
    }

    /// The way back of `pack`.
    pub fn unpack(&self, from: &Path, dir: &str) -> Res<()> {
        let args = ["tar", "-x", "-f", "-", "-C", dir];
        let mut c = self.exec(&[], &args, true);
        let s = c.stdin(std::fs::File::open(from)?).status()?;
        if s.success() {
            Ok(())
        } else {
            Err(format!("tar into the container: {s}").into())
        }
    }

    /// Unpacks the files (paths below `dir`, one per line of `list`) into the folder `to` of the container.
    pub fn send_files(&self, dir: &Path, list: &str, to: &str) -> Res<()> {
        let file = std::env::temp_dir().join(format!("{}.list", self.name));
        std::fs::write(&file, list)?;
        let mut tar = Command::new("tar")
            .env("COPYFILE_DISABLE", "1")
            .current_dir(dir)
            .args(["-c", "-f", "-", "-T"])
            .arg(&file)
            .stdout(Stdio::piped())
            .spawn()?;
        let pipe = tar.stdout.take().ok_or("no pipe")?;
        let args = [
            "tar",
            "-x",
            "-f",
            "-",
            "-C",
            to,
            "--no-same-owner",
            "--no-same-permissions",
            "--warning=no-unknown-keyword",
        ];
        let sent = self.exec(&[], &args, true).stdin(pipe).status()?;
        let packed = tar.wait()?;
        std::fs::remove_file(&file)?;
        if sent.success() && packed.success() {
            Ok(())
        } else {
            Err("the sources could not be sent to the container".into())
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = self.empty_scratch();
        let _ = self
            .docker()
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// True when containers of this docker host can use hardware virtualisation.
pub fn has_kvm(host: Option<&str>, image: &str) -> bool {
    let mut c = base(host);
    c.args([
        "run", "--rm", "--device", "/dev/kvm", image, "test", "-w", "/dev/kvm",
    ]);
    c.stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Builds an image from the text of a Dockerfile. Docker keeps the layers: the next time it takes a moment.
pub fn build_image(host: Option<&str>, tag: &str, dockerfile: &str) -> Res<()> {
    let mut child = base(host)
        .args(["build", "-q", "-t", tag, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or("no pipe")?
        .write_all(dockerfile.as_bytes());
    let s = child.wait()?;
    sent?;
    if s.success() {
        Ok(())
    } else {
        Err(format!("docker build {tag}: {s}").into())
    }
}

/// The output of one command in a container that is gone afterwards.
pub fn run_once(host: Option<&str>, image: &str, args: &[&str]) -> Res<String> {
    let o = base(host)
        .args(["run", "--rm", image])
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if !o.status.success() {
        return Err(format!("docker run {image}: {}", o.status).into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Folder of the docker host for the build cache and the work files, when they shall not lie in the store of docker.
pub fn host_dir() -> Option<String> {
    std::env::var("SV_DOCKER_DIR")
        .ok()
        .filter(|d| d.starts_with('/') && !d.contains(':'))
        .map(|d| d.trim_end_matches('/').to_owned())
}
