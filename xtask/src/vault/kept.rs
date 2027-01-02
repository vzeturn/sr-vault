//! Secrets that the server said it has kept, a backup of them and a restore.
use super::{OWNER, THRESHOLD, Vault, call, call_as, enrol, raw, session, status, text, wanted};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::process::Child;
use std::time::Instant;
use sv_appliance::secret::SecretText;

const BACKUP: &str = "/vm/backup.svbak";
/// Three writers, one request after the other. Id and value go to /vm/kept only after the answer 200; another answer is
/// printed and ends the writer. "Too many requests" and a refused connection (the server limits new ones) only make it
/// slower; 30 refused ones in a row: the machine is off. $1: the round, $2: the header of the session.
const WRITERS: &str = r#"
write() {
  n=0; gone=0
  while :; do
    n=$((n + 1)); name="$1-$3-$n"
    body='{"name":"test/cut-'$name'","kind":"login","sensitivity":"normal","description":"","tags":{},"expires_at":null,"require_reason":false,"require_approval":false,"values":{"username":"cut","password":"value-'$name'"}}'
    answer=$(curl -ks -w ' %{http_code}' -m 10 -b /vm/writers -H "$2" -H 'Content-Type: application/json' -d "$body" https://127.0.0.1:8050/api/v1/secrets)
    case "$answer" in
      *' 200') gone=0 ;;
      *' 429') sleep 0.2; continue ;;
      *' 000') gone=$((gone + 1)); [ "$gone" -lt 30 ] || return 0; sleep 0.2; continue ;;
      *) echo "$name: $answer"; return 1 ;;
    esac
    id=$(printf '%s' "$answer" | grep -o '"id":"[^"]*"' | head -n 1 | cut -d '"' -f 4)
    printf '%s %s\n' "$id" "value-$name" >>/vm/kept
  done
}
for w in 1 2 3; do write "$1" "$2" "$w" & done
wait
"#;
/// Prints the line of every kept secret that does not come back with its value, and the status. $1: the header of the session.
const LOST: &str = r#"
while read -r id value; do
  for try in $(seq 100); do
    answer=$(curl -ks -w ' %{http_code}' -m 20 -b /vm/cookies -H "$1" -H 'Content-Type: application/json' -d '{"fields":[],"reason":null,"version":null}' "https://127.0.0.1:8050/api/v1/secrets/$id/reveal")
    case "$answer" in *' 429' | *' 000') sleep 0.2 ;; *) break ;; esac
  done
  case "$answer" in *"\"$value\""*) ;; *) echo "$id $value: status ${answer##* }" ;; esac
done </vm/kept
"#;

fn answer_to_file(h: &Host, code: &str, file: &str) -> Res<(String, String)> {
    h.c.run(&["rm", "-f", "/vm/cookies"])?;
    let (setup, data) = (format!("X-Setup-Code: {code}"), format!("@{file}"));
    let out = h.c.output(&[
        "curl",
        "-ks",
        "-m",
        "300",
        "-b",
        "/vm/cookies",
        "-c",
        "/vm/cookies",
        "-H",
        &setup,
        "-H",
        "Content-Type: application/octet-stream",
        "--data-binary",
        &data,
        "-w",
        "\n%{http_code}",
        "https://127.0.0.1:8050/api/v1/restore/new",
    ])?;
    let (answer, status) = out.rsplit_once('\n').unwrap_or(("", &out));
    Ok((status.to_owned(), answer.to_owned()))
}

/// Gives the shares of the backup in the browser that sent the file.
fn give_shares(h: &Host, shares: &[String]) -> Res<Value> {
    let mut last = Value::Null;
    for share in shares {
        last = call(h, "restore/shares", Some(&json!({ "share": share })))?;
    }
    Ok(last)
}

impl Vault {
    fn as_owner(&self, h: &Host) -> Res<String> {
        let (_, csrf) = session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        Ok(csrf)
    }

    /// Writes until the server is gone.
    pub fn write_until_the_end(&self, h: &Host, round: u32) -> Res<Child> {
        let csrf = self.as_owner(h)?;
        h.c.run(&["cp", "/vm/cookies", "/vm/writers"])?;
        h.c.spawn(&["sh", "-c", WRITERS, "sh", &round.to_string(), &csrf])
    }

    /// Every secret of the writers has its value, and no record of the audit is missing or changed.
    pub fn acknowledged_are_there(&self, h: &Host) -> Res<usize> {
        let csrf = self.as_owner(h)?;
        let lost = h.c.output(&["sh", "-c", LOST, "sh", &csrf])?;
        if !lost.is_empty() {
            let n = lost.lines().count();
            return Err(format!("FAILED: {n} acknowledged secrets are lost:\n{lost}").into());
        }
        let audit = call(h, "audit/verify", None)?;
        if !audit["first_bad_seq"].is_null() {
            return Err(format!("FAILED: the audit chain is broken: {audit}").into());
        }
        Ok(h.c.output(&["cat", "/vm/kept"])?.lines().count())
    }

    /// The owner makes a backup and downloads it.
    pub fn backup(&self, h: &Host) -> Res<()> {
        let csrf = self.as_owner(h)?;
        let made = call_as(h, "backup", Some(&json!({})), &csrf)?;
        let url = format!(
            "https://127.0.0.1:8050/api/v1/backups/{}/file",
            text(&made, "id")?
        );
        h.c.run(&[
            "curl",
            "-ksf",
            "-m",
            "300",
            "-b",
            "/vm/cookies",
            "-o",
            BACKUP,
            &url,
        ])
    }

    /// The backup into a machine without a vault. What is not whole or not allowed is refused first.
    pub fn restore(&self, h: &Host, setup_code: &str) -> Res<()> {
        wanted(&status(h)?, "initialised", false)?;
        let shares = &self.shares[..usize::from(THRESHOLD)];
        let (code, _) = answer_to_file(h, "AAAAA-AAAAA-AAAAA-AAAAA", BACKUP)?;
        if code != "403" {
            return Err(format!("a restore with a wrong setup code: status {code}").into());
        }
        h.c.run(&["cp", BACKUP, "/vm/cut.svbak"])?;
        h.c.run(&["truncate", "-s", "-1000", "/vm/cut.svbak"])?;
        let (code, _) = answer_to_file(h, setup_code, "/vm/cut.svbak")?;
        if code == "200" && give_shares(h, shares).is_ok() {
            return Err("the server took a backup without its end".into());
        }
        wanted(&status(h)?, "initialised", false)?;

        let (code, _) = answer_to_file(h, setup_code, BACKUP)?;
        if code != "200" {
            return Err(format!("the backup was not taken: status {code}").into());
        }
        wanted(&give_shares(h, shares)?, "done", true)?;
        let end = Instant::now() + h.scale(120);
        while !call(h, "status", None)
            .is_ok_and(|s| s["sealed"] == true && s["initialised"] == true)
        {
            if Instant::now() > end {
                return Err("the server did not start again after the restore".into());
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        Ok(())
    }

    /// The account that the recovery made is the owner; the one of before opens nothing.
    pub fn new_owner(&self, h: &Host, name: &str, password: &SecretText, code: &str) -> Res<()> {
        enrol(h, name, password.expose(), code, &self.step)?;
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let old = json!({ "username": OWNER, "password": self.password.expose() });
        let (status, _) = raw(
            h,
            "POST",
            "auth/local",
            Some(&old),
            "Accept: application/json",
        )?;
        if status == "200" {
            return Err("the owner of before still signs in".into());
        }
        Ok(())
    }
}
