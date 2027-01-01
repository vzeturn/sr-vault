use crate::render::{Names, by_way, fill, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written, escape};

const REST: &str = r#"
# curl reads the credentials from the environment itself: they are in no argument.
read_secret() {
  curl --fail --silent --show-error --max-time 10 --cacert "$SRV_CA_FILE" \
    --variable %SRV_ROLE_ID --variable %SRV_SECRET_ID \
    --header 'Content-Type: application/json' \
    --expand-data '{"role_id":"{{SRV_ROLE_ID:json}}","secret_id":"{{SRV_SECRET_ID:json}}"}' \
    «LOGIN» | jq -er .token |
    curl --fail --silent --show-error --max-time 10 --cacert "$SRV_CA_FILE" \
      --variable token@- --expand-header 'Authorization: Bearer {{token:trim}}' \
      «URL» | jq -e .values
}
"#;

const AWS: &str = r#"
# The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
read_secret() {
  aws secretsmanager get-secret-value --secret-id «NAME» \
    --endpoint-url «ORIGIN» --region us-east-1 --ca-bundle "$SRV_CA_FILE" \
    --query SecretString --output text
}
"#;

const AWS_PLAIN: &str = r#"
# The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
read_secret() {
  aws secretsmanager get-secret-value --secret-id «NAME» \
    --endpoint-url «ORIGIN» --region us-east-1 --ca-bundle "$SRV_CA_FILE" \
    --output json | jq '{SecretString}'
}
"#;

const MEMORY: &str = r#"
values='' read_at=0

# Sets $values and keeps them for a minute; "secret fresh" reads them again.
# What $( ) reads is lost at its end: call "secret" before it.
secret() {
  if [[ ${1:-} == fresh || -z $values || $((SECONDS - read_at)) -gt 60 ]]; then
    values=$(read_secret) || return
    read_at=$SECONDS
  fi
}
"#;

const FIELD: &str = r#"
field() { printf '%s' "$values" | jq -er ".$1"; }
"#;

/// Runs one statement with $values. The password is in no argument.
fn run(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => {
            r#"
run_sql() {
  PGUSER=$(field username) PGPASSWORD=$(field password) PGSSLMODE=verify-full \
    psql --no-psqlrc --set ON_ERROR_STOP=1 --tuples-only --no-align \
    --host "$DB_HOST" --dbname "$DB_NAME" --command "$1"
}
"#
        }
        Engine::MySql => {
            r#"
run_sql() {
  mysql --defaults-extra-file=<(printf '%s' "$values" | jq -r '"[client]\nuser=\(.username | @json)\npassword=\(.password | @json)"') \
    --host "$DB_HOST" --ssl-mode VERIFY_IDENTITY --ssl-ca "$DB_CA_FILE" \
    --batch --skip-column-names --execute "$1" "$DB_NAME"
}
"#
        }
        Engine::SqlServer => {
            r#"
run_sql() {
  SQLCMDUSER=$(field username) SQLCMDPASSWORD=$(field password) \
    sqlcmd -S "$DB_HOST" -d "$DB_NAME" -N true -b -h -1 -Q "SET NOCOUNT ON; $1"
}
"#
        }
    }
}

const API_SEND: &str = r#"
send() {
  field api_key | curl --fail --silent --show-error --max-time 10 \
    --variable api_key@- --expand-header 'X-Api-Key: {{api_key:trim}}' "$API_URL"
}
"#;

const CERTIFICATE_SEND: &str = r#"
# curl gets the certificate and its key through pipes, not from files.
send() {
  curl --fail --silent --show-error --max-time 10 \
    --cert <(field certificate) --key <(field private_key) "$API_URL"
}
"#;

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Bash, plan);
    let quote = |s: &str| escape::quote(Lang::Bash, s);
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.extend([Note::TrustFile, Note::NeedsCurlJq]);
    let reader = match plan.way {
        Way::Rest => fill(
            REST,
            &[
                (
                    "LOGIN",
                    &quote(&format!("{}/api/v1/auth/machine", plan.origin)),
                ),
                (
                    "URL",
                    &quote(&format!(
                        "{}/api/v1/app/secrets/{}",
                        plan.origin,
                        escape::path(plan.name)
                    )),
                ),
            ],
        ),
        Way::Aws if plan.plain => names.fill(AWS_PLAIN),
        Way::Aws => names.fill(AWS),
    };
    let read = |argument: &str| match plan.rotating {
        true => format!("secret{argument} || return"),
        false => "local values\n  values=$(read_secret) || return".to_owned(),
    };
    let send = |name: &str| match plan.rotating {
        // 22: the server answered with an error.
        true => format!(
            "{name}() {{\n  {}\n  send || {{\n    [[ $? -eq 22 ]] || return\n    # Refused: the value was changed. Read it again, once.\n    secret fresh && send\n  }}\n}}",
            read("")
        ),
        false => format!("{name}() {{\n  {}\n  send\n}}", read("")),
    };
    let mut declare = String::new();
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            notes.push(Note::DatabaseAddress);
            notes.push(match engine {
                Engine::Postgres => Note::DatabaseTrustPostgres,
                Engine::MySql => Note::DatabaseTrustFile,
                Engine::SqlServer => Note::DatabaseTrustSystem,
            });
            let again = match plan.rotating {
                true => {
                    "  # Refused: the password was changed. The vault has the new one within two seconds. Read it again, once.\n  run_sql 'SELECT 1' &>/dev/null || { sleep 2 && secret fresh; } || return\n"
                }
                false => "",
            };
            let query = format!(
                "# query 'SELECT ...'\nquery() {{\n  {}\n{again}  run_sql \"$1\"\n}}",
                read("")
            );
            let field = match engine {
                Engine::MySql => "",
                Engine::Postgres | Engine::SqlServer => FIELD,
            };
            (
                "database.sh",
                vec![query, run(engine).to_owned(), field.to_owned()],
            )
        }
        Shape::ApiKey => {
            notes.push(Note::ApiAddress);
            let call = send("call_api");
            ("api.sh", vec![call, API_SEND.to_owned(), FIELD.to_owned()])
        }
        Shape::Certificate => {
            notes.push(Note::ApiAddress);
            let call = send("call_with_certificate");
            (
                "certificate.sh",
                vec![call, CERTIFICATE_SEND.to_owned(), FIELD.to_owned()],
            )
        }
        Shape::SshKey => {
            notes.push(Note::SshAgent);
            let more = match plan.rotating {
                true => " \"load_key fresh\" after a refused sign-in.",
                false => "",
            };
            let text = format!(
                "# Gives the key to the ssh-agent for five minutes.{more}\nload_key() {{\n  {}\n  printf '%s' \"$values\" | jq -er .private_key | ssh-add -q -t 300 -\n}}",
                read(" \"${1:-}\"")
            );
            ("ssh_key.sh", vec![text])
        }
        Shape::Fields => {
            declare = "declare -A fields".to_owned();
            let list: Vec<_> = plan.fields.iter().map(|f| quote(f)).collect();
            let more = match plan.rotating {
                true => " \"read_fields fresh\" after a refused sign-in.",
                false => "",
            };
            let text = format!(
                r#"# Fills the array fields, for example ${{fields[password]}}.{more}
read_fields() {{
  local name
  {}
  for name in {}; do
    fields[$name]=$(printf '%s' "$values" | jq -er --arg name "$name" '.[$name]') || return
  done
}}"#,
                read(" \"${1:-}\""),
                list.join(" ")
            );
            ("secret.sh", vec![text])
        }
    };
    let mut parts = vec!["#!/usr/bin/env bash\nset -euo pipefail".to_owned(), declare];
    parts.extend(body);
    if plan.rotating {
        parts.push(MEMORY.to_owned());
    }
    parts.push(reader);
    Written {
        file,
        code: join(&parts),
        install: install(plan),
        notes,
    }
}

fn install(plan: &Plan) -> String {
    let mut packages = "apt-get install jq".to_owned();
    let mut lines = Vec::new();
    if plan.way == Way::Rest || matches!(plan.shape, Shape::ApiKey | Shape::Certificate) {
        packages += " curl";
    }
    match plan.shape {
        Shape::Account(Engine::Postgres) => packages += " postgresql-client",
        Shape::Account(Engine::MySql) => packages += " mysql-client",
        Shape::Account(Engine::SqlServer) => {
            lines.push("go install github.com/microsoft/go-sqlcmd/cmd/modern@latest");
        }
        _ => {}
    }
    if plan.way == Way::Aws {
        lines.push("snap install aws-cli --classic");
    }
    lines.insert(0, &packages);
    lines.join("\n")
}
