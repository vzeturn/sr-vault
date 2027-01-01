use crate::render::{Names, Pieces, by_way, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
def read_secret() -> dict[str, str]:
    """Signs in to the vault and reads the secret."""
    with requests.Session() as vault:
        vault.verify = os.environ["SRV_CA_FILE"]
        sign_in = vault.post(
            VAULT + "/api/v1/auth/machine",
            json={
                "role_id": os.environ["SRV_ROLE_ID"],
                "secret_id": os.environ["SRV_SECRET_ID"],
            },
            timeout=10,
        )
        sign_in.raise_for_status()
        answer = vault.get(
            VAULT + «PATH»,
            headers={"Authorization": "Bearer " + sign_in.json()["token"]},
            timeout=10,
        )
        answer.raise_for_status()
        return answer.json()["values"]
"#;

const AWS: &str = r#"
def read_secret() -> dict[str, str]:
    """Reads the secret. The access key comes from the environment."""
    vault = boto3.client(
        "secretsmanager",
        endpoint_url=VAULT,
        region_name="us-east-1",
        verify=os.environ["SRV_CA_FILE"],
    )
    answer = vault.get_secret_value(SecretId=«NAME»)
"#;

const MEMORY: &str = r#"
def secret(fresh: bool = False) -> dict[str, str]:
    """Keeps the values for a minute; fresh=True reads them again."""
    global _kept
    if fresh or _kept is None or time.monotonic() - _kept[0] > 60:
        _kept = (time.monotonic(), read_secret())
    return _kept[1]
"#;

/// The result type, and what makes a connection from the values.
fn connect(engine: Engine, string: bool) -> (&'static str, &'static str) {
    match (engine, string) {
        (Engine::Postgres, false) => (
            "psycopg.Connection",
            r#"psycopg.connect(
        host=os.environ["DB_HOST"],
        dbname=os.environ["DB_NAME"],
        user=values["username"],
        password=values["password"],
        sslmode="verify-full",
    )"#,
        ),
        (Engine::Postgres, true) => (
            "psycopg.Connection",
            r#"psycopg.connect(values["connection_string"])"#,
        ),
        (Engine::MySql, false) => (
            "pymysql.Connection",
            r#"pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=values["username"],
        password=values["password"].encode(),  # as text it would go out in Latin-1
        ssl=ssl.create_default_context(),
    )"#,
        ),
        (Engine::MySql, true) => (
            "sqlalchemy.Connection",
            r#"sqlalchemy.create_engine(values["connection_string"]).connect()"#,
        ),
        (Engine::SqlServer, false) => (
            "pyodbc.Connection",
            r#"pyodbc.connect(
        driver="{ODBC Driver 18 for SQL Server}",
        server=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        uid=braces(values["username"]),
        pwd=braces(values["password"]),
        encrypt="yes",
    )"#,
        ),
        (Engine::SqlServer, true) => (
            "pyodbc.Connection",
            r#"pyodbc.connect(values["connection_string"])"#,
        ),
    }
}

/// How a refused sign-in looks.
fn refused(engine: Engine, string: bool) -> &'static str {
    match (engine, string) {
        (Engine::Postgres, _) => {
            r#"    except psycopg.OperationalError as error:
        if "authentication failed" not in str(error):
            raise"#
        }
        (Engine::MySql, false) => {
            "    except pymysql.OperationalError as error:
        if error.args[0] != 1045:  # access denied
            raise"
        }
        (Engine::MySql, true) => {
            "    except sqlalchemy.exc.OperationalError as error:
        if error.orig.args[0] != 1045:  # access denied
            raise"
        }
        (Engine::SqlServer, _) => {
            r#"    except pyodbc.Error as error:
        if error.args[0] != "28000":  # login failed
            raise"#
        }
    }
}

const BRACES: &str = r#"
def braces(text: str) -> str:
    """Makes one value of a text with ; or = in it."""
    return "{" + text.replace("}", "}}") + "}"
"#;

fn use_database(engine: Engine, string: bool, rotating: bool) -> Vec<String> {
    let (kind, call) = connect(engine, string);
    let mut out = Vec::new();
    if (engine, string) == (Engine::SqlServer, false) {
        out.push(BRACES.to_owned());
    }
    if !rotating {
        out.push(format!(
            "def open_connection() -> {kind}:\n    values = read_secret()\n    return {call}"
        ));
        return out;
    }
    out.push(format!(
        "def connect(values: dict[str, str]) -> {kind}:\n    return {call}"
    ));
    out.push(format!(
        r#"def open_connection() -> {kind}:
    try:
        return connect(secret())
{}
    # The password was changed: the vault has the new one within two seconds. Read it again, once.
    time.sleep(2)
    return connect(secret(fresh=True))"#,
        refused(engine, string)
    ));
    out
}

const API: &str = r#"
def call_api() -> requests.Response:
    values = read_secret()
    return requests.get(
        os.environ["API_URL"],
        headers={"X-Api-Key": values["api_key"]},
        timeout=10,
    )
"#;

const API_ROTATING: &str = r#"
def send(values: dict[str, str]) -> requests.Response:
    return requests.get(
        os.environ["API_URL"],
        headers={"X-Api-Key": values["api_key"]},
        timeout=10,
    )


def call_api() -> requests.Response:
    answer = send(secret())
    if answer.status_code == 401:
        # The key was changed: read it again, once.
        answer = send(secret(fresh=True))
    return answer
"#;

/// Functions that give something made of the values: name, result, body.
fn load(shape: Shape) -> (&'static str, &'static str, &'static str) {
    match shape {
        Shape::Certificate => (
            "load_certificate",
            "tuple[x509.Certificate, PrivateKeyTypes]",
            r#"    certificate = x509.load_pem_x509_certificate(values["certificate"].encode())
    private_key = load_pem_private_key(values["private_key"].encode(), password=None)
    return certificate, private_key"#,
        ),
        Shape::SshKey => (
            "load_key",
            "asyncssh.SSHKey",
            r#"    return asyncssh.import_private_key(values["private_key"])"#,
        ),
        _ => (
            "read_fields",
            "dict[str, str]",
            "    return {name: values[name] for name in FIELDS}",
        ),
    }
}

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Python, plan);
    let mut p = Pieces::default();
    let mut std = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustFile);
    std.import("import os");

    let reader = match plan.way {
        Way::Rest => {
            p.import("import requests");
            p.package(&["requests"]);
            REST.to_owned()
        }
        Way::Aws => {
            p.import("import boto3");
            p.package(&["boto3"]);
            if plan.plain {
                format!("{AWS}    return {{\"SecretString\": answer[\"SecretString\"]}}")
            } else {
                std.import("import json");
                format!("{AWS}    return json.loads(answer[\"SecretString\"])")
            }
        }
    };

    let mut constants = names.fill("VAULT = «ORIGIN»");
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            match (engine, string) {
                (Engine::Postgres, _) => {
                    p.import("import psycopg");
                    p.package(&["\"psycopg[binary]\""]);
                }
                (Engine::MySql, false) => {
                    std.import("import ssl");
                    p.import("import pymysql");
                    p.package(&["pymysql"]);
                }
                (Engine::MySql, true) => {
                    p.import("import sqlalchemy");
                    p.package(&["sqlalchemy", "pymysql"]);
                }
                (Engine::SqlServer, _) => {
                    p.import("import pyodbc");
                    p.package(&["pyodbc"]);
                    notes.push(Note::OdbcDriver);
                }
            }
            notes.extend(match (string, engine) {
                (false, Engine::Postgres) => {
                    vec![Note::DatabaseAddress, Note::DatabaseTrustPostgres]
                }
                (false, _) => vec![Note::DatabaseAddress, Note::DatabaseTrustSystem],
                (true, Engine::Postgres) => vec![
                    Note::FormUrl,
                    Note::ConnectionStringTls,
                    Note::DatabaseTrustPostgres,
                ],
                (true, Engine::MySql) => vec![Note::FormSqlAlchemy, Note::ConnectionStringTls],
                (true, Engine::SqlServer) => vec![Note::FormOdbc, Note::ConnectionStringTls],
            });
            ("database.py", use_database(engine, string, plan.rotating))
        }
        Shape::ApiKey => {
            p.import("import requests");
            p.package(&["requests"]);
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("api.py", vec![text.to_owned()])
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let file = match plan.shape {
                Shape::Certificate => {
                    p.import("from cryptography import x509");
                    p.import(
                        "from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes",
                    );
                    p.import(
                        "from cryptography.hazmat.primitives.serialization import load_pem_private_key",
                    );
                    p.package(&["cryptography"]);
                    "certificate.py"
                }
                Shape::SshKey => {
                    p.import("import asyncssh");
                    p.package(&["asyncssh"]);
                    "ssh_key.py"
                }
                _ => {
                    let comma = if plan.fields.len() == 1 { "," } else { "" };
                    constants += &names.fill(&format!("\nFIELDS = («FIELDS»{comma})"));
                    "secret.py"
                }
            };
            let (name, kind, body) = load(plan.shape);
            let text = if plan.rotating {
                format!(
                    r#"def {name}(fresh: bool = False) -> {kind}:
    """Call it once more with fresh=True after a refused sign-in."""
    values = secret(fresh)
{body}"#
                )
            } else {
                format!("def {name}() -> {kind}:\n    values = read_secret()\n{body}")
            };
            (file, vec![text])
        }
    };
    let mut parts = vec![names.fill(&reader)];
    if plan.rotating {
        std.import("import time");
        constants += "\n_kept: tuple[float, dict[str, str]] | None = None";
        parts.push(MEMORY.to_owned());
    }
    parts.extend(body);
    // Two empty lines between functions, one between the groups of imports.
    let parts: Vec<_> = parts.iter().map(|p| p.trim_matches('\n')).collect();
    let mut imports = p.imports().to_vec();
    imports.sort_by_key(|i| i.starts_with("from"));
    let head = [std.imports().join("\n"), imports.join("\n"), constants];
    let code = join(&[join(&head), format!("\n{}", parts.join("\n\n\n"))]);
    Written {
        file,
        code: code.replacen("\n\ndef ", "\n\n\ndef ", 1),
        install: p.install("pip install"),
        notes,
    }
}
