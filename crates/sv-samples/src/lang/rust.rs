use crate::render::{Names, Pieces, by_way, fill, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
/// Signs in to the vault and reads the secret.
async fn read_secret() -> Result<Values, Failure> {
    #[derive(Deserialize)]
    struct Session {
        token: String,
    }
    #[derive(Deserialize)]
    struct Secret {
        values: Values,
    }
    let vault = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let login = json!({
        "role_id": env::var("SRV_ROLE_ID")?,
        "secret_id": env::var("SRV_SECRET_ID")?,
    });
    let sign_in = vault
        .post(format!("{VAULT}/api/v1/auth/machine"))
        .json(&login)
        .send()
        .await?
        .error_for_status()?;
    let session: Session = sign_in.json().await?;
    let answer = vault
        .get(format!("{VAULT}{SECRET}"))
        .bearer_auth(session.token)
        .send()
        .await?
        .error_for_status()?;
    let secret: Secret = answer.json().await?;
    Ok(secret.values)
}
"#;

const AWS: &str = r#"
/// Reads the secret. The access key comes from the environment.
async fn read_secret() -> Result<Values, Failure> {
    let config = aws_config::defaults(BehaviorVersion::latest())
        .region("us-east-1")
        .endpoint_url(VAULT)
        .load()
        .await;
    let answer = aws_sdk_secretsmanager::Client::new(&config)
        .get_secret_value()
        .secret_id(SECRET)
        .send()
        .await?;
    let text = answer.secret_string().ok_or("the secret has no text")?;
"#;

const MEMORY: &str = r#"
/// Keeps the values for a minute; fresh reads them again.
async fn secret(fresh: bool) -> Result<Values, Failure> {
    static KEPT: Mutex<Option<(Instant, Values)>> = Mutex::const_new(None);
    let mut kept = KEPT.lock().await;
    if let Some((read, values)) = &*kept
        && !fresh
        && read.elapsed() < Duration::from_secs(60)
    {
        return Ok(values.clone());
    }
    let values = read_secret().await?;
    *kept = Some((Instant::now(), values.clone()));
    Ok(values)
}
"#;

const REFUSED_SQLX: &str = r#"    let error = error.downcast_ref::<sqlx::Error>();
    let code = error.and_then(|e| e.as_database_error()?.code());
    code.as_deref() == Some("«CODE»")"#;

/// The type of the connection, the statements that make it, and the test for a refused sign-in.
fn connect(engine: Engine, string: bool) -> (&'static str, &'static str, String) {
    match engine {
        Engine::Postgres => (
            "PgConnection",
            match string {
                true => "    Ok(PgConnection::connect(&values.connection_string).await?)",
                false => {
                    r#"    let options = PgConnectOptions::new()
        .host(&env::var("DB_HOST")?)
        .database(&env::var("DB_NAME")?)
        .username(&values.username)
        .password(&values.password)
        .ssl_mode(PgSslMode::VerifyFull);
    Ok(options.connect().await?)"#
                }
            },
            fill(REFUSED_SQLX, &[("CODE", "28P01")]),
        ),
        Engine::MySql => (
            "MySqlConnection",
            match string {
                true => "    Ok(MySqlConnection::connect(&values.connection_string).await?)",
                false => {
                    r#"    let options = MySqlConnectOptions::new()
        .host(&env::var("DB_HOST")?)
        .database(&env::var("DB_NAME")?)
        .username(&values.username)
        .password(&values.password)
        .ssl_mode(MySqlSslMode::VerifyIdentity);
    Ok(options.connect().await?)"#
                }
            },
            fill(REFUSED_SQLX, &[("CODE", "28000")]),
        ),
        Engine::SqlServer => (
            "Client<Compat<TcpStream>>",
            match string {
                true => {
                    r#"    let config = Config::from_ado_string(&values.connection_string)?;
    let tcp = TcpStream::connect(config.get_addr()).await?;
    tcp.set_nodelay(true)?;
    Ok(Client::connect(config, tcp.compat_write()).await?)"#
                }
                false => {
                    r#"    let mut config = Config::new();
    config.host(env::var("DB_HOST")?);
    config.database(env::var("DB_NAME")?);
    config.authentication(AuthMethod::sql_server(&values.username, &values.password));
    config.encryption(EncryptionLevel::Required);
    let tcp = TcpStream::connect(config.get_addr()).await?;
    tcp.set_nodelay(true)?;
    Ok(Client::connect(config, tcp.compat_write()).await?)"#
                }
            },
            r#"    let error = error.downcast_ref::<tiberius::error::Error>();
    error.and_then(|e| e.code()) == Some(18456)"#
                .to_owned(),
        ),
    }
}

const OPEN: &str = r#"
pub async fn open_connection() -> Result<«TYPE», Failure> {
    let values = read_secret().await?;
«CONNECT»
}
"#;

const OPEN_ROTATING: &str = r#"
pub async fn open_connection() -> Result<«TYPE», Failure> {
    match connect(&secret(false).await?).await {
        // The password was changed: the vault has the new one within two seconds. Read it again, once.
        Err(error) if refused(&error) => {
            tokio::time::sleep(Duration::from_secs(2)).await;
            connect(&secret(true).await?).await
        }
        result => result,
    }
}

fn refused(error: &Failure) -> bool {
«REFUSED»
}

async fn connect(values: &Values) -> Result<«TYPE», Failure> {
«CONNECT»
}
"#;

const API: &str = r#"
pub async fn call_api() -> Result<reqwest::Response, Failure> {
    let values = read_secret().await?;
    let request = reqwest::Client::new()
        .get(env::var("API_URL")?)
        .header("X-Api-Key", &values.api_key)
        .timeout(Duration::from_secs(10));
    Ok(request.send().await?)
}
"#;

const API_ROTATING: &str = r#"
pub async fn call_api() -> Result<reqwest::Response, Failure> {
    let answer = send(&secret(false).await?).await?;
    if answer.status() != StatusCode::UNAUTHORIZED {
        return Ok(answer);
    }
    // The key was changed: read it again, once.
    send(&secret(true).await?).await
}

async fn send(values: &Values) -> Result<reqwest::Response, Failure> {
    let request = reqwest::Client::new()
        .get(env::var("API_URL")?)
        .header("X-Api-Key", &values.api_key)
        .timeout(Duration::from_secs(10));
    Ok(request.send().await?)
}
"#;

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Rust, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustSystem);
    p.package(&["tokio --features full"]);
    let mut derive = true;
    let reader = match plan.way {
        Way::Rest => {
            p.import("use serde::Deserialize;\nuse serde_json::json;\nuse std::env;\nuse std::time::Duration;");
            p.package(&[
                "reqwest --features json",
                "serde --features derive",
                "serde_json",
            ]);
            REST.to_owned()
        }
        Way::Aws => {
            p.import("use aws_config::BehaviorVersion;");
            p.package(&["aws-config", "aws-sdk-secretsmanager"]);
            if plan.plain {
                format!(
                    "{AWS}    let field = \"SecretString\".to_owned();\n    Ok(HashMap::from([(field, text.to_owned())]))\n}}"
                )
            } else {
                p.package(&["serde --features derive", "serde_json"]);
                format!("{AWS}    Ok(serde_json::from_str(text)?)\n}}")
            }
        }
    };
    let mut constants = names.fill(by_way(
        plan,
        "const VAULT: &str = «ORIGIN»;\nconst SECRET: &str = «PATH»;",
        "const VAULT: &str = «ORIGIN»;\nconst SECRET: &str = «NAME»;",
    ));
    let mut members = Vec::new();
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            members.extend_from_slice(plan.shape.needs());
            if !string {
                p.import("use std::env;");
            }
            match (engine, string) {
                (Engine::Postgres, false) => p.import(
                    "use sqlx::ConnectOptions;\nuse sqlx::postgres::{PgConnectOptions, PgConnection, PgSslMode};",
                ),
                (Engine::Postgres, true) => p.import("use sqlx::Connection;\nuse sqlx::postgres::PgConnection;"),
                (Engine::MySql, false) => p.import(
                    "use sqlx::ConnectOptions;\nuse sqlx::mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode};",
                ),
                (Engine::MySql, true) => p.import("use sqlx::Connection;\nuse sqlx::mysql::MySqlConnection;"),
                (Engine::SqlServer, _) => p.import(match string {
                    true => "use tiberius::{Client, Config};\nuse tokio::net::TcpStream;\nuse tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};",
                    false => "use tiberius::{AuthMethod, Client, Config, EncryptionLevel};\nuse tokio::net::TcpStream;\nuse tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};",
                }),
            }
            p.package(match engine {
                Engine::Postgres => {
                    &["sqlx --features postgres,runtime-tokio,tls-rustls-aws-lc-rs-native-roots"]
                }
                Engine::MySql => {
                    &["sqlx --features mysql,runtime-tokio,tls-rustls-aws-lc-rs-native-roots"]
                }
                Engine::SqlServer => &[
                    "tiberius --no-default-features --features rustls,tds80",
                    "tokio-util --features compat",
                ],
            });
            notes.extend(match (string, engine) {
                (false, _) => [Note::DatabaseAddress, Note::DatabaseTrust],
                (true, Engine::SqlServer) => [Note::FormAdoNet, Note::ConnectionStringTls],
                (true, _) => [Note::FormUrl, Note::ConnectionStringTls],
            });
            let (kind, statements, refused) = connect(engine, string);
            let text = fill(
                if plan.rotating { OPEN_ROTATING } else { OPEN },
                &[
                    ("TYPE", kind),
                    ("CONNECT", statements),
                    ("REFUSED", &refused),
                ],
            );
            ("database.rs", text)
        }
        Shape::ApiKey => {
            members.push("api_key");
            p.import("use std::env;\nuse std::time::Duration;");
            p.package(&["reqwest --features json"]);
            if plan.rotating {
                p.import("use reqwest::StatusCode;");
            }
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("api.rs", text.to_owned())
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let (file, name, kind, body) = match plan.shape {
                Shape::Certificate => {
                    members.extend_from_slice(plan.shape.needs());
                    p.import("use rustls::pki_types::pem::PemObject;\nuse rustls::pki_types::{CertificateDer, PrivateKeyDer};");
                    p.package(&["rustls"]);
                    constants += "\n\n/// The chain and the key, for with_client_auth_cert of rustls.\npub type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);";
                    (
                        "certificate.rs",
                        "load_certificate",
                        "Identity",
                        r#"    let chain = CertificateDer::pem_slice_iter(values.certificate.as_bytes());
    let key = PrivateKeyDer::from_pem_slice(values.private_key.as_bytes())?;
    Ok((chain.collect::<Result<_, _>>()?, key))"#,
                    )
                }
                Shape::SshKey => {
                    members.push("private_key");
                    p.import("use russh::keys::{PrivateKey, decode_secret_key};");
                    p.package(&["russh"]);
                    (
                        "ssh_key.rs",
                        "load_key",
                        "PrivateKey",
                        "    Ok(decode_secret_key(&values.private_key, None)?)",
                    )
                }
                _ => {
                    derive = false;
                    p.import("use std::collections::HashMap;");
                    constants += &names.fill("\nconst FIELDS: &[&str] = &[«FIELDS»];");
                    (
                        "secret.rs",
                        "read_fields",
                        "Values",
                        r#"    if let Some(missing) = FIELDS.iter().find(|f| !values.contains_key(**f)) {
        return Err(format!("the secret has no field {missing}").into());
    }
    values.retain(|name, _| FIELDS.contains(&name.as_str()));
    Ok(values)"#,
                    )
                }
            };
            let variable = if derive { "values" } else { "mut values" };
            let text = match plan.rotating {
                true => format!(
                    "/// Call it once more with fresh = true after a refused sign-in.\npub async fn {name}(fresh: bool) -> Result<{kind}, Failure> {{\n    let {variable} = secret(fresh).await?;\n{body}\n}}"
                ),
                false => format!(
                    "pub async fn {name}() -> Result<{kind}, Failure> {{\n    let {variable} = read_secret().await?;\n{body}\n}}"
                ),
            };
            (file, text)
        }
    };
    constants += "\n\ntype Failure = Box<dyn std::error::Error + Send + Sync>;";
    let values = match derive {
        true => {
            p.import("use serde::Deserialize;");
            let clone = if plan.rotating { "Clone, " } else { "" };
            let lines: String = members
                .iter()
                .map(|m| format!("    {m}: String,\n"))
                .collect();
            format!("#[derive({clone}Deserialize)]\nstruct Values {{\n{lines}}}")
        }
        false => {
            constants += "\ntype Values = HashMap<String, String>;";
            String::new()
        }
    };
    let mut parts = vec![constants, values, body];
    if plan.rotating {
        p.import("use std::time::{Duration, Instant};\nuse tokio::sync::Mutex;");
        parts.push(MEMORY.to_owned());
    }
    parts.push(reader);
    let mut imports = p.imports().to_vec();
    if plan.rotating {
        imports.retain(|i| *i != "use std::time::Duration;");
    }
    parts.insert(0, imports.join("\n"));
    Written {
        file,
        code: join(&parts),
        install: p.install_lines("cargo add "),
        notes,
    }
}
