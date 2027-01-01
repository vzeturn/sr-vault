use crate::render::{Names, Pieces, by_way, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
async function readSecret(): Promise<Values> {
  const signIn = await fetch(VAULT + "/api/v1/auth/machine", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      role_id: process.env.SRV_ROLE_ID,
      secret_id: process.env.SRV_SECRET_ID,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!signIn.ok) throw new Error("Sign-in to the vault: HTTP " + signIn.status);
  const { token } = (await signIn.json()) as { token: string };

  const answer = await fetch(VAULT + «PATH», {
    headers: { Authorization: "Bearer " + token },
    signal: AbortSignal.timeout(10_000),
  });
  if (!answer.ok) throw new Error("Read from the vault: HTTP " + answer.status);
  return ((await answer.json()) as { values: Values }).values;
}
"#;

const AWS: &str = r#"
// The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
const vault = new SecretsManagerClient({ endpoint: VAULT, region: "us-east-1" });

async function readSecret(): Promise<Values> {
  const answer = await vault.send(new GetSecretValueCommand({ SecretId: «NAME» }));
"#;

const MEMORY: &str = r#"
let kept: { values: Values; until: number } | undefined;

/** Keeps the values for a minute; fresh reads them again. */
async function secret(fresh = false): Promise<Values> {
  if (fresh || !kept || Date.now() > kept.until) {
    kept = { values: await readSecret(), until: Date.now() + 60_000 };
  }
  return kept.values;
}
"#;

/// Result type, and the statements that end with a connection.
fn connect(engine: Engine, string: bool) -> (&'static str, &'static str) {
    match (engine, string) {
        (Engine::Postgres, false) => (
            "pg.Client",
            r#"  const client = new pg.Client({
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    user: values.username,
    password: values.password,
    ssl: true,
  });
  await client.connect();
  return client;"#,
        ),
        (Engine::Postgres, true) => (
            "pg.Client",
            r#"  const client = new pg.Client({ connectionString: values.connection_string });
  await client.connect();
  return client;"#,
        ),
        (Engine::MySql, false) => (
            "mysql.Connection",
            r#"  return mysql.createConnection({
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    user: values.username,
    password: values.password,
    ssl: { verifyIdentity: true },
  });"#,
        ),
        (Engine::MySql, true) => (
            "mysql.Connection",
            "  return mysql.createConnection(values.connection_string);",
        ),
        (Engine::SqlServer, false) => (
            "mssql.ConnectionPool",
            r#"  const pool = new mssql.ConnectionPool({
    server: process.env.DB_HOST!,
    database: process.env.DB_NAME,
    user: values.username,
    password: values.password,
    options: { encrypt: true },
  });
  return pool.connect();"#,
        ),
        (Engine::SqlServer, true) => (
            "mssql.ConnectionPool",
            "  return new mssql.ConnectionPool(values.connection_string).connect();",
        ),
    }
}

/// The code of a refused sign-in.
fn refused(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => "28P01",
        Engine::MySql => "ER_ACCESS_DENIED_ERROR",
        Engine::SqlServer => "ELOGIN",
    }
}

fn use_database(engine: Engine, string: bool, rotating: bool) -> Vec<String> {
    let (kind, call) = connect(engine, string);
    if !rotating {
        return vec![format!(
            "export async function openConnection(): Promise<{kind}> {{\n  const values = await readSecret();\n{call}\n}}"
        )];
    }
    vec![
        format!("async function connect(values: Values): Promise<{kind}> {{\n{call}\n}}"),
        format!(
            r#"export async function openConnection(): Promise<{kind}> {{
  try {{
    return await connect(await secret());
  }} catch (error) {{
    if ((error as {{ code?: string }}).code !== "{}") throw error;
    // The password was changed: the vault has the new one within two seconds. Read it again, once.
    await new Promise((done) => setTimeout(done, 2000));
    return connect(await secret(true));
  }}
}}"#,
            refused(engine)
        ),
    ]
}

const API: &str = r#"
export async function callApi(): Promise<Response> {
  const values = await readSecret();
  return fetch(process.env.API_URL!, {
    headers: { "X-Api-Key": values.api_key },
    signal: AbortSignal.timeout(10_000),
  });
}
"#;

const API_ROTATING: &str = r#"
async function send(values: Values): Promise<Response> {
  return fetch(process.env.API_URL!, {
    headers: { "X-Api-Key": values.api_key },
    signal: AbortSignal.timeout(10_000),
  });
}

export async function callApi(): Promise<Response> {
  const answer = await send(await secret());
  // 401: the key was changed. Read it again, once.
  return answer.status === 401 ? send(await secret(true)) : answer;
}
"#;

fn load(shape: Shape) -> (&'static str, &'static str, &'static str) {
    match shape {
        Shape::Certificate => (
            "loadCertificate",
            "{ certificate: X509Certificate; privateKey: KeyObject }",
            r#"  return {
    certificate: new X509Certificate(values.certificate),
    privateKey: createPrivateKey(values.private_key),
  };"#,
        ),
        Shape::SshKey => (
            "loadKey",
            "ssh2.ParsedKey",
            r#"  const key = ssh2.utils.parseKey(values.private_key);
  if (key instanceof Error) throw key;
  return key;"#,
        ),
        _ => (
            "readFields",
            "Values",
            r#"  const missing = FIELDS.find((name) => values[name] === undefined);
  if (missing) throw new Error("The secret has no field " + missing);
  return Object.fromEntries(FIELDS.map((name) => [name, values[name]]));"#,
        ),
    }
}

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Node, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustNode);
    let reader = match plan.way {
        Way::Rest => REST.to_owned(),
        Way::Aws => {
            p.import(
                r#"import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";"#,
            );
            p.package(&["@aws-sdk/client-secrets-manager"]);
            match plan.plain {
                true => format!("{AWS}  return {{ SecretString: answer.SecretString! }};\n}}"),
                false => format!("{AWS}  return JSON.parse(answer.SecretString!) as Values;\n}}"),
            }
        }
    };
    let mut constants = names.fill("const VAULT = «ORIGIN»;");
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            match engine {
                Engine::Postgres => {
                    p.import(r#"import pg from "pg";"#);
                    p.package(&["pg"]);
                }
                Engine::MySql => {
                    p.import(r#"import mysql from "mysql2/promise";"#);
                    p.package(&["mysql2"]);
                }
                Engine::SqlServer => {
                    p.import(r#"import mssql from "mssql";"#);
                    p.package(&["mssql"]);
                }
            }
            notes.extend(match (string, engine) {
                (false, _) => vec![Note::DatabaseAddress, Note::DatabaseTrust],
                (true, Engine::SqlServer) => vec![Note::FormAdoNet, Note::ConnectionStringTls],
                (true, _) => vec![Note::FormUrl, Note::ConnectionStringTls],
            });
            ("database.ts", use_database(engine, string, plan.rotating))
        }
        Shape::ApiKey => {
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("api.ts", vec![text.to_owned()])
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let file = match plan.shape {
                Shape::Certificate => {
                    p.import(
                        r#"import { createPrivateKey, KeyObject, X509Certificate } from "node:crypto";"#,
                    );
                    "certificate.ts"
                }
                Shape::SshKey => {
                    p.import(r#"import ssh2 from "ssh2";"#);
                    p.package(&["ssh2"]);
                    "ssh-key.ts"
                }
                _ => {
                    constants += &names.fill("\nconst FIELDS = [«FIELDS»];");
                    "secret.ts"
                }
            };
            let (name, kind, body) = load(plan.shape);
            let text = match plan.rotating {
                true => format!(
                    r#"/** Call it once more with fresh = true after a refused sign-in. */
export async function {name}(fresh = false): Promise<{kind}> {{
  const values = await secret(fresh);
{body}
}}"#
                ),
                false => format!(
                    "export async function {name}(): Promise<{kind}> {{\n  const values = await readSecret();\n{body}\n}}"
                ),
            };
            (file, vec![text])
        }
    };
    constants += "\ntype Values = Record<string, string>;";
    let mut parts = vec![p.imports().join("\n"), constants, names.fill(&reader)];
    if plan.rotating {
        parts.push(MEMORY.to_owned());
    }
    parts.extend(body);
    Written {
        file,
        code: join(&parts),
        install: p.install("npm install"),
        notes,
    }
}
