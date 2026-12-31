//! The databases: started for the run, with one account for each case, encrypted connections only.
use crate::cases::Case;
use crate::docker::{self, docker};
use crate::{Result, say};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use sv_samples::{Engine, Lang};
use tokio::sync::Mutex;

const POSTGRES: &str =
    "postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579";
const MYSQL: &str =
    "mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea";
const SQL_SERVER: &str = "mcr.microsoft.com/mssql/server:2022-latest@sha256:aa8b3d8c1fcfbc2613c30c9f47df4cdb83cca7d1af3793809be23d9268dc8aff";
/// For the administrator of the throw-away databases.
const ADMIN: &str = "Made-Up-Admin-1";
const LIMIT: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Databases {
    /// One change at a time for each engine.
    changes: [Mutex<()>; 3],
}

fn container(e: Engine) -> String {
    docker::name(e.key())
}

/// Host, and a statement that shows the account of the connection.
pub fn facts(e: Engine) -> (&'static str, &'static str) {
    match e {
        Engine::Postgres => ("postgres.test", "SELECT current_user AS name"),
        Engine::MySql => (
            "mysql.test",
            "SELECT substring_index(current_user(), '@', 1) AS name",
        ),
        Engine::SqlServer => ("mssql.test", "SELECT suser_sname() AS name"),
    }
}

/// A connection string in the form for the driver of the language.
pub fn string(lang: Lang, e: Engine, user: &str, password: &str) -> String {
    let (host, _) = facts(e);
    let url = |scheme: &str, more: &str| format!("{scheme}://{user}:{password}@{host}/demo?{more}");
    let ado =
        |tls: &str| format!("Server={host};Database=demo;User ID={user};Password={password};{tls}");
    let odbc = format!(
        "Driver={{ODBC Driver 18 for SQL Server}};Server={host};Database=demo;UID={user};PWD={password};Encrypt=yes"
    );
    match (e, lang) {
        (Engine::Postgres, Lang::CSharp | Lang::CSharpFramework | Lang::PowerShell) => {
            format!(
                "Host={host};Database=demo;Username={user};Password={password};SSL Mode=VerifyFull"
            )
        }
        (Engine::Postgres, Lang::Java) => format!(
            "jdbc:postgresql://{host}/demo?user={user}&password={password}&sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory"
        ),
        (Engine::Postgres, Lang::Php) => {
            format!(
                "pgsql:host={host};dbname=demo;user={user};password={password};sslmode=verify-full"
            )
        }
        (Engine::Postgres, _) => url("postgresql", "sslmode=verify-full"),
        (Engine::MySql, Lang::CSharp | Lang::CSharpFramework | Lang::PowerShell) => {
            // The CA of the test has no revocation list, like the usual CA of a closed network.
            let skip = match lang {
                Lang::PowerShell => "",
                _ => ";Skip Certificate Revocation Check=true",
            };
            ado(&format!("SSL Mode=VerifyFull{skip}"))
        }
        (Engine::MySql, Lang::Java) => {
            format!(
                "jdbc:mysql://{host}/demo?user={user}&password={password}&sslMode=VERIFY_IDENTITY"
            )
        }
        (Engine::MySql, Lang::Python) => url("mysql+pymysql", "ssl_ca=/work/pki/ca.pem"),
        (Engine::MySql, Lang::Node) => url("mysql", "ssl=%7B%22verifyIdentity%22%3Atrue%7D"),
        (Engine::MySql, Lang::Go) => format!("{user}:{password}@tcp({host}:3306)/demo?tls=true"),
        (Engine::MySql, Lang::Php) => {
            format!("mysql:host={host};dbname=demo;user={user};password={password}")
        }
        (Engine::MySql, _) => url("mysql", "ssl-mode=VERIFY_IDENTITY"),
        (Engine::SqlServer, Lang::Python | Lang::Php) => odbc,
        (Engine::SqlServer, Lang::Java) => {
            format!(
                "jdbc:sqlserver://{host};databaseName=demo;user={user};password={password};encrypt=true"
            )
        }
        (Engine::SqlServer, Lang::Go) => {
            format!("sqlserver://{user}:{password}@{host}?database=demo&encrypt=true")
        }
        (Engine::SqlServer, Lang::Rust) => ado("Encrypt=true").replace("Server=", "Server=tcp:"),
        (Engine::SqlServer, _) => ado("Encrypt=true"),
    }
}

fn quote(e: Engine, text: &str) -> String {
    let text = match e {
        Engine::MySql => text.replace('\\', r"\\"),
        _ => text.to_owned(),
    };
    let national = if e == Engine::SqlServer { "N" } else { "" };
    format!("{national}'{}'", text.replace('\'', "''"))
}

impl Databases {
    pub async fn start(&self, e: Engine) -> Result<()> {
        if e == Engine::SqlServer {
            wait_for_memory().await?;
        }
        let (name, volume) = (container(e), format!("{}:/work:ro", docker::volume()));
        let (host, _) = facts(e);
        let elsewhere = format!("elsewhere-{host}");
        let own = |user: &str, name: &str| {
            format!(
                "install -o {user} -m 600 /work/pki/{name}.key /tmp/key.pem && install -o {user} -m 644 /work/pki/{name}.pem /tmp/cert.pem"
            )
        };
        let mut args = vec![
            "run",
            "--detach",
            "--name",
            &name,
            "--network",
            docker::NETWORK,
            "--volume",
            &volume,
        ];
        args.extend(["--network-alias", host, "--network-alias", &elsewhere]);
        let (user, database, command);
        match e {
            Engine::Postgres => {
                user = format!("POSTGRES_PASSWORD={ADMIN}");
                command = format!(
                    "{} && echo 'local all all trust' >/tmp/hba && echo 'host all all 127.0.0.1/32 trust' >>/tmp/hba \
                     && echo 'hostssl all all all scram-sha-256' >>/tmp/hba && exec docker-entrypoint.sh postgres -c ssl=on \
                     -c ssl_cert_file=/tmp/cert.pem -c ssl_key_file=/tmp/key.pem -c hba_file=/tmp/hba -c max_connections=200",
                    own("postgres", "postgres")
                );
                args.extend([
                    "--env",
                    &user,
                    "--env",
                    "POSTGRES_DB=demo",
                    "--entrypoint",
                    "sh",
                    POSTGRES,
                ]);
            }
            Engine::MySql => {
                user = format!("MYSQL_ROOT_PASSWORD={ADMIN}");
                command = format!(
                    "{} && exec docker-entrypoint.sh mysqld --ssl-ca=/work/pki/ca.pem --ssl-cert=/tmp/cert.pem --ssl-key=/tmp/key.pem \
                     --require-secure-transport=ON --max-connect-errors=100000",
                    own("mysql", "mysql")
                );
                args.extend([
                    "--env",
                    &user,
                    "--env",
                    "MYSQL_DATABASE=demo",
                    "--entrypoint",
                    "sh",
                    MYSQL,
                ]);
            }
            Engine::SqlServer => {
                user = format!("MSSQL_SA_PASSWORD={ADMIN}");
                command = "printf '[network]\\ntlscert = /work/pki/mssql.pem\\ntlskey = /work/pki/mssql.key\\ntlsprotocols = 1.2\\nforceencryption = 1\\n' \
                     >/var/opt/mssql/mssql.conf && exec /opt/mssql/bin/sqlservr"
                    .to_owned();
                args.extend([
                    "--memory",
                    "3g",
                    "--platform",
                    "linux/amd64",
                    "--env",
                    &user,
                    "--env",
                    "ACCEPT_EULA=Y",
                ]);
                args.extend([
                    "--env",
                    "MSSQL_MEMORY_LIMIT_MB=2048",
                    "--entrypoint",
                    "sh",
                    SQL_SERVER,
                ]);
            }
        }
        database = command;
        args.extend(["-c", &database]);
        docker(&args, None, Duration::from_secs(600))
            .await?
            .good()?;
        Ok(())
    }

    pub async fn stop(&self, e: Engine) -> Result<()> {
        docker(&["rm", "--force", "--volumes", &container(e)], None, LIMIT)
            .await?
            .good()?;
        Ok(())
    }

    /// As the administrator, inside the container. The statements go through the standard input.
    async fn admin(&self, e: Engine, sql: &str) -> Result<()> {
        let name = container(e);
        let password = format!("MYSQL_PWD={ADMIN}");
        let args: &[&str] = match e {
            Engine::Postgres => &[
                "exec",
                "-i",
                &name,
                "psql",
                "-U",
                "postgres",
                "-h",
                "127.0.0.1",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "demo",
            ],
            Engine::MySql => &[
                "exec",
                "-i",
                "--env",
                &password,
                &name,
                "mysql",
                "-uroot",
                "--protocol=tcp",
                "-h127.0.0.1",
                "demo",
            ],
            Engine::SqlServer => &[
                "exec",
                "-i",
                &name,
                "/opt/mssql-tools18/bin/sqlcmd",
                "-S",
                "localhost",
                "-U",
                "sa",
                "-P",
                ADMIN,
                "-C",
                "-b",
                "-x",
                "-l",
                "5",
            ],
        };
        docker(args, Some(sql), LIMIT).await?.good()?;
        Ok(())
    }

    pub async fn ready(&self, e: Engine) -> Result<()> {
        let test = if e == Engine::SqlServer {
            "SELECT 1\nGO\n"
        } else {
            "SELECT 1;\n"
        };
        let mut last = None;
        for _ in 0..90 {
            match self.admin(e, test).await {
                Ok(()) => return Ok(()),
                Err(why) => last = Some(why),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let log = docker(&["logs", "--tail", "20", &container(e)], None, LIMIT).await?;
        Err(format!("{} did not start: {last:?}\n{}", e.key(), log.last_lines()).into())
    }

    pub async fn accounts(&self, e: Engine, cases: &[Arc<Case>]) -> Result<()> {
        let mut sql = String::new();
        if e == Engine::SqlServer {
            sql += "CREATE DATABASE demo\nGO\nUSE demo\nGO\n";
        }
        for c in cases.iter().filter(|c| c.engine == Some(e)) {
            let (user, password) = (&c.account, quote(e, &c.passwords[0]));
            match e {
                Engine::Postgres => writeln!(sql, "CREATE ROLE {user} LOGIN PASSWORD {password};")?,
                Engine::MySql => {
                    writeln!(
                        sql,
                        "CREATE USER {user} IDENTIFIED BY {password}; GRANT SELECT ON demo.* TO {user};"
                    )?;
                }
                Engine::SqlServer => writeln!(
                    sql,
                    "CREATE LOGIN {user} WITH PASSWORD = {password}, CHECK_POLICY = OFF, DEFAULT_DATABASE = demo\nCREATE USER {user}\nGO"
                )?,
            }
        }
        self.admin(e, &sql).await
    }

    /// The password changes in the database, as a rotation does it.
    pub async fn change(&self, c: &Case, password: &str) -> Result<()> {
        let Some(e) = c.engine else { return Ok(()) };
        let _one = self.changes[e as usize].lock().await;
        let (user, password) = (&c.account, quote(e, password));
        let sql = match e {
            Engine::Postgres => format!("ALTER ROLE {user} PASSWORD {password};\n"),
            Engine::MySql => format!("ALTER USER {user} IDENTIFIED BY {password};\n"),
            Engine::SqlServer => format!("ALTER LOGIN {user} WITH PASSWORD = {password}\nGO\n"),
        };
        self.admin(e, &sql).await
    }
}

/// Other jobs use the same machine: SQL Server starts when 4 GB are free for its 3.
async fn wait_for_memory() -> Result<()> {
    for turn in 0..120 {
        // The machine that runs the containers, not the limit of this one.
        let facts = std::fs::read_to_string("/proc/meminfo")?;
        let free = facts
            .lines()
            .find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next())
            .ok_or("no MemAvailable")?
            .parse::<u64>()?;
        if free >= 4 << 20 {
            return Ok(());
        }
        if turn % 12 == 0 {
            say("waiting for 4 GB of free memory");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Err("no memory for SQL Server for 10 minutes".into())
}
