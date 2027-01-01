//! aws-secretsmanager-jdbc with a throw-away PostgreSQL.
use super::Bench;
use super::bench::{docker, network, tail};
use super::java::{DOCKERFILE, HELPERS, pom};
use serde_json::json;

const DATABASE: &str = "sv-sdk-pg";
const FIRST: &str = "made-up-first-1";

const PROGRAM: &str = r#"
import java.sql.*;

public class Main {
«HELPERS»
    static boolean connects() throws Exception {
        var url = "jdbc-secretsmanager:postgresql://sv-sdk-pg:5432/app";
        try (var c = DriverManager.getConnection(url, System.getenv("PREFIX") + "db", "");
             var r = c.createStatement().executeQuery("select current_user")) {
            return r.next() && r.getString(1).equals("app");
        }
    }

    public static void main(String[] args) throws Exception {
        Class.forName("com.amazonaws.secretsmanager.sql.AWSSecretsManagerPostgreSQLDriver");
        System.out.println("@version aws-secretsmanager-jdbc 3.0.1, postgresql 42.7.15");
        test("jdbc_connect", () -> connects());
        test("jdbc_after_change", () -> {
            ask("@rotate made-up-second-2");
            return connects();
        });
    }
}
"#;

fn value(password: &str) -> String {
    json!({ "username": "app", "password": password, "engine": "postgres", "host": DATABASE,
        "port": 5432, "dbname": "app" })
    .to_string()
}

fn sql(statement: &str) {
    let (ok, text) = docker(&[
        "exec", DATABASE, "psql", "-U", "app", "-d", "app", "-c", statement,
    ]);
    assert!(ok, "{}", tail(&text));
}

/// A change of the password: in the database and then in the vault.
pub async fn rotate(b: &Bench, password: &str) {
    sql(&format!("ALTER USER app PASSWORD '{password}'"));
    let body = json!({ "SecretId": "erp/jdbc/db", "SecretString": value(password) });
    b.call("PutSecretValue", body).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in containers, see docs/manual/aws-clients.md"]
async fn jdbc_postgresql() {
    let b = Bench::new().await;
    network();
    docker(&["rm", "--force", "--volumes", DATABASE]);
    let password = format!("POSTGRES_PASSWORD={FIRST}");
    let (ok, text) = docker(&[
        "run",
        "--detach",
        "--name",
        DATABASE,
        "--network",
        super::bench::NETWORK,
        "--env",
        "POSTGRES_USER=app",
        "--env",
        &password,
        "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325",
    ]);
    assert!(ok, "{text}");
    // Over TCP: the server of the first start listens on its socket only.
    for _ in 0..60 {
        if docker(&[
            "exec",
            DATABASE,
            "pg_isready",
            "-h",
            "127.0.0.1",
            "-U",
            "app",
        ])
        .0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let body = json!({ "Name": "erp/jdbc/db", "SecretString": value(FIRST) });
    b.call("CreateSecret", body).await;
    let program = PROGRAM.replace("«HELPERS»", HELPERS);
    let pom = pom(&[
        (
            "com.amazonaws.secretsmanager",
            "aws-secretsmanager-jdbc",
            "3.0.1",
        ),
        ("org.postgresql", "postgresql", "42.7.15"),
        ("org.slf4j", "slf4j-nop", "2.0.20"),
    ]);
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("pom.xml", pom.as_str()),
        ("Main.java", program.as_str()),
    ];
    b.image("jdbc", &files);
    b.run("jdbc", &["jdbc_connect", "jdbc_after_change"]).await;
    docker(&["rm", "--force", "--volumes", DATABASE]);
    super::bench::remove("jdbc");
}
