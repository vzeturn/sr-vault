use crate::render::{Names, Pieces, by_way, fill, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
    private static final HttpClient VAULT =
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Map<String, String> readSecret() throws IOException, InterruptedException {
        var login = JSON.writeValueAsString(Map.of(
            "role_id", System.getenv("SRV_ROLE_ID"),
            "secret_id", System.getenv("SRV_SECRET_ID")));
        var session = send("/api/v1/auth/machine", HttpRequest.newBuilder()
            .header("Content-Type", "application/json")
            .POST(BodyPublishers.ofString(login)));
        var secret = send(«PATH», HttpRequest.newBuilder()
            .header("Authorization", "Bearer " + session.get("token").textValue()));
        return JSON.convertValue(secret.get("values"), new TypeReference<>() {});
    }

    private static JsonNode send(String path, HttpRequest.Builder request)
            throws IOException, InterruptedException {
        var uri = URI.create(«ORIGIN» + path);
        var answer = VAULT.send(
            request.uri(uri).timeout(Duration.ofSeconds(10)).build(), BodyHandlers.ofString());
        if (answer.statusCode() != 200) {
            throw new IOException("The vault answered HTTP " + answer.statusCode());
        }
        return JSON.readTree(answer.body());
    }
"#;

const AWS: &str = r#"
    // The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
    private static final SecretsManagerClient VAULT = SecretsManagerClient.builder()
        .endpointOverride(URI.create(«ORIGIN»))
        .region(Region.US_EAST_1)
        .build();

    private static Map<String, String> readSecret() throws IOException {
        var answer = VAULT.getSecretValue(r -> r.secretId(«NAME»));
        return «PARSE»;
    }
"#;

const MEMORY: &str = r#"
    private record Kept(Map<String, String> values, Instant until) {}

    private static volatile Kept kept;

    /** Keeps the values for a minute; fresh reads them again. */
    private static Map<String, String> secret(boolean fresh) throws «THROWS» {
        var now = kept;
        if (fresh || now == null || Instant.now().isAfter(now.until())) {
            kept = now = new Kept(readSecret(), Instant.now().plusSeconds(60));
        }
        return now.values();
    }
"#;

/// Versions that the harness runs. The pom.xml needs one.
const JACKSON: &str = "<dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.23.1</version></dependency>";
const AWS_SDK: &str = "<dependency><groupId>software.amazon.awssdk</groupId><artifactId>secretsmanager</artifactId><version>2.61.7</version></dependency>";
const POSTGRES: &str = "<dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.15</version></dependency>";
const MYSQL: &str = "<dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>26.10.0</version></dependency>";
const SQL_SERVER: &str = "<dependency><groupId>com.microsoft.sqlserver</groupId><artifactId>mssql-jdbc</artifactId><version>13.6.3.jre11</version></dependency>";
const SSHJ: &str = "<dependency><groupId>com.hierynomus</groupId><artifactId>sshj</artifactId><version>0.50.0</version></dependency>";

/// Statements that return a connection.
fn connect(engine: Engine, string: bool) -> &'static str {
    match (engine, string) {
        (_, true) => {
            r#"        return DriverManager.getConnection(values.get("connection_string"));"#
        }
        (Engine::Postgres, _) => {
            r#"        var settings = new Properties();
        settings.setProperty("user", values.get("username"));
        settings.setProperty("password", values.get("password"));
        settings.setProperty("sslmode", "verify-full");
        // The truststore of Java instead of a file in the home directory
        settings.setProperty("sslfactory", "org.postgresql.ssl.DefaultJavaSSLFactory");
        return DriverManager.getConnection(
            "jdbc:postgresql://" + System.getenv("DB_HOST") + "/" + System.getenv("DB_NAME"), settings);"#
        }
        (Engine::MySql, _) => {
            r#"        var settings = new Properties();
        settings.setProperty("user", values.get("username"));
        settings.setProperty("password", values.get("password"));
        settings.setProperty("sslMode", "VERIFY_IDENTITY");
        return DriverManager.getConnection(
            "jdbc:mysql://" + System.getenv("DB_HOST") + "/" + System.getenv("DB_NAME"), settings);"#
        }
        (Engine::SqlServer, _) => {
            r#"        var settings = new Properties();
        settings.setProperty("user", values.get("username"));
        settings.setProperty("password", values.get("password"));
        settings.setProperty("databaseName", System.getenv("DB_NAME"));
        settings.setProperty("encrypt", "true");
        return DriverManager.getConnection("jdbc:sqlserver://" + System.getenv("DB_HOST"), settings);"#
        }
    }
}

const OPEN: &str = r#"
    /** Opens a connection. The caller closes it. */
    public static Connection openConnection() throws «THROWS», SQLException {
        var values = readSecret();
«CONNECT»
    }
"#;

const OPEN_ROTATING: &str = r#"
    /** Opens a connection. The caller closes it. */
    public static Connection openConnection() throws «THROWS», SQLException {
        try {
            return connect(secret(false));
        } catch (SQLException e) {
            if («OTHER») {
                throw e;
            }
            // The password was changed: the vault has the new one within two seconds. Read it again, once.
            LockSupport.parkNanos(2_000_000_000L);
            return connect(secret(true));
        }
    }

    private static Connection connect(Map<String, String> values) throws SQLException {
«CONNECT»
    }
"#;

const API: &str = r#"
    private static final HttpClient HTTP =
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public static HttpResponse<String> callApi() throws IOException, InterruptedException {
        var values = readSecret();
        var request = HttpRequest.newBuilder(URI.create(System.getenv("API_URL")))
            .timeout(Duration.ofSeconds(10))
            .header("X-Api-Key", values.get("api_key"))
            .build();
        return HTTP.send(request, BodyHandlers.ofString());
    }
"#;

const API_ROTATING: &str = r#"
    private static final HttpClient HTTP =
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public static HttpResponse<String> callApi() throws IOException, InterruptedException {
        var answer = call(secret(false));
        // 401: the key was changed. Read it again, once.
        return answer.statusCode() == 401 ? call(secret(true)) : answer;
    }

    private static HttpResponse<String> call(Map<String, String> values)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create(System.getenv("API_URL")))
            .timeout(Duration.ofSeconds(10))
            .header("X-Api-Key", values.get("api_key"))
            .build();
        return HTTP.send(request, BodyHandlers.ofString());
    }
"#;

const CERTIFICATE: &str = r#"        var pem = new ByteArrayInputStream(values.get("certificate").getBytes(US_ASCII));
        var chain = CertificateFactory.getInstance("X.509").generateCertificates(pem).toArray(new Certificate[0]);
        var der = Base64.getMimeDecoder().decode(values.get("private_key").replaceAll("-----[A-Z ]+-----", ""));
        var key = KeyFactory.getInstance(chain[0].getPublicKey().getAlgorithm())
            .generatePrivate(new PKCS8EncodedKeySpec(der));
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("vault", key, new char[0], chain);
        return store;"#;

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Java, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustJava);
    p.import("import java.io.IOException;\nimport java.net.URI;\nimport java.util.Map;");
    let throws = by_way(plan, "IOException, InterruptedException", "IOException");
    let reader = match plan.way {
        Way::Rest => {
            p.import("import com.fasterxml.jackson.core.type.TypeReference;\nimport com.fasterxml.jackson.databind.JsonNode;\nimport com.fasterxml.jackson.databind.ObjectMapper;\nimport java.net.http.HttpClient;\nimport java.net.http.HttpRequest;\nimport java.net.http.HttpRequest.BodyPublishers;\nimport java.net.http.HttpResponse.BodyHandlers;\nimport java.time.Duration;");
            p.package(&[JACKSON]);
            names.fill(REST)
        }
        Way::Aws => {
            p.import("import software.amazon.awssdk.regions.Region;\nimport software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;");
            p.package(&[AWS_SDK]);
            let parse = match plan.plain {
                true => "Map.of(\"SecretString\", answer.secretString())",
                false => {
                    p.import("import com.fasterxml.jackson.core.type.TypeReference;\nimport com.fasterxml.jackson.databind.ObjectMapper;");
                    p.package(&[JACKSON]);
                    "new ObjectMapper().readValue(answer.secretString(), new TypeReference<>() {})"
                }
            };
            fill(
                AWS,
                &[
                    ("PARSE", parse),
                    ("ORIGIN", &names.origin),
                    ("NAME", &names.name),
                ],
            )
        }
    };
    let mut constant = String::new();
    let (class, summary, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            p.import("import java.sql.Connection;\nimport java.sql.DriverManager;\nimport java.sql.SQLException;");
            if plan.rotating {
                p.import("import java.util.concurrent.locks.LockSupport;");
            }
            if !string {
                p.import("import java.util.Properties;");
            }
            let (package, other) = match engine {
                Engine::Postgres => (POSTGRES, "!\"28P01\".equals(e.getSQLState())"),
                Engine::MySql => (MYSQL, "e.getErrorCode() != 1045"),
                Engine::SqlServer => (SQL_SERVER, "e.getErrorCode() != 18456"),
            };
            p.package(&[package]);
            notes.extend(match string {
                true => [Note::FormJdbc, Note::ConnectionStringTls],
                false => [Note::DatabaseAddress, Note::DatabaseTrust],
            });
            let text = fill(
                if plan.rotating { OPEN_ROTATING } else { OPEN },
                &[
                    ("THROWS", throws),
                    ("CONNECT", connect(engine, string)),
                    ("OTHER", other),
                ],
            );
            (
                "Database",
                "Opens connections with the values in the vault.",
                text,
            )
        }
        Shape::ApiKey => {
            p.import("import java.net.http.HttpClient;\nimport java.net.http.HttpRequest;\nimport java.net.http.HttpResponse;\nimport java.net.http.HttpResponse.BodyHandlers;\nimport java.time.Duration;");
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            (
                "Api",
                "Calls a system with the key in the vault.",
                text.to_owned(),
            )
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let (class, summary, method, kind, more, body) = match plan.shape {
                Shape::Certificate => {
                    p.import("import static java.nio.charset.StandardCharsets.US_ASCII;\nimport java.io.ByteArrayInputStream;\nimport java.security.GeneralSecurityException;\nimport java.security.KeyFactory;\nimport java.security.KeyStore;\nimport java.security.cert.Certificate;\nimport java.security.cert.CertificateFactory;\nimport java.security.spec.PKCS8EncodedKeySpec;\nimport java.util.Base64;");
                    (
                        "ClientCertificate",
                        "Makes a key store with the certificate in the vault, without a file.",
                        "load",
                        "KeyStore",
                        ", GeneralSecurityException",
                        CERTIFICATE,
                    )
                }
                Shape::SshKey => {
                    p.import("import net.schmizz.sshj.SSHClient;\nimport net.schmizz.sshj.userauth.keyprovider.KeyProvider;");
                    p.package(&[SSHJ]);
                    (
                        "SshKey",
                        "Makes an SSH key from the vault, without a file.",
                        "load",
                        "KeyProvider",
                        "",
                        r#"        try (var client = new SSHClient()) {
            return client.loadKeys(values.get("private_key"), null, null);
        }"#,
                    )
                }
                _ => {
                    p.import("import java.util.List;\nimport java.util.stream.Collectors;");
                    constant = names
                        .fill("    private static final List<String> FIELDS = List.of(«FIELDS»);");
                    (
                        "VaultSecret",
                        "Reads the fields of a secret by name.",
                        "readFields",
                        "Map<String, String>",
                        "",
                        r#"        // A field that is missing is an error here, not later.
        return FIELDS.stream().collect(Collectors.toMap(name -> name, values::get));"#,
                    )
                }
            };
            let (comment, argument, read) = match plan.rotating {
                true => (
                    "    /** Call it once more with fresh = true after a refused sign-in. */\n",
                    "boolean fresh",
                    "secret(fresh)",
                ),
                false => ("", "", "readSecret()"),
            };
            let text = format!(
                "{comment}    public static {kind} {method}({argument}) throws {throws}{more} {{\n        var values = {read};\n{body}\n    }}"
            );
            (class, summary, text)
        }
    };
    let memory = match plan.rotating {
        true => {
            p.import("import java.time.Instant;");
            fill(MEMORY, &[("THROWS", throws)])
        }
        false => String::new(),
    };
    let (fixed, usual): (Vec<_>, Vec<_>) = p
        .imports()
        .iter()
        .copied()
        .partition(|i| i.starts_with("import static"));
    let members = join(&[constant, body, memory, reader]);
    Written {
        file: match class {
            "Database" => "Database.java",
            "Api" => "Api.java",
            "ClientCertificate" => "ClientCertificate.java",
            "SshKey" => "SshKey.java",
            _ => "VaultSecret.java",
        },
        code: join(&[
            fixed.join("\n"),
            usual.join("\n"),
            format!("/** {summary} */\npublic final class {class} {{\n{members}}}"),
        ]),
        install: p.install_lines(""),
        notes,
    }
}
