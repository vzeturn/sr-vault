use crate::render::{Names, Pieces, by_way, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
/** Signs in to the vault and reads the secret. */
function readSecret(): array
{
    $login = json_encode(['role_id' => getenv('SRV_ROLE_ID'), 'secret_id' => getenv('SRV_SECRET_ID')]);
    $session = callVault('/api/v1/auth/machine', [
        CURLOPT_POSTFIELDS => $login,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
    ]);
    return callVault(«PATH», [
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $session['token']],
    ])['values'];
}

function callVault(string $path, array $options): array
{
    $curl = curl_init(VAULT . $path);
    curl_setopt_array($curl, $options + [
        CURLOPT_CAINFO => getenv('SRV_CA_FILE'),
        CURLOPT_FAILONERROR => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
    ]);
    $answer = curl_exec($curl);
    if ($answer === false) {
        throw new RuntimeException('Vault: ' . curl_error($curl));
    }
    return json_decode($answer, true, flags: JSON_THROW_ON_ERROR);
}
"#;

const AWS: &str = r#"
/** Reads the secret. The access key comes from the environment. */
function readSecret(): array
{
    $vault = new SecretsManagerClient([
        'endpoint' => VAULT,
        'region' => 'us-east-1',
        'http' => ['verify' => getenv('SRV_CA_FILE')],
    ]);
    $answer = $vault->getSecretValue(['SecretId' => «NAME»]);
"#;

const MEMORY: &str = r#"
/** Keeps the values for a minute; fresh reads them again. */
function secret(bool $fresh = false): array
{
    static $values = null, $until = 0;
    if ($fresh || $values === null || time() > $until) {
        $values = readSecret();
        $until = time() + 60;
    }
    return $values;
}
"#;

fn connect(engine: Engine, string: bool) -> &'static str {
    match (engine, string) {
        (Engine::SqlServer, true) => "new PDO('odbc:' . $values['connection_string'])",
        // The address has no place for the CA, and without it nothing asks for TLS.
        (Engine::MySql, true) => {
            r#"new PDO($values['connection_string'], options: [
        Pdo\Mysql::ATTR_SSL_CA => getenv('DB_CA_FILE'),
        Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT => true,
    ])"#
        }
        (_, true) => "new PDO($values['connection_string'])",
        (Engine::Postgres, _) => {
            r#"new PDO(
        'pgsql:host=' . getenv('DB_HOST') . ';dbname=' . getenv('DB_NAME') . ';sslmode=verify-full',
        $values['username'],
        $values['password'],
    )"#
        }
        (Engine::MySql, _) => {
            r#"new PDO(
        'mysql:host=' . getenv('DB_HOST') . ';dbname=' . getenv('DB_NAME') . ';charset=utf8mb4',
        $values['username'],
        $values['password'],
        [Pdo\Mysql::ATTR_SSL_CA => getenv('DB_CA_FILE'), Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT => true],
    )"#
        }
        (Engine::SqlServer, _) => {
            r#"new PDO(
        'sqlsrv:Server=' . getenv('DB_HOST') . ';Database=' . getenv('DB_NAME') . ';Encrypt=yes',
        str_replace('}', '}}', $values['username']),
        str_replace('}', '}}', $values['password']),
    )"#
        }
    }
}

fn use_database(engine: Engine, string: bool, rotating: bool) -> Vec<String> {
    let call = connect(engine, string);
    if !rotating {
        return vec![format!(
            "function openConnection(): PDO\n{{\n    $values = readSecret();\n    return {call};\n}}"
        )];
    }
    let other = match engine {
        // PDO gives no code of PostgreSQL for a refused sign-in, only its text.
        Engine::Postgres => "!str_contains($e->getMessage(), 'authentication failed')",
        Engine::MySql => "($e->errorInfo[1] ?? 0) !== 1045",
        // PDO gives no code of ODBC for a refused sign-in, only its text.
        Engine::SqlServer if string => "!str_contains($e->getMessage(), '18456')",
        Engine::SqlServer => "($e->errorInfo[1] ?? 0) !== 18456",
    };
    vec![
        format!(
            r#"function openConnection(): PDO
{{
    try {{
        return connect(secret());
    }} catch (PDOException $e) {{
        if ({other}) {{
            throw $e;
        }}
        // The password was changed: the vault has the new one within two seconds. Read it again, once.
        sleep(2);
        return connect(secret(fresh: true));
    }}
}}"#
        ),
        format!("function connect(array $values): PDO\n{{\n    return {call};\n}}"),
    ]
}

const API: &str = r#"
/** Returns the HTTP status and the text of the answer. */
function callApi(): array
{
    $values = readSecret();
    $curl = curl_init(getenv('API_URL'));
    curl_setopt_array($curl, [
        CURLOPT_HTTPHEADER => ['X-Api-Key: ' . $values['api_key']],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
    ]);
    $text = curl_exec($curl);
    if ($text === false) {
        throw new RuntimeException('API: ' . curl_error($curl));
    }
    return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $text];
}
"#;

const API_ROTATING: &str = r#"
/** Returns the HTTP status and the text of the answer. */
function callApi(): array
{
    $answer = send(secret());
    // 401: the key was changed. Read it again, once.
    return $answer[0] === 401 ? send(secret(fresh: true)) : $answer;
}

function send(array $values): array
{
    $curl = curl_init(getenv('API_URL'));
    curl_setopt_array($curl, [
        CURLOPT_HTTPHEADER => ['X-Api-Key: ' . $values['api_key']],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
    ]);
    $text = curl_exec($curl);
    if ($text === false) {
        throw new RuntimeException('API: ' . curl_error($curl));
    }
    return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $text];
}
"#;

fn load(shape: Shape) -> (&'static str, &'static str, &'static str, &'static str) {
    match shape {
        Shape::Certificate => (
            "loadCertificate",
            "array",
            "Returns the certificate and its key, ready for openssl_* functions.",
            r#"    $certificate = openssl_x509_read($values['certificate']);
    $key = openssl_pkey_get_private($values['private_key']);
    if (!$certificate || !$key || !openssl_x509_check_private_key($certificate, $key)) {
        throw new RuntimeException('The certificate and the key do not fit.');
    }
    return [$certificate, $key];"#,
        ),
        Shape::SshKey => (
            "loadKey",
            "PrivateKey",
            "Returns the key for SSH2::login() of phpseclib.",
            "    return PublicKeyLoader::loadPrivateKey($values['private_key']);",
        ),
        _ => (
            "readFields",
            "array",
            "Returns the fields by name.",
            r#"    if ($missing = array_diff(FIELDS, array_keys($values))) {
        throw new RuntimeException('The secret has no field ' . implode(', ', $missing));
    }
    return array_intersect_key($values, array_flip(FIELDS));"#,
        ),
    }
}

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Php, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustFile);
    let reader = match plan.way {
        Way::Rest => REST.to_owned(),
        Way::Aws => {
            p.import("use Aws\\SecretsManager\\SecretsManagerClient;");
            p.package(&["aws/aws-sdk-php"]);
            match plan.plain {
                true => format!("{AWS}    return ['SecretString' => $answer['SecretString']];\n}}"),
                false => format!(
                    "{AWS}    return json_decode($answer['SecretString'], true, flags: JSON_THROW_ON_ERROR);\n}}"
                ),
            }
        }
    };
    let mut constants = names.fill("const VAULT = «ORIGIN»;");
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            notes.extend(match (string, engine) {
                (false, Engine::Postgres) => {
                    vec![Note::DatabaseAddress, Note::DatabaseTrustPostgres]
                }
                (false, Engine::MySql) => vec![
                    Note::DatabaseAddress,
                    Note::DatabaseTrustFile,
                    Note::NeedsPhp84,
                ],
                (false, Engine::SqlServer) => vec![
                    Note::DatabaseAddress,
                    Note::DatabaseTrustSystem,
                    Note::OdbcDriver,
                ],
                (true, Engine::SqlServer) => {
                    vec![Note::FormOdbc, Note::ConnectionStringTls, Note::OdbcDriver]
                }
                (true, Engine::MySql) => {
                    vec![Note::FormPdo, Note::DatabaseTrustFile, Note::NeedsPhp84]
                }
                (true, Engine::Postgres) => vec![
                    Note::FormPdo,
                    Note::ConnectionStringTls,
                    Note::DatabaseTrustPostgres,
                ],
            });
            ("database.php", use_database(engine, string, plan.rotating))
        }
        Shape::ApiKey => {
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("api.php", vec![text.to_owned()])
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let file = match plan.shape {
                Shape::Certificate => "certificate.php",
                Shape::SshKey => {
                    p.import("use phpseclib4\\Crypt\\Common\\PrivateKey;\nuse phpseclib4\\Crypt\\PublicKeyLoader;");
                    p.package(&["phpseclib/phpseclib"]);
                    "ssh_key.php"
                }
                _ => {
                    constants += &names.fill("\nconst FIELDS = [«FIELDS»];");
                    "secret.php"
                }
            };
            let (name, kind, comment, body) = load(plan.shape);
            let text = match plan.rotating {
                true => format!(
                    "/** {comment} Call it once more with fresh after a refused sign-in. */\nfunction {name}(bool $fresh = false): {kind}\n{{\n    $values = secret($fresh);\n{body}\n}}"
                ),
                false => format!(
                    "/** {comment} */\nfunction {name}(): {kind}\n{{\n    $values = readSecret();\n{body}\n}}"
                ),
            };
            (file, vec![text])
        }
    };
    let require = match p.imports().is_empty() {
        true => String::new(),
        false => "require __DIR__ . '/vendor/autoload.php';".to_owned(),
    };
    let mut parts = vec![
        "<?php".to_owned(),
        "declare(strict_types=1);".to_owned(),
        p.imports().join("\n"),
        require,
        constants,
    ];
    parts.extend(body);
    if plan.rotating {
        notes.push(Note::PhpKeeps);
        parts.push(MEMORY.to_owned());
    }
    parts.push(names.fill(&reader));
    let install = match plan.shape {
        Shape::Account(Engine::SqlServer) => [
            p.install("composer require"),
            "pecl install pdo_sqlsrv".to_owned(),
        ]
        .join("\n"),
        _ => p.install("composer require"),
    };
    Written {
        file,
        code: join(&parts),
        install: install.trim().to_owned(),
        notes,
    }
}
