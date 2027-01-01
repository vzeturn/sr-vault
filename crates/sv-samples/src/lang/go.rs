use crate::render::{Names, Pieces, by_way, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
var vault = &http.Client{Timeout: 10 * time.Second}

// readSecret signs in to the vault and reads the secret.
func readSecret(ctx context.Context) (map[string]string, error) {
	login, err := json.Marshal(map[string]string{
		"role_id":   os.Getenv("SRV_ROLE_ID"),
		"secret_id": os.Getenv("SRV_SECRET_ID"),
	})
	if err != nil {
		return nil, err
	}
	var session struct{ Token string }
	err = call(ctx, http.MethodPost, "/api/v1/auth/machine", "", bytes.NewReader(login), &session)
	if err != nil {
		return nil, err
	}
	var secret struct{ Values map[string]string }
	err = call(ctx, http.MethodGet, «PATH», session.Token, nil, &secret)
	return secret.Values, err
}

func call(ctx context.Context, method, path, token string, body io.Reader, answer any) error {
	request, err := http.NewRequestWithContext(ctx, method, «ORIGIN»+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := vault.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("vault: HTTP " + response.Status)
	}
	return json.NewDecoder(response.Body).Decode(answer)
}
"#;

const AWS: &str = r#"
// readSecret reads the secret. The access key comes from the environment.
func readSecret(ctx context.Context) (map[string]string, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		return nil, err
	}
	vault := secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		o.BaseEndpoint = aws.String(«ORIGIN»)
	})
	answer, err := vault.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(«NAME»),
	})
	if err != nil {
		return nil, err
	}
"#;

const MEMORY: &str = r#"
var kept struct {
	sync.Mutex
	values map[string]string
	until  time.Time
}

// secret keeps the values for a minute; fresh reads them again.
func secret(ctx context.Context, fresh bool) (map[string]string, error) {
	kept.Lock()
	defer kept.Unlock()
	if fresh || time.Now().After(kept.until) {
		values, err := readSecret(ctx)
		if err != nil {
			return nil, err
		}
		kept.values, kept.until = values, time.Now().Add(time.Minute)
	}
	return kept.values, nil
}
"#;

/// Statements that make "dsn" (or for MySQL "cfg"), with "return" for a failure in them.
fn address(engine: Engine, string: bool) -> &'static str {
    match (engine, string) {
        (_, true) => "",
        (Engine::Postgres, false) => {
            r#"	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(values["username"], values["password"]),
		Host:     os.Getenv("DB_HOST"),
		Path:     os.Getenv("DB_NAME"),
		RawQuery: "sslmode=verify-full",
	}
"#
        }
        (Engine::MySql, false) => {
            r#"	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName = "tcp", os.Getenv("DB_HOST"), os.Getenv("DB_NAME")
	cfg.User, cfg.Passwd = values["username"], values["password"]
	cfg.TLSConfig = "true" // checks the certificate and the name of the server
"#
        }
        (Engine::SqlServer, false) => {
            r#"	dsn := url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(values["username"], values["password"]),
		Host:     os.Getenv("DB_HOST"),
		RawQuery: url.Values{"database": {os.Getenv("DB_NAME")}, "encrypt": {"true"}}.Encode(),
	}
"#
        }
    }
}

/// The name for sql.Open, and the text it takes.
fn source(engine: Engine, string: bool) -> (&'static str, &'static str) {
    let name = match engine {
        Engine::Postgres => "pgx",
        Engine::MySql => "mysql",
        Engine::SqlServer => "sqlserver",
    };
    let text = match (engine, string) {
        (_, true) => r#"values["connection_string"]"#,
        (Engine::MySql, false) => "cfg.FormatDSN()",
        (_, false) => "dsn.String()",
    };
    (name, text)
}

fn open(engine: Engine, string: bool) -> String {
    let (name, text) = source(engine, string);
    format!(
        r#"// OpenDatabase returns a pool of connections. The caller closes it at the end of the program.
func OpenDatabase(ctx context.Context) (*sql.DB, error) {{
	values, err := readSecret(ctx)
	if err != nil {{
		return nil, err
	}}
{}	db, err := sql.Open("{name}", {text})
	if err != nil {{
		return nil, err
	}}
	if err := db.PingContext(ctx); err != nil {{
		db.Close()
		return nil, err
	}}
	return db, nil
}}"#,
        address(engine, string)
    )
}

/// A pool that asks for the password at each new connection.
fn open_rotating(engine: Engine, string: bool) -> String {
    let (_, text) = source(engine, string);
    let (driver, refused, test) = match engine {
        Engine::Postgres => (
            "stdlib.GetDefaultDriver()",
            "*pgconn.PgError",
            r#"refused.Code != "28P01""#,
        ),
        Engine::MySql => (
            "mysql.MySQLDriver{}",
            "*mysql.MySQLError",
            "refused.Number != 1045",
        ),
        Engine::SqlServer => ("&mssql.Driver{}", "mssql.Error", "refused.Number != 18456"),
    };
    let connector = match (engine, string) {
        (Engine::Postgres, _) => format!(
            "	cfg, err := pgx.ParseConfig({text})
	if err != nil {{
		return nil, err
	}}
	return stdlib.GetConnector(*cfg).Connect(ctx)"
        ),
        (Engine::MySql, false) => "	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return connector.Connect(ctx)"
            .to_owned(),
        (Engine::MySql, true) => format!(
            "	connector, err := mysql.MySQLDriver{{}}.OpenConnector({text})
	if err != nil {{
		return nil, err
	}}
	return connector.Connect(ctx)"
        ),
        (Engine::SqlServer, _) => format!(
            "	connector, err := mssql.NewConnector({text})
	if err != nil {{
		return nil, err
	}}
	return connector.Connect(ctx)"
        ),
    };
    format!(
        r#"// OpenDatabase returns a pool whose new connections always use the current password.
func OpenDatabase() *sql.DB {{
	return sql.OpenDB(connector{{}})
}}

type connector struct{{}}

func (connector) Driver() driver.Driver {{
	return {driver}
}}

func (connector) Connect(ctx context.Context) (driver.Conn, error) {{
	values, err := secret(ctx, false)
	if err != nil {{
		return nil, err
	}}
	conn, err := connect(ctx, values)
	var refused {refused}
	if !errors.As(err, &refused) || {test} {{
		return conn, err
	}}
	// The password was changed: the vault has the new one within two seconds. Read it again, once.
	time.Sleep(2 * time.Second)
	if values, err = secret(ctx, true); err != nil {{
		return nil, err
	}}
	return connect(ctx, values)
}}

func connect(ctx context.Context, values map[string]string) (driver.Conn, error) {{
{}{connector}
}}"#,
        address(engine, string)
    )
}

const API: &str = r#"
var api = &http.Client{Timeout: 10 * time.Second}

// CallAPI returns the answer of the system. The caller closes its body.
func CallAPI(ctx context.Context) (*http.Response, error) {
	values, err := readSecret(ctx)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, os.Getenv("API_URL"), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Api-Key", values["api_key"])
	return api.Do(request)
}
"#;

const API_ROTATING: &str = r#"
var api = &http.Client{Timeout: 10 * time.Second}

// CallAPI returns the answer of the system. The caller closes its body.
func CallAPI(ctx context.Context) (*http.Response, error) {
	answer, err := send(ctx, false)
	if err != nil || answer.StatusCode != http.StatusUnauthorized {
		return answer, err
	}
	// The key was changed: read it again, once.
	answer.Body.Close()
	return send(ctx, true)
}

func send(ctx context.Context, fresh bool) (*http.Response, error) {
	values, err := secret(ctx, fresh)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, os.Getenv("API_URL"), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Api-Key", values["api_key"])
	return api.Do(request)
}
"#;

/// Name, result, value beside an error, body.
fn load(shape: Shape) -> (&'static str, &'static str, &'static str, &'static str) {
    match shape {
        Shape::Certificate => (
            "LoadCertificate",
            "tls.Certificate",
            "tls.Certificate{}",
            r#"	return tls.X509KeyPair([]byte(values["certificate"]), []byte(values["private_key"]))"#,
        ),
        Shape::SshKey => (
            "LoadKey",
            "ssh.Signer",
            "nil",
            r#"	return ssh.ParsePrivateKey([]byte(values["private_key"]))"#,
        ),
        _ => (
            "ReadFields",
            "map[string]string",
            "nil",
            r#"	found := make(map[string]string)
	for _, name := range fields {
		value, ok := values[name]
		if !ok {
			return nil, errors.New("the secret has no field " + name)
		}
		found[name] = value
	}
	return found, nil"#,
        ),
    }
}

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::Go, plan);
    let mut std = Pieces::default();
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustSystem);
    std.import("\"context\"");
    let reader = match plan.way {
        Way::Rest => {
            std.import(
                "\"bytes\"\n\"encoding/json\"\n\"errors\"\n\"io\"\n\"net/http\"\n\"os\"\n\"time\"",
            );
            REST.to_owned()
        }
        Way::Aws => {
            p.import("\"github.com/aws/aws-sdk-go-v2/aws\"\n\"github.com/aws/aws-sdk-go-v2/config\"\n\"github.com/aws/aws-sdk-go-v2/service/secretsmanager\"");
            p.package(&[
                "github.com/aws/aws-sdk-go-v2/config",
                "github.com/aws/aws-sdk-go-v2/service/secretsmanager",
            ]);
            if plan.plain {
                format!(
                    "{AWS}	return map[string]string{{\"SecretString\": aws.ToString(answer.SecretString)}}, nil\n}}"
                )
            } else {
                std.import("\"encoding/json\"");
                format!(
                    "{AWS}	var values map[string]string\n	err = json.Unmarshal([]byte(aws.ToString(answer.SecretString)), &values)\n	return values, err\n}}"
                )
            }
        }
    };
    let mut fields = String::new();
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            std.import("\"database/sql\"");
            if !string {
                std.import("\"os\"");
                if engine != Engine::MySql {
                    std.import("\"net/url\"");
                }
            }
            if plan.rotating {
                std.import("\"database/sql/driver\"\n\"errors\"");
            }
            match (engine, plan.rotating) {
                (Engine::Postgres, false) => p.import("_ \"github.com/jackc/pgx/v5/stdlib\""),
                (Engine::Postgres, true) => p.import("\"github.com/jackc/pgx/v5\"\n\"github.com/jackc/pgx/v5/pgconn\"\n\"github.com/jackc/pgx/v5/stdlib\""),
                (Engine::MySql, false) if string => p.import("_ \"github.com/go-sql-driver/mysql\""),
                (Engine::MySql, _) => p.import("\"github.com/go-sql-driver/mysql\""),
                (Engine::SqlServer, false) => p.import("_ \"github.com/microsoft/go-mssqldb\""),
                (Engine::SqlServer, true) => p.import("mssql \"github.com/microsoft/go-mssqldb\""),
            }
            p.package(&[match engine {
                Engine::Postgres => "github.com/jackc/pgx/v5",
                Engine::MySql => "github.com/go-sql-driver/mysql",
                Engine::SqlServer => "github.com/microsoft/go-mssqldb",
            }]);
            notes.extend(match (string, engine) {
                (false, _) => vec![Note::DatabaseAddress, Note::DatabaseTrust],
                (true, Engine::MySql) => vec![Note::FormGoMySql, Note::ConnectionStringTls],
                (true, _) => vec![Note::FormUrl, Note::ConnectionStringTls],
            });
            let text = match plan.rotating {
                true => open_rotating(engine, string),
                false => open(engine, string),
            };
            ("database.go", text)
        }
        Shape::ApiKey => {
            std.import("\"net/http\"\n\"os\"\n\"time\"");
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("api.go", text.to_owned())
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let file = match plan.shape {
                Shape::Certificate => {
                    std.import("\"crypto/tls\"");
                    "certificate.go"
                }
                Shape::SshKey => {
                    p.import("\"golang.org/x/crypto/ssh\"");
                    p.package(&["golang.org/x/crypto"]);
                    "ssh_key.go"
                }
                _ => {
                    std.import("\"errors\"");
                    fields = names.fill("var fields = []string{«FIELDS»}");
                    "secret.go"
                }
            };
            let (name, kind, zero, body) = load(plan.shape);
            let (comment, argument, read) = match plan.rotating {
                true => (
                    format!(
                        "// {name}: call it once more with fresh = true after a refused sign-in.\n"
                    ),
                    ", fresh bool",
                    "secret(ctx, fresh)",
                ),
                false => (String::new(), "", "readSecret(ctx)"),
            };
            let text = format!(
                "{comment}func {name}(ctx context.Context{argument}) ({kind}, error) {{
	values, err := {read}
	if err != nil {{
		return {zero}, err
	}}
{body}
}}"
            );
            (file, text)
        }
    };
    if plan.rotating {
        std.import("\"sync\"\n\"time\"");
    }
    // gofmt sorts by the path, not by the name before it.
    let mut others = p.imports().to_vec();
    others.sort_by_key(|l| l.split_once('"').map(|(_, path)| path));
    let line = |l: &&str| format!("	{l}\n");
    let mut imports: String = std.imports().iter().map(line).collect();
    if !others.is_empty() {
        imports.push('\n');
        imports.extend(others.iter().map(line));
    }
    let imports = match imports.lines().count() {
        1 => format!("import {}", imports.trim()),
        _ => format!("import (\n{imports})"),
    };
    let mut parts = vec![
        "package main".to_owned(),
        imports,
        fields,
        names.fill(&reader),
    ];
    if plan.rotating {
        parts.push(MEMORY.to_owned());
    }
    parts.push(body);
    Written {
        file,
        code: join(&parts),
        install: p.install("go get"),
        notes,
    }
}
