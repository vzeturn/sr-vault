//! C# for .NET 8 and newer. The parts that .NET Framework 4.8 can use as they are serve both; the others are in framework.rs.
use super::framework;
use crate::render::{Names, Pieces, by_way, fill, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
    private static readonly HttpClient Vault = new()
    {
        BaseAddress = new Uri(«ORIGIN»),
        Timeout = TimeSpan.FromSeconds(10)
    };

    private static async Task<Dictionary<string, string>> ReadSecretAsync()
    {
        using var signIn = await Vault.PostAsJsonAsync("/api/v1/auth/machine", new
        {
            role_id = Env("SRV_ROLE_ID"),
            secret_id = Env("SRV_SECRET_ID")
        });
        signIn.EnsureSuccessStatusCode();
        var session = await signIn.Content.ReadFromJsonAsync<Session>();

        using var request = new HttpRequestMessage(HttpMethod.Get, «PATH»);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session!.Token);
        using var answer = await Vault.SendAsync(request);
        answer.EnsureSuccessStatusCode();
        return (await answer.Content.ReadFromJsonAsync<Secret>())!.Values;
    }

    private sealed record Session(string Token);

    private sealed record Secret(Dictionary<string, string> Values);
"#;

pub const AWS: &str = r#"
    // The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
    private static readonly AmazonSecretsManagerClient Vault = new«TYPE»(new AmazonSecretsManagerConfig
    {
        ServiceURL = «ORIGIN»,
        AuthenticationRegion = "us-east-1"
    });

    private static async Task<Dictionary<string, string>> ReadSecretAsync()
    {
        var answer = await Vault.GetSecretValueAsync(new GetSecretValueRequest { SecretId = «NAME» });
        return «PARSE»;
    }
"#;

const MEMORY: &str = r#"
    private sealed record Kept(Dictionary<string, string> Values, DateTime Until);

    private static volatile Kept? kept;

    /// <summary>Keeps the values for a minute; fresh reads them again.</summary>
    private static async Task<Dictionary<string, string>> SecretAsync(bool fresh = false)
    {
        var now = kept;
        if (fresh || now is null || now.Until < DateTime.UtcNow)
        {
            kept = now = new Kept(await ReadSecretAsync(), DateTime.UtcNow.AddMinutes(1));
        }
        return now.Values;
    }
"#;

/// Class of the connection, statement that makes it, test for a refused sign-in.
fn connect(engine: Engine, string: bool) -> (&'static str, String, &'static str) {
    let (class, builder, refused) = match engine {
        Engine::Postgres => (
            "NpgsqlConnection",
            r#"NpgsqlConnectionStringBuilder
        {
            Host = Env("DB_HOST"),
            Database = Env("DB_NAME"),
            Username = values["username"],
            Password = values["password"],
            SslMode = SslMode.VerifyFull
        }"#,
            r#"PostgresException e) when (e.SqlState == "28P01""#,
        ),
        Engine::MySql => (
            "MySqlConnection",
            r#"MySqlConnectionStringBuilder
        {
            Server = Env("DB_HOST"),
            Database = Env("DB_NAME"),
            UserID = values["username"],
            Password = values["password"],
            SslMode = MySqlSslMode.VerifyFull,
            // A CA inside the network has no revocation list to ask. The certificate is checked all the same.
            SkipCertificateRevocationCheck = true
        }"#,
            "MySqlException e) when (e.ErrorCode == MySqlErrorCode.AccessDenied",
        ),
        Engine::SqlServer => (
            "SqlConnection",
            r#"SqlConnectionStringBuilder
        {
            DataSource = Env("DB_HOST"),
            InitialCatalog = Env("DB_NAME"),
            UserID = values["username"],
            Password = values["password"],
            Encrypt = true
        }"#,
            "SqlException e) when (e.Number == 18456",
        ),
    };
    let statement = match string {
        true => format!(
            "{}        var connection = new {class}(values[\"connection_string\"]);",
            match engine {
                Engine::MySql =>
                    "        // A CA without a revocation list: the string needs \"Skip Certificate Revocation Check=true\".\n",
                _ => "",
            }
        ),
        false => format!(
            "        var settings = new {builder};\n        var connection = new {class}(settings.ConnectionString);"
        ),
    };
    (class, statement, refused)
}

const OPEN: &str = r#"
    /// <summary>Opens a connection. Dispose it after use: the pool keeps it.</summary>
    public static async Task<«CLASS»> OpenConnectionAsync()
    {
        var values = await ReadSecretAsync();
«CONNECT»
        await connection.OpenAsync();
        return connection;
    }
"#;

const OPEN_ROTATING: &str = r#"
    /// <summary>Opens a connection. Dispose it after use: the pool keeps it.</summary>
    public static async Task<«CLASS»> OpenConnectionAsync()
    {
        try
        {
            return await ConnectAsync(await SecretAsync());
        }
        catch («REFUSED»)
        {
            // The password was changed: the vault has the new one within two seconds. Read it again, once.
            await Task.Delay(TimeSpan.FromSeconds(2));
            return await ConnectAsync(await SecretAsync(fresh: true));
        }
    }

    private static async Task<«CLASS»> ConnectAsync(Dictionary<string, string> values)
    {
«CONNECT»
        await connection.OpenAsync();
        return connection;
    }
"#;

const API: &str = r#"
    private static readonly HttpClient Http = new«TYPE» { Timeout = TimeSpan.FromSeconds(10) };

    public static async Task<HttpResponseMessage> CallAsync()
    {
        var values = await ReadSecretAsync();
        var request = new HttpRequestMessage(HttpMethod.Get, Env("API_URL"));
        request.Headers.Add("X-Api-Key", values["api_key"]);
        return await Http.SendAsync(request);
    }
"#;

const API_ROTATING: &str = r#"
    private static readonly HttpClient Http = new«TYPE» { Timeout = TimeSpan.FromSeconds(10) };

    public static async Task<HttpResponseMessage> CallAsync()
    {
        var answer = await SendAsync(await SecretAsync());
        if (answer.StatusCode != HttpStatusCode.Unauthorized)
        {
            return answer;
        }
        // The key was changed: read it again, once.
        answer.Dispose();
        return await SendAsync(await SecretAsync(fresh: true));
    }

    private static Task<HttpResponseMessage> SendAsync(Dictionary<string, string> values)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, Env("API_URL"));
        request.Headers.Add("X-Api-Key", values["api_key"]);
        return Http.SendAsync(request);
    }
"#;

const ENV: &str = r#"
    private static string Env(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException(name + " is not set");
"#;

/// The usings that .NET 8 projects have by themselves.
const IMPLICIT: [&str; 7] = [
    "using System;",
    "using System.Collections.Generic;",
    "using System.IO;",
    "using System.Linq;",
    "using System.Net.Http;",
    "using System.Threading;",
    "using System.Threading.Tasks;",
];

pub fn write(plan: &Plan) -> Written {
    write_for(plan, false)
}

pub fn write_for(plan: &Plan, old: bool) -> Written {
    let names = Names::new(Lang::CSharp, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.push(Note::TrustSystem);
    p.import("using System;\nusing System.Collections.Generic;\nusing System.Threading.Tasks;");
    let mut env = plan.way == Way::Rest;
    let reader = match plan.way {
        Way::Rest => {
            p.import("using System.Net.Http;\nusing System.Net.Http.Headers;\nusing System.Net.Http.Json;");
            if old {
                p.import("using System.Text.Json;");
                p.package(&["System.Net.Http.Json"]);
            }
            names.fill(if old { framework::REST } else { REST })
        }
        Way::Aws => {
            p.import("using Amazon.SecretsManager;\nusing Amazon.SecretsManager.Model;");
            p.package(&["AWSSDK.SecretsManager"]);
            let parse = match (plan.plain, old) {
                (true, _) => {
                    "new Dictionary<string, string> { [\"SecretString\"] = answer.SecretString }"
                }
                (false, true) => {
                    "JsonSerializer.Deserialize<Dictionary<string, string>>(answer.SecretString)"
                }
                (false, false) => {
                    "JsonSerializer.Deserialize<Dictionary<string, string>>(answer.SecretString)!"
                }
            };
            if !plan.plain {
                p.import("using System.Text.Json;");
                if old {
                    p.package(&["System.Text.Json"]);
                }
            }
            let kind = if old {
                " AmazonSecretsManagerClient"
            } else {
                ""
            };
            fill(
                AWS,
                &[
                    ("TYPE", kind),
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
            env |= !string;
            match engine {
                Engine::Postgres => {
                    p.import("using Npgsql;");
                    if old {
                        // The last line of versions for .NET Standard 2.0.
                        p.package(&["Npgsql --version 8.0.9"]);
                        notes.push(Note::LastVersion);
                    } else {
                        p.package(&["Npgsql"]);
                    }
                }
                Engine::MySql => {
                    p.import("using MySqlConnector;");
                    p.package(&["MySqlConnector"]);
                }
                Engine::SqlServer => {
                    p.import("using Microsoft.Data.SqlClient;");
                    p.package(&["Microsoft.Data.SqlClient"]);
                }
            }
            notes.extend(match string {
                true => [Note::FormAdoNet, Note::ConnectionStringTls],
                false => [Note::DatabaseAddress, Note::DatabaseTrust],
            });
            let (kind, statement, refused) = connect(engine, string);
            let text = fill(
                if plan.rotating { OPEN_ROTATING } else { OPEN },
                &[
                    ("CLASS", kind),
                    ("CONNECT", &statement),
                    ("REFUSED", refused),
                ],
            );
            (
                "Database",
                "Opens connections with the values in the vault.",
                text,
            )
        }
        Shape::ApiKey => {
            env = true;
            p.import("using System.Net.Http;");
            if plan.rotating {
                p.import("using System.Net;");
            }
            notes.push(Note::ApiAddress);
            let kind = if old { " HttpClient" } else { "()" };
            let text = fill(
                if plan.rotating { API_ROTATING } else { API },
                &[("TYPE", kind)],
            );
            ("Api", "Calls a system with the key in the vault.", text)
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let (class, summary, method, kind, body) = match plan.shape {
                Shape::Certificate => {
                    p.import("using System.Security.Cryptography.X509Certificates;");
                    if old {
                        p.import(framework::CERTIFICATE_USINGS);
                        p.package(&["BouncyCastle.Cryptography"]);
                    }
                    (
                        "ClientCertificate",
                        "Makes a certificate with its key from the vault, without a file.",
                        "LoadAsync",
                        "X509Certificate2",
                        if old {
                            framework::CERTIFICATE
                        } else {
                            r#"        return X509Certificate2.CreateFromPem(values["certificate"], values["private_key"]);"#
                        },
                    )
                }
                Shape::SshKey => {
                    p.import("using System.IO;\nusing System.Text;\nusing Renci.SshNet;");
                    p.package(&["SSH.NET"]);
                    (
                        "SshKey",
                        "Makes an SSH key from the vault, without a file.",
                        "LoadAsync",
                        "PrivateKeyFile",
                        r#"        return new PrivateKeyFile(new MemoryStream(Encoding.UTF8.GetBytes(values["private_key"])));"#,
                    )
                }
                _ => {
                    p.import("using System.Linq;");
                    constant =
                        names.fill("    private static readonly string[] Fields = { «FIELDS» };");
                    (
                        "VaultSecret",
                        "Reads the fields of a secret by name.",
                        "ReadFieldsAsync",
                        "Dictionary<string, string>",
                        "        return Fields.ToDictionary(name => name, name => values[name]);",
                    )
                }
            };
            let (comment, argument, read) = match plan.rotating {
                true => (
                    "    /// <summary>Call it once more with fresh: true after a refused sign-in.</summary>\n",
                    "bool fresh = false",
                    "SecretAsync(fresh)",
                ),
                false => ("", "", "ReadSecretAsync()"),
            };
            let text = format!(
                "{comment}    public static async Task<{kind}> {method}({argument})\n    {{\n        var values = await {read};\n{body}\n    }}"
            );
            (class, summary, text)
        }
    };
    let imports: Vec<_> = p
        .imports()
        .iter()
        .copied()
        .filter(|i| old || !IMPLICIT.contains(i))
        .collect();
    // The usual order: System first.
    let (system, others): (Vec<_>, Vec<_>) = imports
        .into_iter()
        .partition(|i| i.starts_with("using System"));
    let memory = match (plan.rotating, old) {
        (false, _) => "",
        (true, false) => MEMORY,
        (true, true) => framework::MEMORY,
    };
    let members = join(&[
        constant,
        body,
        memory.to_owned(),
        reader,
        if env { ENV.to_owned() } else { String::new() },
    ]);
    let usings: String = system
        .iter()
        .chain(&others)
        .map(|l| format!("{l}\n"))
        .collect();
    Written {
        file: match class {
            "Database" => "Database.cs",
            "Api" => "Api.cs",
            "ClientCertificate" => "ClientCertificate.cs",
            "SshKey" => "SshKey.cs",
            _ => "VaultSecret.cs",
        },
        code: join(&[
            usings,
            format!(
                "/// <summary>{summary}</summary>\npublic static class {class}\n{{\n{members}}}"
            ),
        ]),
        install: p.install_lines("dotnet add package "),
        notes,
    }
}
