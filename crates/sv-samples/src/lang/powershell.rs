use crate::render::{Names, Pieces, by_way, fill, join};
use crate::{Engine, Lang, Note, Plan, Shape, Way, Written};

const REST: &str = r#"
function Read-VaultSecret {
    $vault = «ORIGIN»
    $path = «PATH»
    $login = @{ role_id = $env:SRV_ROLE_ID; secret_id = $env:SRV_SECRET_ID } | ConvertTo-Json
    $session = Invoke-RestMethod -Method Post -Uri "$vault/api/v1/auth/machine" -ContentType 'application/json' -Body $login -TimeoutSec 10
    $token = ConvertTo-SecureString $session.token -AsPlainText
    (Invoke-RestMethod -Uri "$vault$path" -Authentication Bearer -Token $token -TimeoutSec 10).values
}
"#;

const AWS: &str = r#"
# The access key comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
function Read-VaultSecret {
    $answer = Get-SECSecretValue -SecretId «NAME» -EndpointUrl «ORIGIN» -Region us-east-1
    «PARSE»
}
"#;

const MEMORY: &str = r#"
# Keeps the values for a minute; -Fresh reads them again.
function Get-VaultSecret([switch] $Fresh) {
    if ($Fresh -or -not $script:kept -or $script:keptUntil -lt [datetime]::UtcNow) {
        $script:kept = Read-VaultSecret
        $script:keptUntil = [datetime]::UtcNow.AddMinutes(1)
    }
    $script:kept
}
"#;

const ACCOUNT: &str = "    $account = [pscredential]::new($values.username, (ConvertTo-SecureString $values.password -AsPlainText))\n";

/// Statements that run $Query.
fn run(engine: Engine, string: bool) -> String {
    let lists = match engine {
        Engine::MySql => {
            "    # SimplySql asks the CA of the database for its revocation list and refuses a CA without one.\n"
        }
        _ => "",
    };
    let open = match (engine, string) {
        (Engine::SqlServer, false) => {
            return format!(
                "{ACCOUNT}    Invoke-Sqlcmd -ServerInstance $env:DB_HOST -Database $env:DB_NAME -Credential $account -Encrypt Mandatory -Query $Query"
            );
        }
        (Engine::SqlServer, true) => {
            return "    Invoke-Sqlcmd -ConnectionString $values.connection_string -Query $Query"
                .to_owned();
        }
        (Engine::Postgres, false) => {
            "    Open-PostGreConnection -Server $env:DB_HOST -Database $env:DB_NAME -Credential $account -SSLMode VerifyFull"
        }
        (Engine::MySql, false) => {
            "    Open-MySqlConnection -Server $env:DB_HOST -Database $env:DB_NAME -Credential $account -SSLMode VerifyFull"
        }
        (Engine::Postgres, true) => {
            "    Open-PostGreConnection -ConnectionString $values.connection_string"
        }
        (Engine::MySql, true) => {
            "    Open-MySqlConnection -ConnectionString $values.connection_string"
        }
    };
    let account = if string { "" } else { ACCOUNT };
    format!(
        "{account}{lists}{open}\n    try {{ Invoke-SqlQuery -Query $Query }} finally {{ Close-SqlConnection }}"
    )
}

const QUERY: &str = r#"
function Invoke-Query([string] $Query) {
    $values = Read-VaultSecret
«RUN»
}
"#;

const QUERY_ROTATING: &str = r#"
function Invoke-Query([string] $Query) {
    try {
        Invoke-QueryWith (Get-VaultSecret) $Query
    } catch {
        if («OTHER») { throw }
        # The password was changed: the vault has the new one within two seconds. Read it again, once.
        Start-Sleep -Seconds 2
        Invoke-QueryWith (Get-VaultSecret -Fresh) $Query
    }
}

function Invoke-QueryWith($values, [string] $Query) {
«RUN»
}
"#;

const API: &str = r#"
function Invoke-Api {
    $values = Read-VaultSecret
    Invoke-RestMethod -Uri $env:API_URL -Headers @{ 'X-Api-Key' = $values.api_key } -TimeoutSec 10
}
"#;

const API_ROTATING: &str = r#"
function Invoke-Api {
    try {
        Send-Request (Get-VaultSecret)
    } catch [Microsoft.PowerShell.Commands.HttpResponseException] {
        if ($_.Exception.StatusCode -ne 'Unauthorized') { throw }
        # The key was changed: read it again, once.
        Send-Request (Get-VaultSecret -Fresh)
    }
}

function Send-Request($values) {
    Invoke-RestMethod -Uri $env:API_URL -Headers @{ 'X-Api-Key' = $values.api_key } -TimeoutSec 10
}
"#;

pub fn write(plan: &Plan) -> Written {
    let names = Names::new(Lang::PowerShell, plan);
    let mut p = Pieces::default();
    let mut notes = by_way(plan, vec![Note::MachineKeys], vec![Note::AwsKeys]);
    notes.extend([Note::TrustSystem, Note::NeedsPowerShell7]);
    let reader = match plan.way {
        Way::Rest => names.fill(REST),
        Way::Aws => {
            p.package(&["AWS.Tools.SecretsManager"]);
            let parse = match plan.plain {
                true => "[pscustomobject]@{ SecretString = $answer.SecretString }",
                false => "$answer.SecretString | ConvertFrom-Json",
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
    let (file, body) = match plan.shape {
        Shape::Account(engine) | Shape::ConnectionString(engine) => {
            let string = matches!(plan.shape, Shape::ConnectionString(_));
            p.package(&[match engine {
                Engine::SqlServer => "SqlServer",
                Engine::Postgres | Engine::MySql => "SimplySql",
            }]);
            notes.extend(match string {
                true => [Note::FormAdoNet, Note::ConnectionStringTls],
                false => [Note::DatabaseAddress, Note::DatabaseTrust],
            });
            let other = match engine {
                Engine::SqlServer => "$_.Exception.GetBaseException().Number -ne 18456",
                Engine::Postgres => "$_.Exception.GetBaseException().SqlState -ne '28P01'",
                Engine::MySql => "$_.Exception.GetBaseException().Number -ne 1045",
            };
            let text = fill(
                if plan.rotating { QUERY_ROTATING } else { QUERY },
                &[("RUN", &run(engine, string)), ("OTHER", other)],
            );
            ("Database.ps1", text)
        }
        Shape::ApiKey => {
            notes.push(Note::ApiAddress);
            let text = if plan.rotating { API_ROTATING } else { API };
            ("Api.ps1", text.to_owned())
        }
        Shape::Certificate | Shape::SshKey | Shape::Fields => {
            let (file, name, body) = match plan.shape {
                Shape::Certificate => (
                    "Certificate.ps1",
                    "Get-ClientCertificate",
                    "    [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($values.certificate, $values.private_key)".to_owned(),
                ),
                Shape::SshKey => {
                    p.package(&["Posh-SSH"]);
                    (
                        "SshKey.ps1",
                        "Get-SshKey",
                        "    Import-Module Posh-SSH\n    $bytes = [Text.Encoding]::UTF8.GetBytes($values.private_key)\n    [Renci.SshNet.PrivateKeyFile]::new([IO.MemoryStream]::new($bytes))".to_owned(),
                    )
                }
                _ => (
                    "Secret.ps1",
                    "Get-SecretField",
                    names.fill(r#"    $fields = [ordered]@{}
    foreach ($name in «FIELDS») {
        if ($null -eq $values.$name) { throw "The secret has no field $name" }
        $fields[$name] = $values.$name
    }
    $fields"#),
                ),
            };
            let text = match plan.rotating {
                true => format!(
                    "# Call it once more with -Fresh after a refused sign-in.\nfunction {name}([switch] $Fresh) {{\n    $values = Get-VaultSecret -Fresh:$Fresh\n{body}\n}}"
                ),
                false => format!("function {name} {{\n    $values = Read-VaultSecret\n{body}\n}}"),
            };
            (file, text)
        }
    };
    let mut parts = vec![
        "#Requires -Version 7.2\n$ErrorActionPreference = 'Stop'".to_owned(),
        body,
    ];
    if plan.rotating {
        parts.push(MEMORY.to_owned());
    }
    parts.push(reader);
    Written {
        file,
        code: join(&parts),
        install: p.install_lines("Install-PSResource "),
        notes,
    }
}
