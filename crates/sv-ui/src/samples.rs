//! Code samples for the machine page. Credentials always come from the environment, never from the text.
use crate::i18n::L;
use crate::k;
use crate::util::enc_path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    DotNet,
    Java,
    Python,
    Node,
    PowerShell,
    Curl,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    Rest,
    Aws,
}

/// How this language learns to trust the certificate of the vault.
pub fn note(lang: Lang) -> L {
    match lang {
        Lang::DotNet | Lang::PowerShell => k!(trust_windows),
        Lang::Java => k!(trust_java),
        Lang::Python => k!(trust_python),
        Lang::Node => k!(trust_node),
        Lang::Curl => k!(trust_curl),
    }
}

/// Safe inside single and double quotes of all six languages: other characters cannot be part of a secret name.
fn clean(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "/-_.@+=".contains(*c))
        .collect()
}

pub fn sample(lang: Lang, way: Way, origin: &str, name: &str) -> String {
    let name = clean(name);
    let path = enc_path(&name);
    let text = match (way, lang) {
        (Way::Rest, Lang::DotNet) => DOTNET_REST,
        (Way::Rest, Lang::Java) => JAVA_REST,
        (Way::Rest, Lang::Python) => PYTHON_REST,
        (Way::Rest, Lang::Node) => NODE_REST,
        (Way::Rest, Lang::PowerShell) => POWERSHELL_REST,
        (Way::Rest, Lang::Curl) => CURL_REST,
        (Way::Aws, Lang::DotNet) => DOTNET_AWS,
        (Way::Aws, Lang::Java) => JAVA_AWS,
        (Way::Aws, Lang::Python) => PYTHON_AWS,
        (Way::Aws, Lang::Node) => NODE_AWS,
        (Way::Aws, Lang::PowerShell) => POWERSHELL_AWS,
        (Way::Aws, Lang::Curl) => CURL_AWS,
    };
    text.trim()
        .replace("@ORIGIN@", origin)
        .replace("@PATH@", &path)
        .replace("@NAME@", &name)
}

const DOTNET_REST: &str = r#"
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

using var http = new HttpClient { BaseAddress = new Uri("@ORIGIN@") };

var signIn = await http.PostAsJsonAsync("/api/v1/auth/machine", new {
    role_id = Environment.GetEnvironmentVariable("SRV_ROLE_ID"),
    secret_id = Environment.GetEnvironmentVariable("SRV_SECRET_ID")
});
signIn.EnsureSuccessStatusCode();
var token = (await signIn.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

var secret = await http.GetFromJsonAsync<JsonElement>("/api/v1/app/secrets/@PATH@");
var password = secret.GetProperty("values").GetProperty("password").GetString();
"#;

const JAVA_REST: &str = r#"
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.*;
import java.util.Map;

var json = new ObjectMapper();
var http = HttpClient.newHttpClient();
var body = json.writeValueAsString(Map.of(
    "role_id", System.getenv("SRV_ROLE_ID"),
    "secret_id", System.getenv("SRV_SECRET_ID")));

var signIn = http.send(HttpRequest.newBuilder(URI.create("@ORIGIN@/api/v1/auth/machine"))
    .header("Content-Type", "application/json")
    .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
if (signIn.statusCode() != 200) throw new IllegalStateException("Sign-in: HTTP " + signIn.statusCode());
var token = json.readTree(signIn.body()).get("token").asText();

var secret = http.send(HttpRequest.newBuilder(URI.create("@ORIGIN@/api/v1/app/secrets/@PATH@"))
    .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString());
if (secret.statusCode() != 200) throw new IllegalStateException("Read: HTTP " + secret.statusCode());
var password = json.readTree(secret.body()).get("values").get("password").asText();
"#;

const PYTHON_REST: &str = r#"
import os
import requests

vault = requests.Session()
vault.verify = os.environ["SRV_CA_FILE"]

sign_in = vault.post("@ORIGIN@/api/v1/auth/machine", timeout=5, json={
    "role_id": os.environ["SRV_ROLE_ID"],
    "secret_id": os.environ["SRV_SECRET_ID"],
})
sign_in.raise_for_status()
vault.headers["Authorization"] = "Bearer " + sign_in.json()["token"]

secret = vault.get("@ORIGIN@/api/v1/app/secrets/@PATH@", timeout=5)
secret.raise_for_status()
password = secret.json()["values"]["password"]
"#;

const NODE_REST: &str = r#"
const base = "@ORIGIN@/api/v1";

const signIn = await fetch(base + "/auth/machine", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    role_id: process.env.SRV_ROLE_ID,
    secret_id: process.env.SRV_SECRET_ID,
  }),
});
if (!signIn.ok) throw new Error("Sign-in: HTTP " + signIn.status);
const { token } = await signIn.json();

const answer = await fetch(base + "/app/secrets/@PATH@", {
  headers: { Authorization: "Bearer " + token },
});
if (!answer.ok) throw new Error("Read: HTTP " + answer.status);
const { values } = await answer.json();
const password = values.password;
"#;

const POWERSHELL_REST: &str = r#"
$ErrorActionPreference = 'Stop'
$base = '@ORIGIN@/api/v1'

$body = @{ role_id = $env:SRV_ROLE_ID; secret_id = $env:SRV_SECRET_ID } | ConvertTo-Json
$signIn = Invoke-RestMethod -Method Post -Uri "$base/auth/machine" -ContentType 'application/json' -Body $body

$headers = @{ Authorization = "Bearer $($signIn.token)" }
$secret = Invoke-RestMethod -Uri "$base/app/secrets/@PATH@" -Headers $headers
$password = $secret.values.password
"#;

const CURL_REST: &str = r#"
# curl 8.3 or newer reads the credentials from the environment itself.
curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
  --variable %SRV_ROLE_ID --variable %SRV_SECRET_ID \
  --header 'Content-Type: application/json' \
  --expand-data '{"role_id":"{{SRV_ROLE_ID:json}}","secret_id":"{{SRV_SECRET_ID:json}}"}' \
  '@ORIGIN@/api/v1/auth/machine' | jq -r .token |
curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
  --variable token@- --expand-header 'Authorization: Bearer {{token:trim}}' \
  '@ORIGIN@/api/v1/app/secrets/@PATH@' | jq -r .values.password
"#;

const DOTNET_AWS: &str = r#"
// NuGet: AWSSDK.SecretsManager
// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are read from the environment.
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

using var client = new AmazonSecretsManagerClient(new AmazonSecretsManagerConfig {
    ServiceURL = "@ORIGIN@",
    AuthenticationRegion = "us-east-1"
});

var answer = await client.GetSecretValueAsync(new GetSecretValueRequest { SecretId = "@NAME@" });
var json = answer.SecretString;
"#;

const JAVA_AWS: &str = r#"
// Maven: software.amazon.awssdk:secretsmanager
// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are read from the environment.
import java.net.URI;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;

try (var client = SecretsManagerClient.builder()
        .endpointOverride(URI.create("@ORIGIN@"))
        .region(Region.US_EAST_1)
        .build()) {
    String json = client.getSecretValue(r -> r.secretId("@NAME@")).secretString();
}
"#;

const PYTHON_AWS: &str = r#"
# AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are read from the environment.
import json
import os
import boto3

client = boto3.client(
    "secretsmanager",
    endpoint_url="@ORIGIN@",
    region_name="us-east-1",
    verify=os.environ["SRV_CA_FILE"],
)
values = json.loads(client.get_secret_value(SecretId="@NAME@")["SecretString"])
password = values["password"]
"#;

const NODE_AWS: &str = r#"
// npm install @aws-sdk/client-secrets-manager
// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are read from the environment.
import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";

const client = new SecretsManagerClient({ endpoint: "@ORIGIN@", region: "us-east-1" });
const answer = await client.send(new GetSecretValueCommand({ SecretId: "@NAME@" }));
const { password } = JSON.parse(answer.SecretString);
"#;

const POWERSHELL_AWS: &str = r#"
# Install-Module AWS.Tools.SecretsManager
# AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are read from the environment.
$ErrorActionPreference = 'Stop'
Import-Module AWS.Tools.SecretsManager

$answer = Get-SECSecretValue -SecretId '@NAME@' -EndpointUrl '@ORIGIN@' -Region us-east-1
$password = ($answer.SecretString | ConvertFrom-Json).password
"#;

const CURL_AWS: &str = r#"
# curl 8.3 or newer reads the credentials from the environment itself.
curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
  --variable %AWS_ACCESS_KEY_ID --variable %AWS_SECRET_ACCESS_KEY \
  --aws-sigv4 'aws:amz:us-east-1:secretsmanager' \
  --expand-user '{{AWS_ACCESS_KEY_ID}}:{{AWS_SECRET_ACCESS_KEY}}' \
  --header 'Content-Type: application/x-amz-json-1.1' \
  --header 'X-Amz-Target: secretsmanager.GetSecretValue' \
  --data '{"SecretId":"@NAME@"}' \
  '@ORIGIN@/' | jq -r .SecretString
"#;

#[cfg(test)]
mod tests {
    use super::*;

    const LANGS: [Lang; 6] = [
        Lang::DotNet,
        Lang::Java,
        Lang::Python,
        Lang::Node,
        Lang::PowerShell,
        Lang::Curl,
    ];

    #[test]
    fn all_twelve_are_ready_to_use() {
        for way in [Way::Rest, Way::Aws] {
            for lang in LANGS {
                let s = sample(lang, way, "https://vault.corp.example", "erp/prod/sql-app");
                assert!(
                    s.contains("https://vault.corp.example") && s.contains("erp/prod/sql-app"),
                    "{lang:?} {way:?}"
                );
                assert!(
                    !s.contains("@ORIGIN") && !s.contains("@NAME") && !s.contains("@PATH"),
                    "{lang:?} {way:?}"
                );
                let keys = if way == Way::Aws {
                    "AWS_SECRET_ACCESS_KEY"
                } else {
                    "SRV_SECRET_ID"
                };
                assert!(
                    s.contains(keys),
                    "credentials come from the environment: {lang:?} {way:?}"
                );
                assert!(
                    !s.contains("verify=False") && !s.contains("--insecure") && !s.contains(" -k "),
                    "TLS stays checked"
                );
            }
        }
    }

    #[test]
    fn a_name_cannot_leave_its_quotes() {
        for lang in LANGS {
            for way in [Way::Rest, Way::Aws] {
                let s = sample(lang, way, "https://v", "a'; whoami #\"$(x)`");
                assert!(
                    !s.contains("a'; ") && !s.contains(" whoami") && !s.contains("$(x)"),
                    "{lang:?} {way:?}"
                );
            }
        }
    }
}
