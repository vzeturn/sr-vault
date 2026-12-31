//! C# 7.3 for .NET Framework 4.8: what differs from csharp.rs.
use crate::{Plan, Written};

pub const REST: &str = r#"
    private static readonly HttpClient Vault = new HttpClient
    {
        BaseAddress = new Uri(«ORIGIN»),
        Timeout = TimeSpan.FromSeconds(10)
    };

    private static async Task<Dictionary<string, string>> ReadSecretAsync()
    {
        string token;
        var login = new { role_id = Env("SRV_ROLE_ID"), secret_id = Env("SRV_SECRET_ID") };
        using (var signIn = await Vault.PostAsJsonAsync("/api/v1/auth/machine", login))
        {
            signIn.EnsureSuccessStatusCode();
            var session = await signIn.Content.ReadFromJsonAsync<JsonElement>();
            token = session.GetProperty("token").GetString();
        }

        using (var request = new HttpRequestMessage(HttpMethod.Get, «PATH»))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using (var answer = await Vault.SendAsync(request))
            {
                answer.EnsureSuccessStatusCode();
                var secret = await answer.Content.ReadFromJsonAsync<JsonElement>();
                return secret.GetProperty("values").Deserialize<Dictionary<string, string>>();
            }
        }
    }
"#;

pub const MEMORY: &str = r#"
    private static volatile Tuple<Dictionary<string, string>, DateTime> kept;

    /// <summary>Keeps the values for a minute; fresh reads them again.</summary>
    private static async Task<Dictionary<string, string>> SecretAsync(bool fresh = false)
    {
        var now = kept;
        if (fresh || now == null || now.Item2 < DateTime.UtcNow)
        {
            kept = now = Tuple.Create(await ReadSecretAsync(), DateTime.UtcNow.AddMinutes(1));
        }
        return now.Item1;
    }
"#;

pub const CERTIFICATE_USINGS: &str = "using System.IO;
using System.Linq;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;";

/// The framework itself reads no PEM.
pub const CERTIFICATE: &str = r#"        var chain = new X509CertificateParser().ReadCertificates(Encoding.ASCII.GetBytes(values["certificate"]));
        var pem = new PemReader(new StringReader(values["private_key"])).ReadObject();
        var key = pem is AsymmetricCipherKeyPair pair ? pair.Private : (AsymmetricKeyParameter)pem;
        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry("vault", new AsymmetricKeyEntry(key), chain.Select(c => new X509CertificateEntry(c)).ToArray());
        using (var pfx = new MemoryStream())
        {
            store.Save(pfx, new char[0], new SecureRandom());
            return new X509Certificate2(pfx.ToArray(), "");
        }"#;

pub fn write(plan: &Plan) -> Written {
    super::csharp::write_for(plan, true)
}
