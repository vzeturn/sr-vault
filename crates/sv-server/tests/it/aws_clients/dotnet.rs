//! AWS SDK for .NET v4 and aws-secretsmanager-caching-net.
use super::{Bench, CACHE, LIFECYCLE};

const DOCKERFILE: &str = r#"
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60
WORKDIR /app
COPY app.csproj .
RUN dotnet restore
COPY Program.cs .
RUN dotnet publish -c Release --no-restore -o out
COPY ca.pem /ca.pem
CMD ["dotnet", "out/app.dll"]
"#;

fn project(packages: &[(&str, &str)]) -> String {
    let all: String = packages
        .iter()
        .map(|(n, v)| format!("<PackageReference Include=\"{n}\" Version=\"{v}\" />"))
        .collect();
    format!(
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType>\
         <TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>\
         <ItemGroup>{all}</ItemGroup></Project>"
    )
}

const HELPERS: &str = r#"
string Ask(string line) { Console.WriteLine(line); return Console.ReadLine()!; }
async Task Test(string name, Func<Task<bool>> check) {
    try { Console.WriteLine(await check() ? "@ok " + name : "@no " + name); }
    catch (Exception e) { Console.WriteLine("@no " + name + " " + e.GetType().Name + ": " + e.Message); }
}
"#;

const PROGRAM: &str = r#"
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

«HELPERS»
async Task<bool> Fails<T>(Func<Task> call, string? code = null) where T : AmazonSecretsManagerException {
    try { await call(); }
    catch (T e) { return code == null || e.ErrorCode == code; }
    return false;
}
var client = new AmazonSecretsManagerClient();
var p = Environment.GetEnvironmentVariable("PREFIX")!;
var a = p + "a";
string v1 = "", v2 = "";
Console.WriteLine("@version AWSSDK.SecretsManager 4.1.100.1");
async Task<string> Get(string? stage = null, string? version = null) =>
    (await client.GetSecretValueAsync(new() { SecretId = a, VersionStage = stage, VersionId = version })).SecretString;

await Test("create", async () => {
    v1 = (await client.CreateSecretAsync(new() { Name = a, SecretString = "v1", Description = "made up" })).VersionId;
    foreach (var n in new[] { "b", "c" })
        await client.CreateSecretAsync(new() { Name = p + n, SecretString = n });
    return v1 != "";
});
await Test("get", async () => await Get() == "v1");
await Test("put", async () => {
    v2 = (await client.PutSecretValueAsync(new() { SecretId = a, SecretString = "v2" })).VersionId;
    return await Get() == "v2";
});
await Test("version_stage", async () => await Get(stage: "AWSPREVIOUS") == "v1" && await Get(version: v1) == "v1");
await Test("describe", async () => {
    var d = await client.DescribeSecretAsync(new() { SecretId = a });
    return d.Name == a && d.Description == "made up" && d.VersionIdsToStages.Count >= 2;
});
await Test("list_pages_filter", async () => {
    var names = new SortedSet<string>();
    var pages = 0;
    var request = new ListSecretsRequest {
        MaxResults = 1, Filters = [new() { Key = "name", Values = [p] }] };
    await foreach (var page in client.Paginators.ListSecrets(request).Responses) {
        pages++;
        foreach (var s in page.SecretList ?? []) names.Add(s.Name);
    }
    return names.SetEquals([a, p + "b", p + "c"]) && pages >= 3;
});
await Test("update_stage", async () => {
    await client.UpdateSecretVersionStageAsync(new() {
        SecretId = a, VersionStage = "AWSCURRENT", MoveToVersionId = v1, RemoveFromVersionId = v2 });
    return await Get() == "v1";
});
await Test("tags", async () => {
    async Task<List<Tag>> Tags() => (await client.DescribeSecretAsync(new() { SecretId = a })).Tags ?? [];
    await client.TagResourceAsync(new() { SecretId = a, Tags = [new() { Key = "env", Value = "test" }] });
    var with = (await Tags()).Any(t => t.Key == "env" && t.Value == "test");
    await client.UntagResourceAsync(new() { SecretId = a, TagKeys = ["env"] });
    return with && !(await Tags()).Any(t => t.Key == "env");
});
await Test("delete_window", async () => {
    var d = await client.DeleteSecretAsync(new() { SecretId = a, RecoveryWindowInDays = 7 });
    var days = (((DateTime)d.DeletionDate!).ToUniversalTime() - DateTime.UtcNow).TotalDays;
    return days > 6.9 && days < 7.1 && await Fails<InvalidRequestException>(() => Get());
});
await Test("restore", async () => {
    await client.RestoreSecretAsync(new() { SecretId = a });
    return await Get() == "v1";
});
await Test("batch_get", async () =>
    (await client.BatchGetSecretValueAsync(new() { SecretIdList = [a, p + "b", p + "c"] })).SecretValues.Count == 3);
await Test("access_denied", async () => {
    var other = new AmazonSecretsManagerClient(new BasicAWSCredentials(
        Environment.GetEnvironmentVariable("APP_KEY_ID"), Environment.GetEnvironmentVariable("APP_SECRET_KEY")));
    return await Fails<AmazonSecretsManagerException>(
        () => other.PutSecretValueAsync(new() { SecretId = a, SecretString = "no" }), "AccessDeniedException");
});
await Test("not_found", () => Fails<ResourceNotFoundException>(
    () => client.GetSecretValueAsync(new() { SecretId = p + "none" })));
await Test("throttle_retry", async () => {
    var before = long.Parse(Ask("@requests"));
    for (var i = 0; i < 60; i++) await client.DescribeSecretAsync(new() { SecretId = a });
    var after = long.Parse(Ask("@requests"));
    Console.WriteLine($"requests for 60 calls: {after - before}");
    return after - before > 60;
});
"#;

const CACHE_PROGRAM: &str = r#"
using Amazon.SecretsManager;
using Amazon.SecretsManager.Extensions.Caching;

«HELPERS»
var client = new AmazonSecretsManagerClient();
var name = Environment.GetEnvironmentVariable("PREFIX") + "k";
Console.WriteLine("@version AWSSDK.SecretsManager.Caching 3.0.0");
await client.CreateSecretAsync(new() { Name = name, SecretString = "v1" });
var cache = new SecretsManagerCache(client, new SecretCacheConfiguration { CacheItemTTL = 5000 });
await Test("cache_hit", async () => {
    var first = await cache.GetSecretString(name);
    var before = Ask("@requests");
    var second = await cache.GetSecretString(name);
    return first == "v1" && second == "v1" && before == Ask("@requests");
});
await Test("cache_refresh", async () => {
    Ask("@put " + name + " v2");
    await Task.Delay(7000);
    return await cache.GetSecretString(name) == "v2";
});
"#;

async fn run(name: &str, program: &str, packages: &[(&str, &str)], expect: &[&str]) {
    let program = program.replace("«HELPERS»", HELPERS);
    let project = project(packages);
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("app.csproj", project.as_str()),
        ("Program.cs", program.as_str()),
    ];
    Bench::new().await.check(name, &files, expect).await;
}

const SDK: (&str, &str) = ("AWSSDK.SecretsManager", "4.1.100.1");

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn dotnet() {
    run("dotnet", PROGRAM, &[SDK], LIFECYCLE).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn dotnet_cache() {
    let caching = ("AWSSDK.SecretsManager.Caching", "3.0.0");
    run("dotnet-cache", CACHE_PROGRAM, &[SDK, caching], CACHE).await;
}
