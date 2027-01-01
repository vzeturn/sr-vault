//! AWS SDK for Java v2 and aws-secretsmanager-caching-java.
use super::{Bench, CACHE, LIFECYCLE};

pub const DOCKERFILE: &str = r#"
FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320
WORKDIR /app
COPY pom.xml .
RUN mvn -q -B dependency:copy-dependencies -DoutputDirectory=lib
COPY Main.java .
RUN javac -cp 'lib/*' -d out Main.java
COPY ca.pem /ca.pem
RUN keytool -importcert -noprompt -cacerts -storepass changeit -alias vault -file /ca.pem
CMD ["java", "-cp", "out:lib/*", "Main"]
"#;

pub fn pom(dependencies: &[(&str, &str, &str)]) -> String {
    let mut all = String::new();
    for (group, name, version) in dependencies {
        all.push_str(&format!(
            "<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId>\
             <version>{version}</version></dependency>\n"
        ));
    }
    format!(
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>\
         <groupId>t</groupId><artifactId>t</artifactId><version>1</version><dependencies>\n{all}\
         </dependencies></project>"
    )
}

const SDK: (&str, &str, &str) = ("software.amazon.awssdk", "secretsmanager", "2.61.10");
const NOLOG: (&str, &str, &str) = ("org.slf4j", "slf4j-nop", "2.0.20");

pub const HELPERS: &str = r#"
    static final java.io.BufferedReader IN = new java.io.BufferedReader(new java.io.InputStreamReader(System.in));
    static String ask(String line) throws Exception { System.out.println(line); return IN.readLine(); }
    interface Check { boolean run() throws Exception; }
    static void test(String name, Check c) {
        try { System.out.println(c.run() ? "@ok " + name : "@no " + name); }
        catch (Exception e) { System.out.println("@no " + name + " " + e.toString().replace('\n', ' ')); }
    }
"#;

const PROGRAM: &str = r#"
import java.util.*;
import software.amazon.awssdk.auth.credentials.*;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.*;

public class Main {
«HELPERS»
    static <T extends Exception> boolean fails(Class<T> kind, String code, Runnable r) {
        try { r.run(); }
        catch (SecretsManagerException e) {
            return kind.isInstance(e) && (code == null || code.equals(e.awsErrorDetails().errorCode()));
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        var client = SecretsManagerClient.create();
        String p = System.getenv("PREFIX"), a = p + "a";
        String[] v = new String[2];
        System.out.println("@version software.amazon.awssdk:secretsmanager 2.61.10");
        test("create", () -> {
            v[0] = client.createSecret(r -> r.name(a).secretString("v1").description("made up")).versionId();
            for (var n : List.of("b", "c")) client.createSecret(r -> r.name(p + n).secretString(n));
            return v[0] != null;
        });
        test("get", () -> client.getSecretValue(r -> r.secretId(a)).secretString().equals("v1"));
        test("put", () -> {
            v[1] = client.putSecretValue(r -> r.secretId(a).secretString("v2")).versionId();
            return client.getSecretValue(r -> r.secretId(a)).secretString().equals("v2");
        });
        test("version_stage", () ->
            client.getSecretValue(r -> r.secretId(a).versionStage("AWSPREVIOUS")).secretString().equals("v1")
            && client.getSecretValue(r -> r.secretId(a).versionId(v[0])).secretString().equals("v1"));
        test("describe", () -> {
            var d = client.describeSecret(r -> r.secretId(a));
            return d.name().equals(a) && d.description().equals("made up") && d.versionIdsToStages().size() >= 2;
        });
        test("list_pages_filter", () -> {
            var names = new TreeSet<String>();
            int pages = 0;
            var f = Filter.builder().key("name").values(p).build();
            for (var page : client.listSecretsPaginator(r -> r.filters(f).maxResults(1))) {
                pages++;
                page.secretList().forEach(s -> names.add(s.name()));
            }
            return names.equals(new TreeSet<>(List.of(a, p + "b", p + "c"))) && pages >= 3;
        });
        test("update_stage", () -> {
            client.updateSecretVersionStage(r -> r.secretId(a).versionStage("AWSCURRENT")
                .moveToVersionId(v[0]).removeFromVersionId(v[1]));
            return client.getSecretValue(r -> r.secretId(a)).secretString().equals("v1");
        });
        test("tags", () -> {
            client.tagResource(r -> r.secretId(a).tags(Tag.builder().key("env").value("test").build()));
            boolean with = client.describeSecret(r -> r.secretId(a)).tags().stream()
                .anyMatch(t -> t.key().equals("env") && t.value().equals("test"));
            client.untagResource(r -> r.secretId(a).tagKeys("env"));
            return with && client.describeSecret(r -> r.secretId(a)).tags().stream()
                .noneMatch(t -> t.key().equals("env"));
        });
        test("delete_window", () -> {
            var d = client.deleteSecret(r -> r.secretId(a).recoveryWindowInDays(7L));
            long hours = java.time.Duration.between(java.time.Instant.now(), d.deletionDate()).toHours();
            return hours >= 167 && hours <= 168
                && fails(InvalidRequestException.class, null, () -> client.getSecretValue(r -> r.secretId(a)));
        });
        test("restore", () -> {
            client.restoreSecret(r -> r.secretId(a));
            return client.getSecretValue(r -> r.secretId(a)).secretString().equals("v1");
        });
        test("batch_get", () ->
            client.batchGetSecretValue(r -> r.secretIdList(a, p + "b", p + "c")).secretValues().size() == 3);
        test("access_denied", () -> {
            var other = SecretsManagerClient.builder().credentialsProvider(StaticCredentialsProvider.create(
                AwsBasicCredentials.create(System.getenv("APP_KEY_ID"), System.getenv("APP_SECRET_KEY")))).build();
            return fails(SecretsManagerException.class, "AccessDeniedException",
                () -> other.putSecretValue(r -> r.secretId(a).secretString("no")));
        });
        test("not_found", () -> fails(ResourceNotFoundException.class, null,
            () -> client.getSecretValue(r -> r.secretId(p + "none"))));
        test("throttle_retry", () -> {
            long before = Long.parseLong(ask("@requests"));
            for (int i = 0; i < 60; i++) client.describeSecret(r -> r.secretId(a));
            long after = Long.parseLong(ask("@requests"));
            System.out.println("requests for 60 calls: " + (after - before));
            return after - before > 60;
        });
    }
}
"#;

const CACHE_PROGRAM: &str = r#"
import com.amazonaws.secretsmanager.caching.*;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;

public class Main {
«HELPERS»
    public static void main(String[] args) throws Exception {
        var client = SecretsManagerClient.create();
        String name = System.getenv("PREFIX") + "k";
        System.out.println("@version aws-secretsmanager-caching-java 2.2.1");
        client.createSecret(r -> r.name(name).secretString("v1"));
        var cache = new SecretCache(new SecretCacheConfiguration().withClient(client).withCacheItemTTL(5000));
        test("cache_hit", () -> {
            var first = cache.getSecretString(name);
            var before = ask("@requests");
            var second = cache.getSecretString(name);
            return first.equals("v1") && second.equals("v1") && before.equals(ask("@requests"));
        });
        test("cache_refresh", () -> {
            ask("@put " + name + " v2");
            Thread.sleep(7000);
            return cache.getSecretString(name).equals("v2");
        });
    }
}
"#;

async fn run(name: &str, program: &str, dependencies: &[(&str, &str, &str)], expect: &[&str]) {
    let program = program.replace("«HELPERS»", HELPERS);
    let pom = pom(dependencies);
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("pom.xml", pom.as_str()),
        ("Main.java", program.as_str()),
    ];
    Bench::new().await.check(name, &files, expect).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn java() {
    run("java", PROGRAM, &[SDK, NOLOG], LIFECYCLE).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn java_cache() {
    let caching = (
        "com.amazonaws.secretsmanager",
        "aws-secretsmanager-caching-java",
        "2.2.1",
    );
    run("java-cache", CACHE_PROGRAM, &[caching, SDK, NOLOG], CACHE).await;
}
