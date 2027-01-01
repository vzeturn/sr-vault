//! AWS SDK for PHP and for Ruby.
use super::{Bench, LIFECYCLE};

const PHP_DOCKERFILE: &str = r#"
FROM composer:2@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS composer
FROM php:8.5-cli-trixie@sha256:50449b46baf90d8009a86cfd34d166d89c9a1b04cb44450f9e736dd9bde541bb
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
COPY --from=composer /usr/bin/composer /usr/bin/composer
WORKDIR /app
RUN composer require --no-interaction --no-progress aws/aws-sdk-php:3.416.2
COPY main.php .
COPY ca.pem /ca.pem
CMD ["php", "main.php"]
"#;

const PHP: &str = r#"<?php
require __DIR__ . '/vendor/autoload.php';
use Aws\SecretsManager\SecretsManagerClient;
use Aws\SecretsManager\Exception\SecretsManagerException;

function ask($line) { echo $line, "\n"; return trim(fgets(STDIN)); }
function check($name, $f) {
    try { echo $f() ? "@ok $name\n" : "@no $name\n"; }
    catch (Throwable $e) { echo "@no $name ", str_replace("\n", ' ', $e->getMessage()), "\n"; }
}
function fails($code, $f) {
    try { $f(); } catch (SecretsManagerException $e) { return $e->getAwsErrorCode() === $code; }
    return false;
}
// PHP takes the authority for this endpoint as an option.
$options = ['region' => getenv('AWS_REGION'), 'version' => 'latest', 'http' => ['verify' => '/ca.pem'],
    'retries' => ['mode' => 'standard', 'max_attempts' => 10]];
$c = new SecretsManagerClient($options);
$p = getenv('PREFIX');
$a = $p . 'a';
$v = [];
echo "@version aws/aws-sdk-php 3.416.2\n";
$get = fn($more = []) => $c->getSecretValue(['SecretId' => $a] + $more)['SecretString'];
$describe = fn() => $c->describeSecret(['SecretId' => $a]);
check('create', function () use ($c, $a, $p, &$v) {
    $v[1] = $c->createSecret(['Name' => $a, 'SecretString' => 'v1', 'Description' => 'made up'])['VersionId'];
    foreach (['b', 'c'] as $n) $c->createSecret(['Name' => $p . $n, 'SecretString' => $n]);
    return $v[1] !== null;
});
check('get', fn() => $get() === 'v1');
check('put', function () use ($c, $a, $get, &$v) {
    $v[2] = $c->putSecretValue(['SecretId' => $a, 'SecretString' => 'v2'])['VersionId'];
    return $get() === 'v2';
});
check('version_stage', function () use ($get, &$v) {
    return $get(['VersionStage' => 'AWSPREVIOUS']) === 'v1' && $get(['VersionId' => $v[1]]) === 'v1';
});
check('describe', function () use ($describe, $a) {
    $d = $describe();
    return $d['Name'] === $a && $d['Description'] === 'made up' && count($d['VersionIdsToStages']) >= 2;
});
check('list_pages_filter', function () use ($c, $p, $a) {
    $names = []; $pages = 0;
    $args = ['MaxResults' => 1, 'Filters' => [['Key' => 'name', 'Values' => [$p]]]];
    foreach ($c->getPaginator('ListSecrets', $args) as $page) {
        $pages++;
        foreach ($page['SecretList'] as $s) $names[] = $s['Name'];
    }
    sort($names);
    return $names === [$a, $p . 'b', $p . 'c'] && $pages >= 3;
});
check('update_stage', function () use ($c, $a, $get, &$v) {
    $c->updateSecretVersionStage(['SecretId' => $a, 'VersionStage' => 'AWSCURRENT',
        'MoveToVersionId' => $v[1], 'RemoveFromVersionId' => $v[2]]);
    return $get() === 'v1';
});
check('tags', function () use ($c, $a, $describe) {
    $has = fn() => in_array('env', array_column($describe()['Tags'] ?? [], 'Key'), true);
    $c->tagResource(['SecretId' => $a, 'Tags' => [['Key' => 'env', 'Value' => 'test']]]);
    $with = $has();
    $c->untagResource(['SecretId' => $a, 'TagKeys' => ['env']]);
    return $with && !$has();
});
check('delete_window', function () use ($c, $a, $get) {
    $d = $c->deleteSecret(['SecretId' => $a, 'RecoveryWindowInDays' => 7]);
    $days = ($d['DeletionDate']->getTimestamp() - time()) / 86400;
    return $days > 6.9 && $days < 7.1 && fails('InvalidRequestException', $get);
});
check('restore', function () use ($c, $a, $get) {
    $c->restoreSecret(['SecretId' => $a]);
    return $get() === 'v1';
});
check('batch_get', fn() => count($c->batchGetSecretValue(
    ['SecretIdList' => [$a, $p . 'b', $p . 'c']])['SecretValues']) === 3);
check('access_denied', function () use ($options, $a) {
    $other = new SecretsManagerClient($options + ['credentials' =>
        ['key' => getenv('APP_KEY_ID'), 'secret' => getenv('APP_SECRET_KEY')]]);
    return fails('AccessDeniedException', fn() => $other->putSecretValue(['SecretId' => $a, 'SecretString' => 'no']));
});
check('not_found', fn() => fails('ResourceNotFoundException',
    fn() => $c->getSecretValue(['SecretId' => $p . 'none'])));
check('throttle_retry', function () use ($describe) {
    $before = (int) ask('@requests');
    for ($i = 0; $i < 60; $i++) $describe();
    $n = (int) ask('@requests') - $before;
    echo "requests for 60 calls: $n\n";
    return $n > 60;
});
"#;

const RUBY_DOCKERFILE: &str = r#"
FROM ruby:3.4-slim-trixie@sha256:99bc83f8c9df265e93b92afda71c3a01af9e826b51208383c48619c1e57ef109
RUN gem install --no-document aws-sdk-secretsmanager:1.154.0 rexml
COPY main.rb /main.rb
COPY ca.pem /ca.pem
CMD ["ruby", "/main.rb"]
"#;

const RUBY: &str = r#"
require "aws-sdk-secretsmanager"
$stdout.sync = true
def ask(line)
  puts line
  $stdin.gets.strip
end
def check(name)
  puts(yield ? "@ok #{name}" : "@no #{name}")
rescue StandardError => e
  puts "@no #{name} #{e.class}: #{e.message.tr("\n", " ")}"
end
def fails(kind)
  yield
  false
rescue kind
  true
end
E = Aws::SecretsManager::Errors
c = Aws::SecretsManager::Client.new
p_ = ENV.fetch("PREFIX")
a = p_ + "a"
v1 = v2 = nil
puts "@version aws-sdk-secretsmanager #{Aws::SecretsManager::GEM_VERSION}"
get = ->(more = {}) { c.get_secret_value({ secret_id: a }.merge(more)).secret_string }
check("create") do
  v1 = c.create_secret(name: a, secret_string: "v1", description: "made up").version_id
  %w[b c].each { |n| c.create_secret(name: p_ + n, secret_string: n) }
  !v1.nil?
end
check("get") { get.() == "v1" }
check("put") do
  v2 = c.put_secret_value(secret_id: a, secret_string: "v2").version_id
  get.() == "v2"
end
check("version_stage") { get.(version_stage: "AWSPREVIOUS") == "v1" && get.(version_id: v1) == "v1" }
check("describe") do
  d = c.describe_secret(secret_id: a)
  d.name == a && d.description == "made up" && d.version_ids_to_stages.size >= 2
end
check("list_pages_filter") do
  pages = c.list_secrets(max_results: 1, filters: [{ key: "name", values: [p_] }]).to_a
  pages.flat_map { |x| x.secret_list.map(&:name) }.sort == [a, p_ + "b", p_ + "c"] && pages.size >= 3
end
check("update_stage") do
  c.update_secret_version_stage(secret_id: a, version_stage: "AWSCURRENT", move_to_version_id: v1,
                                remove_from_version_id: v2)
  get.() == "v1"
end
check("tags") do
  has = -> { c.describe_secret(secret_id: a).tags.to_a.any? { |t| t.key == "env" } }
  c.tag_resource(secret_id: a, tags: [{ key: "env", value: "test" }])
  with = has.()
  c.untag_resource(secret_id: a, tag_keys: ["env"])
  with && !has.()
end
check("delete_window") do
  d = c.delete_secret(secret_id: a, recovery_window_in_days: 7)
  days = (d.deletion_date - Time.now) / 86_400
  days > 6.9 && days < 7.1 && fails(E::InvalidRequestException) { get.() }
end
check("restore") do
  c.restore_secret(secret_id: a)
  get.() == "v1"
end
check("batch_get") { c.batch_get_secret_value(secret_id_list: [a, p_ + "b", p_ + "c"]).secret_values.size == 3 }
check("access_denied") do
  other = Aws::SecretsManager::Client.new(
    credentials: Aws::Credentials.new(ENV.fetch("APP_KEY_ID"), ENV.fetch("APP_SECRET_KEY")))
  fails(E::AccessDeniedException) { other.put_secret_value(secret_id: a, secret_string: "no") }
end
check("not_found") { fails(E::ResourceNotFoundException) { c.get_secret_value(secret_id: p_ + "none") } }
check("throttle_retry") do
  before = ask("@requests").to_i
  60.times { c.describe_secret(secret_id: a) }
  n = ask("@requests").to_i - before
  puts "requests for 60 calls: #{n}"
  n > 60
end
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn php() {
    let files = [("Dockerfile", PHP_DOCKERFILE), ("main.php", PHP)];
    Bench::new().await.check("php", &files, LIFECYCLE).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn ruby() {
    let files = [("Dockerfile", RUBY_DOCKERFILE), ("main.rb", RUBY)];
    Bench::new().await.check("ruby", &files, LIFECYCLE).await;
}
