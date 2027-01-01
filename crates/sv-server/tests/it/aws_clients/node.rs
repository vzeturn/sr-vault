//! AWS SDK for JavaScript v3.
use super::{Bench, LIFECYCLE};

const DOCKERFILE: &str = r#"
FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
WORKDIR /app
RUN npm install --no-audit --no-fund @aws-sdk/client-secrets-manager@3.1200.0
COPY main.mjs /app/main.mjs
COPY ca.pem /ca.pem
CMD ["node", "main.mjs"]
"#;

const PROGRAM: &str = r#"
import * as sm from "@aws-sdk/client-secrets-manager";
import { createInterface } from "node:readline";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const ask = async (line) => { console.log(line); return (await lines.next()).value; };
const say = (name, ok) => console.log(ok ? `@ok ${name}` : `@no ${name}`);
const test = async (name, f) => {
  try { say(name, await f()); } catch (e) { console.log(`@no ${name} ${e.name}: ${e.message}`); }
};
const fails = async (kind, f) => {
  try { await f(); } catch (e) { return typeof kind === "string" ? e.name === kind : e instanceof kind; }
  return false;
};

const client = new sm.SecretsManagerClient({});
const send = (command, input) => client.send(new command(input));
const p = process.env.PREFIX;
const a = p + "a";
let v1, v2;
console.log("@version @aws-sdk/client-secrets-manager 3.1200.0");
const get = (input) => send(sm.GetSecretValueCommand, { SecretId: a, ...input });

await test("create", async () => {
  v1 = (await send(sm.CreateSecretCommand, { Name: a, SecretString: "v1", Description: "made up" })).VersionId;
  for (const n of ["b", "c"]) await send(sm.CreateSecretCommand, { Name: p + n, SecretString: n });
  return !!v1;
});
await test("get", async () => (await get()).SecretString === "v1");
await test("put", async () => {
  v2 = (await send(sm.PutSecretValueCommand, { SecretId: a, SecretString: "v2" })).VersionId;
  return (await get()).SecretString === "v2";
});
await test("version_stage", async () =>
  (await get({ VersionStage: "AWSPREVIOUS" })).SecretString === "v1" &&
  (await get({ VersionId: v1 })).SecretString === "v1");
await test("describe", async () => {
  const d = await send(sm.DescribeSecretCommand, { SecretId: a });
  return d.Name === a && d.Description === "made up" && Object.keys(d.VersionIdsToStages).length >= 2;
});
await test("list_pages_filter", async () => {
  const names = [];
  let pages = 0;
  const input = { Filters: [{ Key: "name", Values: [p] }] };
  for await (const page of sm.paginateListSecrets({ client, pageSize: 1 }, input)) {
    pages++;
    names.push(...page.SecretList.map((s) => s.Name));
  }
  return names.sort().join() === [a, p + "b", p + "c"].join() && pages >= 3;
});
await test("update_stage", async () => {
  await send(sm.UpdateSecretVersionStageCommand,
    { SecretId: a, VersionStage: "AWSCURRENT", MoveToVersionId: v1, RemoveFromVersionId: v2 });
  return (await get()).SecretString === "v1";
});
await test("tags", async () => {
  const tags = async () => (await send(sm.DescribeSecretCommand, { SecretId: a })).Tags ?? [];
  await send(sm.TagResourceCommand, { SecretId: a, Tags: [{ Key: "env", Value: "test" }] });
  const with_ = (await tags()).some((t) => t.Key === "env" && t.Value === "test");
  await send(sm.UntagResourceCommand, { SecretId: a, TagKeys: ["env"] });
  return with_ && !(await tags()).some((t) => t.Key === "env");
});
await test("delete_window", async () => {
  const d = await send(sm.DeleteSecretCommand, { SecretId: a, RecoveryWindowInDays: 7 });
  const days = (d.DeletionDate - Date.now()) / 86400000;
  return days > 6.9 && days < 7.1 && (await fails(sm.InvalidRequestException, () => get()));
});
await test("restore", async () => {
  await send(sm.RestoreSecretCommand, { SecretId: a });
  return (await get()).SecretString === "v1";
});
await test("batch_get", async () => {
  const r = await send(sm.BatchGetSecretValueCommand, { SecretIdList: [a, p + "b", p + "c"] });
  return r.SecretValues.length === 3;
});
await test("access_denied", async () => {
  const other = new sm.SecretsManagerClient({
    credentials: { accessKeyId: process.env.APP_KEY_ID, secretAccessKey: process.env.APP_SECRET_KEY },
  });
  return fails("AccessDeniedException",
    () => other.send(new sm.PutSecretValueCommand({ SecretId: a, SecretString: "no" })));
});
await test("not_found", () => fails(sm.ResourceNotFoundException,
  () => send(sm.GetSecretValueCommand, { SecretId: p + "none" })));
await test("throttle_retry", async () => {
  const before = Number(await ask("@requests"));
  for (let i = 0; i < 60; i++) await send(sm.DescribeSecretCommand, { SecretId: a });
  const after = Number(await ask("@requests"));
  console.log(`requests for 60 calls: ${after - before}`);
  return after - before > 60;
});
process.exit(0);
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn javascript() {
    let files = [("Dockerfile", DOCKERFILE), ("main.mjs", PROGRAM)];
    Bench::new()
        .await
        .check("javascript", &files, LIFECYCLE)
        .await;
}
