@rot import { execSync } from "node:child_process";
@db import { openConnection as sample } from "./database.ts";
@api import { callApi as sample } from "./api.ts";
@cert import { loadCertificate as sample } from "./certificate.ts";
@ssh import { loadKey as sample } from "./ssh-key.ts";
@fields import { readFields as sample } from "./secret.ts";

async function show(value: Awaited<ReturnType<typeof sample>>) {
@db,postgres   const { rows } = await value.query(process.env.SQL!);
@db,mysql   const [rows] = (await value.query(process.env.SQL!)) as unknown as [object[]];
@db,sql_server   const { recordset: rows } = await value.query(process.env.SQL!);
@db   const lines = [String(Object.values(rows[0]!)[0])];
@db,postgres|mysql   await value.end();
@db,sql_server   await value.close();
@api   const lines = [value.ok ? await value.text() : "refused"];
@cert   if (!value.certificate.checkPrivateKey(value.privateKey)) throw new Error("another key");
@cert   const lines = [value.certificate.subject];
@ssh   const lines = [value.getPublicSSH().toString("base64")];
@fields   const lines = Object.entries(value).map(([k, v]) => k + "\t" + v);
  console.log(["==", ...lines].join("\n"));
}
@rot const tell = (what: string) => execSync(process.env[what]!);

await show(await sample());
@rot await show(await sample());
@rot tell("ROTATE");
@rot await show(await sample());
@rot,value await show(await sample(true));
@rot,signs tell("BREAK");
@rot,signs try {
@rot,signs   await show(await sample());
@rot,signs } catch (error) {
@rot,signs   console.error(String(error));
@rot,signs   console.log("==\nrefused");
@rot,signs }
