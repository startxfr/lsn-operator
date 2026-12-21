// Copyright 2026 STARTX.
// SPDX-License-Identifier: MIT
//
// The cases of hack/grist-db-tls-test.sh, run in a node container next to the test PostgreSQL. Any assertion that fails exits non-zero.
// The cases run with the driver that Grist ships (pg 8.6.0) and the helper of the fork. TypeORM hands `ssl: credentials.ssl` to pg and nothing else, so a client built with the
// `ssl` of the helper (undefined when it gives none) and PGSSLMODE in the environment is what the pods of Grist do.
import { createRequire } from "node:module";
import assert from "node:assert/strict";
import { getDatabaseSslSettings } from "./dbSsl.ts";
const require = createRequire(import.meta.url);
const pg = require("pg");
console.log("pg", require("pg/package.json").version);

const host = "pgtls-rw.acme.svc";
async function connect(label, { env, hostname = host }) {
  const full = { TYPEORM_TYPE: "postgres", ...env };
  let settings;
  try {
    settings = getDatabaseSslSettings(full);
  } catch (e) {
    return { label, stage: "helper", error: e.message };
  }
  // pg reads PGSSLMODE from process.env when ssl is undefined, as in the Grist pod.
  if (env.PGSSLMODE === undefined) { delete process.env.PGSSLMODE; } else { process.env.PGSSLMODE = env.PGSSLMODE; }
  const client = new pg.Client({ host: hostname, user: "postgres", password: "pw", database: "postgres", ssl: settings.ssl, connectionTimeoutMillis: 8000 });
  try {
    await client.connect();
    const r = await client.query("select ssl from pg_stat_ssl where pid = pg_backend_pid()");
    await client.end();
    return { label, stage: "connected", tls: r.rows[0].ssl };
  } catch (e) {
    return { label, stage: "refused", error: e.message };
  }
}
const results = [];
const run = async (label, spec) => { const r = await connect(label, spec); results.push(r); console.log(JSON.stringify(r)); return r; };

let r;
r = await run("good CA, verify-full", { env: { PGSSLMODE: "verify-full", PGSSLROOTCERT: "/tmp/t/good-ca.crt" } });
assert.equal(r.stage, "connected"); assert.equal(r.tls, true);
r = await run("wrong CA, verify-full", { env: { PGSSLMODE: "verify-full", PGSSLROOTCERT: "/tmp/t/wrong-ca.crt" } });
assert.equal(r.stage, "refused", "a wrong CA must refuse"); assert.match(r.error, /self.signed|unable to verify|certificate/i);
r = await run("no CA, verify-full (system roots only)", { env: { PGSSLMODE: "verify-full" } });
assert.equal(r.stage, "refused", "no CA with verify-full must refuse"); assert.match(r.error, /self.signed|unable to verify|certificate/i);
r = await run("good CA, host name that the certificate does not cover", { env: { PGSSLMODE: "verify-full", PGSSLROOTCERT: "/tmp/t/good-ca.crt" }, hostname: "other-name.acme.svc" });
assert.equal(r.stage, "refused", "a name that the certificate does not cover must refuse"); assert.match(r.error, /Hostname\/IP does not match|altnames|does not match/i);
for (const mode of ["require", "disable", "prefer", "verify-ca", "no-verify", "allow", ""]) {
  r = await run(`good CA with PGSSLMODE=${mode || "(empty)"}`, { env: { PGSSLMODE: mode, PGSSLROOTCERT: "/tmp/t/good-ca.crt" } });
  assert.equal(r.stage, "helper", `PGSSLMODE ${mode}: the helper must stop`);
}
r = await run("a file with no certificate", { env: { PGSSLMODE: "verify-full", PGSSLROOTCERT: "/etc/hostname" } });
assert.equal(r.stage, "helper");
// What the pods do TODAY (no PGSSLMODE, no CA): the connection works, in cleartext when the server allows it, whatever a Secret said.
r = await run("today: nothing set", { env: {} });
console.log("today (no PGSSLMODE): stage =", r.stage, r.tls === undefined ? "" : `tls=${r.tls}`);
console.log("ALL ASSERTIONS PASSED");
