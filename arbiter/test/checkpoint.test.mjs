// P1.12 (ADR 0006): signed checkpoints, admin-only incremental verification, the daily cron and
// the KV anchor that detects a D1 restore that rewinds the chain.
import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";
import { Arbiter } from "../src/core.js";
import { ERRORS } from "../src/errors.js";
import { canonicalJson } from "../src/mechanism.js";
import { generateSigningKey, publicFromPrivate, keyId, sha256Hex, signPayload, verifyPayload } from "../src/crypto.js";
import { memoryD1 } from "./sqlite-d1.mjs";
import { captureLogs } from "./log-capture.mjs";

const ADMIN = "adm_CHECKPOINT";
const CK_TYPE = "open-arbiter/checkpoint";

function fakeKv() {
  const store = new Map();
  const puts = [];
  return {
    store, puts,
    async get(k, opts) { const v = store.get(k); if (v === undefined) return null; return (opts === "json" || opts?.type === "json") ? JSON.parse(v) : v; },
    async put(k, v) { puts.push(k); store.set(k, String(v)); },
  };
}

/** A valid chain of n events written straight into the table (real hashes), plus the env. */
async function setup({ events = 0, extra = {} } = {}) {
  const { privateJwk } = await generateSigningKey();
  const DB = memoryD1();
  const raw = DB.raw;
  let prev = "genesis";
  raw.exec("BEGIN");
  const ins = raw.prepare("INSERT INTO events (mandate_id, kind, payload, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?)");
  for (let i = 0; i < events; i++) {
    const e = { at: 1_700_000_000 + i, kind: "TEST_EVENT", mandate_id: `man_${i % 50}`, payload: { i } };
    const hash = await sha256Hex(canonicalJson({ ...e, prev }));
    ins.run(e.mandate_id, e.kind, JSON.stringify(e.payload), prev, hash, e.at);
    prev = hash;
  }
  raw.exec("COMMIT");
  const sql = [];
  DB.setFault((s) => { sql.push(s); return false; });
  const KV = fakeKv();
  const env = { DB, AUDIT_ANCHOR: KV, ADMIN_TOKEN: ADMIN, BUYER_SALT: "s", ENVIRONMENT: "staging", IP_LIMIT_PER_60S: "1000000", ARBITER_SIGNING_JWK: JSON.stringify(privateJwk), ...extra };
  return { env, DB, raw, KV, sql, privateJwk, head: () => prev };
}

let ipN = 0;
const get = (env, path, init = {}) => worker.fetch(new Request(`https://arb.test${path}`, { ...init, headers: { "cf-connecting-ip": `2001:db8:c::${(++ipN).toString(16)}`, ...(init.headers || {}) } }), env);
const admin = { authorization: `Bearer ${ADMIN}` };
const cron = (env) => captureLogs(() => worker.scheduled({ cron: "0 2 * * *", scheduledTime: Date.now() }, env, { waitUntil() {} }));
const cronLine = (calls) => calls.map((c) => c.args[0]).find((l) => l?.event === "audit_cron");
const latest = async (env) => (await (await get(env, "/v1/audit/checkpoint")).json());
const count = (raw, t) => raw.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n;

test("AC-12.1: unauthenticated chain verify is 401 and reads nothing", async () => {
  const { env, sql } = await setup({ events: 5 });
  for (const h of [{}, { authorization: "Bearer nope" }]) {
    sql.length = 0;
    const res = await get(env, "/v1/audit/verify", { headers: h });
    assert.equal(res.status, 401);
    assert.deepEqual(sql, [], "no statement before the auth check");
  }
});

test("AC-12.6: admin verify is incremental and bounded: 10,000 events, limit 1000 per call, a cursor to the head", async () => {
  const { env, sql, head } = await setup({ events: 10_000 });
  let after = null, calls = 0, checked = 0, last;
  do {
    sql.length = 0;
    const res = await get(env, `/v1/audit/verify?full=1&limit=1000${after ? `&after=${encodeURIComponent(after)}` : ""}`, { headers: admin });
    assert.equal(res.status, 200);
    last = await res.json();
    assert.equal(last.ok, true);
    assert.ok(last.checked <= 1000);
    assert.ok(sql.length <= 3, `${sql.length} statements`);
    checked += last.checked;
    after = last.next;
    calls++;
  } while (after && calls < 20);
  assert.equal(calls, 10);
  assert.equal(checked, 10_000);
  assert.equal(last.done, true);
  assert.deepEqual(last.to, { seq: 10_000, hash: head(), count: 10_000 });
  for (const bad of ["limit=0", "limit=5001", "limit=x", "after=nope"]) {
    assert.equal((await get(env, `/v1/audit/verify?${bad}`, { headers: admin })).status, 400, bad);
  }
});

test("AC-12.4: the cron on a valid chain writes one checkpoint row and the KV anchor; the payload is signed and typed", async () => {
  const { env, raw, KV, privateJwk, head } = await setup({ events: 40 });
  const { calls } = await cron(env);
  assert.equal(count(raw, "checkpoints"), 1);
  assert.equal(cronLine(calls).outcome, "checkpoint");
  const body = await latest(env);
  assert.equal(body.status, "ok");
  const { payload, signature, key_id } = body.checkpoint;
  assert.deepEqual(Object.keys(payload).sort(), ["at", "env", "event_count", "head_hash", "last_seq", "prev_checkpoint_hash", "type", "v"]);
  assert.equal(payload.type, CK_TYPE);
  assert.equal(payload.v, 1);
  assert.equal(payload.env, "staging");
  assert.equal(payload.last_seq, 40);
  assert.equal(payload.event_count, 40);
  assert.equal(payload.head_hash, head());
  assert.equal(payload.prev_checkpoint_hash, "genesis");
  const pub = publicFromPrivate(privateJwk);
  assert.equal(key_id, await keyId(pub));
  assert.equal(await verifyPayload(pub, payload, signature, CK_TYPE), true);
  assert.deepEqual(KV.puts.sort(), ["checkpoint:40", "checkpoint:latest"]);
  assert.deepEqual(JSON.parse(KV.store.get("checkpoint:latest")), body.checkpoint);
  // nothing new: no second row, no KV write
  KV.puts.length = 0;
  const again = await cron(env);
  assert.equal(count(raw, "checkpoints"), 1);
  assert.equal(cronLine(again.calls).outcome, "unchanged");
  assert.deepEqual(KV.puts, []);
});

test("AC-12.4: checkpoints chain: the next one names the previous one's hash", async () => {
  const { env } = await setup({ events: 10 });
  await cron(env);
  const first = (await latest(env)).checkpoint.payload;
  const arb = new Arbiter(env.DB, { signingJwk: JSON.parse(env.ARBITER_SIGNING_JWK) });
  await arb.createVendor({ name: "New seller" });
  await cron(env);
  const second = (await latest(env)).checkpoint.payload;
  assert.equal(second.prev_checkpoint_hash, await sha256Hex(canonicalJson(first)));
  assert.ok(second.last_seq > first.last_seq);
});

test("AC-12.4: a tampered event after the last checkpoint: the cron writes neither row nor anchor, and logs broken_at", async () => {
  const { env, raw, KV } = await setup({ events: 30 });
  await cron(env);
  const arb = new Arbiter(env.DB, { signingJwk: JSON.parse(env.ARBITER_SIGNING_JWK) });
  for (let i = 0; i < 3; i++) await arb.createVendor({ name: `V${i}` });
  raw.prepare("UPDATE events SET payload = ? WHERE seq = 32").run(JSON.stringify({ tampered: true }));
  KV.puts.length = 0;
  const before = count(raw, "checkpoints");
  const { calls } = await cron(env);
  assert.equal(count(raw, "checkpoints"), before, "no checkpoint row");
  assert.deepEqual(KV.puts, [], "no anchor write");
  const line = cronLine(calls);
  assert.equal(line.outcome, "broken");
  assert.equal(line.broken_at, 32);
  assert.equal(line.level, "error");
  const v = await (await get(env, "/v1/audit/verify", { headers: admin })).json();
  assert.equal(v.ok, false);
  assert.equal(v.broken_at, 32);
});

test("AC-12.6: the cron is bounded per run and continues from its cursor", async () => {
  const { env, raw } = await setup({ events: 2_500, extra: { AUDIT_VERIFY_BATCH: "1000" } });
  const outcomes = [];
  for (let i = 0; i < 3; i++) outcomes.push(cronLine((await cron(env)).calls).outcome);
  assert.deepEqual(outcomes, ["progress", "progress", "checkpoint"]);
  assert.equal(count(raw, "checkpoints"), 1);
  assert.equal((await latest(env)).checkpoint.payload.event_count, 2_500);
});

test("AC-12.2: the public checkpoint reads one statement; before any checkpoint it is null", async () => {
  const { env, sql } = await setup({ events: 3 });
  sql.length = 0;
  const none = await latest(env);
  assert.deepEqual(none, { status: "ok", checkpoint: null });
  assert.equal(sql.length, 1);
  await cron(env);
  sql.length = 0;
  const res = await get(env, "/v1/audit/checkpoint");
  assert.equal(res.status, 200);
  assert.equal(sql.length, 1, "exactly one statement");
  assert.ok((await res.json()).checkpoint.signature);
});

test("AC-12.3: a checkpoint never verifies as a receipt", async () => {
  const { env } = await setup({ events: 3 });
  await cron(env);
  const { payload, signature } = (await latest(env)).checkpoint;
  const res = await get(env, "/v1/receipts/verify", { method: "POST", body: JSON.stringify({ receipt: payload, signature }) });
  const out = await res.json();
  assert.equal(out.valid, false);
});

for (const [type, other] of [[CK_TYPE, "open-arbiter/receipt"], ["open-arbiter/receipt", CK_TYPE]]) {
  test(`AC-12.3: arbiter requires the expected type for a valid ${type} signature`, async () => {
    const { privateJwk, publicJwk } = await generateSigningKey();
    const payload = { type, v: 1 };
    const signature = await signPayload(privateJwk, payload);
    assert.equal(await verifyPayload(publicJwk, payload, signature, type), true);
    assert.equal(await verifyPayload(publicJwk, payload, signature, other), false);
    assert.equal(await verifyPayload(publicJwk, payload, signature), false);
    assert.equal(await verifyPayload(null, payload, signature, other), false, "reject before importing key");
  });
}

async function rewindSetup() {
  const s = await setup({ events: 20 });
  await cron(s.env); // checkpoint at 20
  const arb = new Arbiter(s.env.DB, { signingJwk: JSON.parse(s.env.ARBITER_SIGNING_JWK) });
  for (let i = 0; i < 4; i++) await arb.createVendor({ name: `V${i}` });
  await cron(s.env); // checkpoint at K+, anchor K+
  const anchored = JSON.parse(s.KV.store.get("checkpoint:latest")).payload.last_seq;
  assert.ok(anchored > 20);
  return { ...s, arb, anchored };
}

for (const [label, rewind] of [
  ["events after the restore point are gone", (raw) => { raw.exec("DELETE FROM events WHERE seq > 20; DELETE FROM checkpoints WHERE last_seq > 20;"); }],
  ["the same seq numbers were written again with other events", async (raw, arb) => { raw.exec("DELETE FROM events WHERE seq > 20; DELETE FROM checkpoints WHERE last_seq > 20; DELETE FROM sqlite_sequence WHERE name = 'events'; INSERT INTO sqlite_sequence (name, seq) VALUES ('events', 20);"); for (let i = 0; i < 6; i++) await arb.createVendor({ name: `W${i}` }); }],
]) {
  test(`AC-12.5: a restore that rewinds the chain (${label}) is detected: nothing written, status rewound`, async () => {
    const { env, raw, KV, arb } = await rewindSetup();
    await rewind(raw, arb);
    const ckBefore = count(raw, "checkpoints");
    KV.puts.length = 0;
    const { calls } = await cron(env);
    const line = cronLine(calls);
    assert.equal(line.outcome, "rewound");
    assert.equal(line.alert, "AUDIT_REWOUND");
    assert.equal(line.level, "error");
    assert.equal(count(raw, "checkpoints"), ckBefore, "no checkpoint");
    assert.deepEqual(KV.puts, [], "the anchor is kept");
    assert.equal((await latest(env)).status, "rewound");
    const h = await get(env, "/health");
    assert.equal(h.status, 503);
    assert.equal((await h.json()).error, "audit_rewound");
    assert.equal(ERRORS.audit_rewound?.status, 503);
    // later runs keep refusing until an admin acknowledges it
    assert.equal(cronLine((await cron(env)).calls).outcome, "rewound");
    assert.equal((await get(env, "/v1/audit/acknowledge-rewind", { method: "POST" })).status, 401);
    const ack = await get(env, "/v1/audit/acknowledge-rewind", { method: "POST", headers: admin });
    assert.equal(ack.status, 200);
    assert.equal((await ack.json()).acknowledged, true);
    const ev = raw.prepare("SELECT kind, payload FROM events ORDER BY seq DESC LIMIT 1").get();
    assert.equal(ev.kind, "AUDIT_REWIND_ACKNOWLEDGED", "the incident is in the chain");
    assert.ok(JSON.parse(ev.payload).anchor_last_seq > 20);
    assert.equal((await latest(env)).status, "ok");
    assert.equal(cronLine((await cron(env)).calls).outcome, "checkpoint", "checkpoints resume");
    assert.equal((await get(env, "/health")).status, 200);
  });
}

test("AC-12.5: a stale (older) anchor raises no alarm", async () => {
  const { env, KV } = await rewindSetup();
  const older = [...KV.store.keys()].filter((k) => k !== "checkpoint:latest" && k !== `checkpoint:${JSON.parse(KV.store.get("checkpoint:latest")).payload.last_seq}`)[0];
  KV.store.set("checkpoint:latest", KV.store.get(older)); // what a lagging KV read could return
  const { calls } = await cron(env);
  assert.notEqual(cronLine(calls).outcome, "rewound");
  assert.equal((await latest(env)).status, "ok");
});

test("AC-12.5: an anchor that does not verify against our key is an alarm, not ignored", async () => {
  const { env, KV } = await rewindSetup();
  const a = JSON.parse(KV.store.get("checkpoint:latest"));
  a.payload.last_seq = 1; // forged: would make any chain look fine
  KV.store.set("checkpoint:latest", JSON.stringify(a));
  const line = cronLine((await cron(env)).calls);
  assert.equal(line.outcome, "rewound");
  assert.equal(line.reason, "anchor_signature_invalid");
});

test("the cron without a signing key or KV binding refuses loudly and writes nothing", async () => {
  for (const extra of [{ ARBITER_SIGNING_JWK: undefined }, { AUDIT_ANCHOR: undefined }]) {
    const { env, raw } = await setup({ events: 5, extra });
    const line = cronLine((await cron(env)).calls);
    assert.equal(line.outcome, "misconfigured");
    assert.equal(line.level, "error");
    assert.equal(count(raw, "checkpoints"), 0);
  }
});
test("AC-12.7: a writer advances the head between verification and checkpoint insertion", async () => {
  const { env, DB, raw, KV } = await setup({ events: 3 });
  const writer = new Arbiter(DB, { signingJwk: JSON.parse(env.ARBITER_SIGNING_JWK) });
  const batch = DB.batch.bind(DB);
  DB.batch = async (statements) => {
    DB.batch = batch;
    await writer.createVendor({ name: "Concurrent writer" });
    return batch(statements);
  };
  assert.equal(cronLine((await cron(env)).calls).outcome, "raced");
  assert.equal(count(raw, "checkpoints"), 0);
  assert.deepEqual(KV.puts, []);
  assert.equal(cronLine((await cron(env)).calls).outcome, "checkpoint");
  const { last_seq, head_hash } = (await latest(env)).checkpoint.payload;
  assert.equal(last_seq, 4);
  assert.equal(raw.prepare("SELECT hash FROM events WHERE seq = ?").get(last_seq).hash, head_hash);
});

test("a failed KV write is retried even if the chain stays idle", async () => {
  const { env, KV, raw } = await setup({ events: 5 });
  const put = KV.put;
  KV.put = async () => { throw new Error("unavailable"); };
  assert.equal(cronLine((await cron(env)).calls).outcome, "anchor_failed");
  KV.put = put;
  await cron(env);
  assert.deepEqual(JSON.parse(KV.store.get("checkpoint:latest")), (await latest(env)).checkpoint);
  assert.equal(count(raw, "checkpoints"), 1);
});
