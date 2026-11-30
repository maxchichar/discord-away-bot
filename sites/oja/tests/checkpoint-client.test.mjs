// P1.12 AC-12.2, AC-12.3, AC-12.9: the browser verifies the arbiter's latest signed checkpoint
// against the pinned key, a checkpoint never verifies as a receipt (and the reverse), and Oja's
// Trust section shows the checkpoint with copy that says what it proves and what it does not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../../../arbiter/src/index.js";
import { memoryD1 } from "../../../arbiter/test/sqlite-d1.mjs";
import { Arbiter } from "../../../arbiter/src/core.js";
import { generateSigningKey, keyId, publicFromPrivate } from "../../../arbiter/src/crypto.js";
import { ArbiterClient } from "../js/arbiter-client.js";

async function arbiter() {
  const { privateJwk } = await generateSigningKey();
  const pub = { ...publicFromPrivate(privateJwk) };
  pub.kid = await keyId(pub);
  const store = new Map();
  const env = {
    DB: memoryD1(), ADMIN_TOKEN: "adm", BUYER_SALT: "s", ENVIRONMENT: "staging", IP_LIMIT_PER_60S: "1000000",
    ARBITER_SIGNING_JWK: JSON.stringify(privateJwk),
    AUDIT_ANCHOR: { async get(k) { return store.get(k) ?? null; }, async put(k, v) { store.set(k, v); } },
  };
  const arb = new Arbiter(env.DB, { signingJwk: privateJwk });
  await arb.createVendor({ name: "Iya Basira Foodstuff" });
  const fetchImpl = (url, init = {}) => worker.fetch(new Request(url, init), env);
  const cron = () => worker.scheduled({ cron: "0 2 * * *", scheduledTime: Date.now() }, env, { waitUntil() {} });
  return { arb, env, pub, fetchImpl, cron };
}

test("AC-12.2: verifyCheckpoint checks the latest checkpoint against the pinned key", async () => {
  const a = await arbiter();
  const client = new ArbiterClient("https://arb.test", { fetchImpl: a.fetchImpl, pinnedKeys: [a.pub] });
  assert.deepEqual(await client.verifyCheckpoint(), { ok: true, status: "ok", checkpoint: null });
  await a.cron();
  const v = await client.verifyCheckpoint();
  assert.equal(v.ok, true);
  assert.equal(v.valid, true);
  assert.equal(v.status, "ok");
  assert.equal(v.key_source, "pinned");
  assert.equal(v.event_count, 1);
  assert.equal(typeof v.at, "string");
  const other = await generateSigningKey();
  const wrongPub = { ...publicFromPrivate(other.privateJwk) };
  wrongPub.kid = a.pub.kid; // same kid, other key: the signature decides
  const wrong = new ArbiterClient("https://arb.test", { fetchImpl: a.fetchImpl, pinnedKeys: [wrongPub] });
  assert.equal((await wrong.verifyCheckpoint()).valid, false);
  const unpinned = new ArbiterClient("https://arb.test", { fetchImpl: a.fetchImpl, pinnedKeys: [] });
  assert.equal((await unpinned.verifyCheckpoint()).valid, false, "no pinned key and not loopback: not verified");
});

test("AC-12.3: the browser and arbiter reject a real signed record used as the other type", async () => {
  const a = await arbiter();
  await a.cron();
  const client = new ArbiterClient("https://arb.test", { fetchImpl: a.fetchImpl, pinnedKeys: [a.pub] });
  const ck = await (await a.fetchImpl("https://arb.test/v1/audit/checkpoint")).json();
  const asReceipt = await client.verify({ receipt: ck.checkpoint.payload, signature: ck.checkpoint.signature, key_id: ck.checkpoint.key_id });
  assert.equal(asReceipt.valid, false);
  assert.match(asReceipt.reason, /not a receipt/);
  const seller = await a.arb.createVendor({ name: "Receipt fixture" });
  const vendor = await a.arb.vendorByKey(seller.api_key);
  await a.arb.upsertListing(vendor, { sku: "rice", title: "Rice", unit: "bag", ask_cents: 100000, floor_cents: 50000, stock: 1, delivery_hours: 1 });
  const mandate = await a.arb.createMandate({ sku: "rice", quantity: 1, max_total_cents: 100000, deliver_within_hours: 2 }, { buyerKey: "test" });
  const { offers } = await a.arb.resolveMandate(mandate.mandate_id, mandate.buyer_token);
  const { receipt, signature } = await a.arb.acceptOffer(offers[0].offer_id, mandate.buyer_token);
  assert.equal((await client.verify({ receipt, signature, key_id: a.pub.kid })).valid, true);
  const forged = async (url, init) => (String(url).endsWith("/v1/audit/checkpoint")
    ? new Response(JSON.stringify({ status: "ok", checkpoint: { payload: receipt, signature, key_id: a.pub.kid } }), { headers: { "content-type": "application/json" } })
    : a.fetchImpl(url, init));
  const c2 = new ArbiterClient("https://arb.test", { fetchImpl: forged, pinnedKeys: [a.pub] });
  const asCheckpoint = await c2.verifyCheckpoint();
  assert.equal(asCheckpoint.valid, false);
  assert.match(asCheckpoint.reason, /not a checkpoint/);

  const envelope = { payload: receipt, signature, key_id: a.pub.kid };
  assert.equal((await a.arb.verifyReceipt({ receipt, signature })).valid, true);
  await a.env.AUDIT_ANCHOR.put("checkpoint:latest", JSON.stringify(envelope));
  await a.cron();
  const latest = await (await a.fetchImpl("https://arb.test/v1/audit/checkpoint")).json();
  assert.equal(latest.status, "rewound", "the arbiter refused the signed receipt as its checkpoint anchor");
  assert.deepEqual(latest.checkpoint, ck.checkpoint);
});

test("AC-12.9: the Trust section shows the checkpoint and says what it proves and what it does not", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  const trust = html.split('id="trust"')[1]?.split("</section>")[0] ?? "";
  assert.match(trust, /id="checkpoint-status"[^>]*role="status"|role="status"[^>]*id="checkpoint-status"/);
  assert.match(trust, /checkpoint/i);
  assert.match(trust, /proves/);
  assert.match(trust, /does not prove/);
  const app = readFileSync(new URL("../js/app.js", import.meta.url), "utf8");
  assert.match(app, /verifyCheckpoint\(\)/);
  assert.match(app, /#checkpoint-status/);
});
