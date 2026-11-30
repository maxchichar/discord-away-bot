// Signed checkpoints, incremental chain verification, the daily cron and the KV anchor (P1.12,
// ADR 0006). The chain itself is ADR 0003; this module only reads it, and writes checkpoint rows,
// the cron's cursor and the rewind flag.
//
// A checkpoint is a signed statement "the chain was intact from genesis to event `last_seq`, whose
// hash is `head_hash`", made only after verifying every event since the previous checkpoint. A copy
// goes to Workers KV, which a D1 restore does not touch: a restore that rewinds the chain leaves
// D1 behind the KV anchor, and the next cron run sees it.
import { ArbiterError } from "./errors.js";
import { canonicalJson } from "./mechanism.js";
import { CHECKPOINT_TYPE, sha256Hex, signPayload, verifyPayload } from "./crypto.js";

export const VERIFY_LIMIT_DEFAULT = 1000;
export const VERIFY_LIMIT_MAX = 5000;
const GENESIS = { seq: 0, hash: "genesis", count: 0 };
const ANCHOR_LATEST = "checkpoint:latest";

/** Validate checkpoint fields before using the signed position. */
export function isCheckpointPayload(p) {
  return Boolean(p) && typeof p === "object" && p.type === CHECKPOINT_TYPE && p.v === 1
    && Number.isSafeInteger(p.last_seq) && Number.isSafeInteger(p.event_count) && typeof p.head_hash === "string";
}

export function batchSize(env) {
  const v = env?.AUDIT_VERIFY_BATCH;
  const n = typeof v === "string" && /^\d{1,5}$/.test(v) ? Number(v) : NaN;
  return n >= 1 && n <= VERIFY_LIMIT_MAX ? n : VERIFY_LIMIT_DEFAULT;
}

// ---------- cursors ----------
export function encodeCursor({ seq, hash, count }) {
  return btoa(JSON.stringify([seq, hash, count])).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function decodeCursor(c) {
  let v = null;
  try {
    if (typeof c === "string" && c.length <= 256 && /^[A-Za-z0-9_-]+$/.test(c)) v = JSON.parse(atob(c.replace(/-/g, "+").replace(/_/g, "/")));
  } catch { v = null; }
  if (!Array.isArray(v) || v.length !== 3 || !Number.isSafeInteger(v[0]) || v[0] < 0 || typeof v[1] !== "string" || !Number.isSafeInteger(v[2]) || v[2] < 0) {
    throw new ArbiterError("invalid", "after is not a cursor from a previous verify call.");
  }
  return { seq: v[0], hash: v[1], count: v[2] };
}

// ---------- reads ----------
async function latestCheckpoint(arb) {
  const r = await arb.q("SELECT last_seq, event_count, head_hash, hash, payload, signature, key_id FROM checkpoints ORDER BY id DESC LIMIT 1").first();
  return r || null;
}
async function stateGet(arb, name) {
  const r = await arb.q("SELECT value FROM audit_state WHERE name = ?", name).first();
  return r ? JSON.parse(r.value) : null;
}
async function rewindFlag(arb) {
  const row = await arb.q("SELECT rewound FROM audit_public WHERE id = 1").first();
  return JSON.parse(row.rewound);
}
const stateSet = (arb, name, value, now) => arb.q(
  "INSERT INTO audit_state (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
  name, JSON.stringify(value), now);

/**
 * Verify up to `limit` events after `from` ({seq, hash, count}). Reads at most limit event bodies, with an indexed head lookup in the same snapshot.
 * Returns {ok, checked, to, done} or {ok: false, broken_at, checked}.
 */
export async function verifyRange(arb, from, limit) {
  const rows = (await arb.q("SELECT seq, mandate_id, kind, payload, prev_hash, hash, created_at, (SELECT MAX(seq) FROM events) AS head_seq FROM events WHERE seq > ? ORDER BY seq LIMIT ?", from.seq, limit).all()).results;
  let { seq, hash: prev, count } = from;
  for (const e of rows) {
    let payload;
    try { payload = JSON.parse(e.payload); }
    catch { return { ok: false, broken_at: e.seq, checked: count - from.count }; }
    const body = canonicalJson({ at: e.created_at, kind: e.kind, mandate_id: e.mandate_id, payload, prev });
    if (e.prev_hash !== prev || e.hash !== (await sha256Hex(body))) return { ok: false, broken_at: e.seq, checked: count - from.count };
    prev = e.hash; seq = e.seq; count++;
  }
  return { ok: true, checked: count - from.count, to: { seq, hash: prev, count }, done: !rows.length || seq === rows[0].head_seq };
}

/** The verified starting point after the latest checkpoint: the checkpoint's event must still carry its hash. */
async function fromCheckpoint(arb, ck) {
  if (!ck) return { from: GENESIS };
  const key = await arb.key();
  let payload;
  try { payload = JSON.parse(ck.payload); } catch { return { broken_at: ck.last_seq }; }
  if (!isCheckpointPayload(payload) || payload.last_seq !== ck.last_seq || payload.head_hash !== ck.head_hash
      || payload.event_count !== ck.event_count || ck.key_id !== key.kid || await sha256Hex(canonicalJson(payload)) !== ck.hash
      || !await verifyPayload(key.publicJwk, payload, ck.signature, CHECKPOINT_TYPE).catch(() => false)) {
    return { broken_at: ck.last_seq };
  }
  const ev = await arb.q("SELECT hash FROM events WHERE seq = ?", ck.last_seq).first();
  if (!ev || ev.hash !== ck.head_hash) return { broken_at: ck.last_seq };
  return { from: { seq: ck.last_seq, hash: ck.head_hash, count: ck.event_count } };
}

/** GET /v1/audit/verify (admin): incremental from the latest checkpoint, or `full`, or from `after`. */
export async function adminVerify(arb, { limit = VERIFY_LIMIT_DEFAULT, after, full = false } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > VERIFY_LIMIT_MAX) throw new ArbiterError("invalid", `limit must be an integer between 1 and ${VERIFY_LIMIT_MAX}.`);
  let from;
  if (after !== undefined) from = decodeCursor(after);
  else if (full) from = GENESIS;
  else {
    const start = await fromCheckpoint(arb, await latestCheckpoint(arb));
    if (start.broken_at !== undefined) return { ok: false, broken_at: start.broken_at, checked: 0, from_seq: null };
    from = start.from;
  }
  const r = await verifyRange(arb, from, limit);
  if (!r.ok) return { ok: false, broken_at: r.broken_at, checked: r.checked, from_seq: from.seq };
  return { ok: true, from_seq: from.seq, checked: r.checked, to: r.to, done: r.done, next: r.done ? null : encodeCursor(r.to) };
}

/** GET /v1/audit/checkpoint: one statement (the latest checkpoint and the rewind flag). */
export async function publicCheckpoint(arb) {
  let r;
  try {
    r = await arb.q("SELECT rewound, payload, signature, key_id FROM audit_public WHERE id = 1").first();
  } catch (e) {
    if (/no such table/.test(String(e?.message))) throw new ArbiterError("misconfigured", "The database is missing a migration.", { reason: "migrations_missing" });
    throw e;
  }
  return {
    status: r?.rewound ? "rewound" : "ok",
    checkpoint: r?.payload ? { payload: JSON.parse(r.payload), signature: r.signature, key_id: r.key_id } : null,
  };
}

// ---------- the cron ----------
/**
 * One scheduled run. Never throws for an expected condition; returns the outcome for the log line:
 * misconfigured | rewound | broken | progress | unchanged | checkpoint | raced | anchor_failed.
 */
export async function runAuditCron(arb, env, now = Date.now()) {
  const kv = env?.AUDIT_ANCHOR;
  if (!kv?.get || !kv?.put) return { outcome: "misconfigured", reason: "audit_anchor_unbound" };
  let key;
  try { await arb.ensureSchema(); key = await arb.key(); } catch (e) {
    return { outcome: "misconfigured", reason: e?.reason || "unavailable" };
  }
  const secs = Math.floor(now / 1000);

  // 1. A rewind already recorded stays until an admin acknowledges it.
  const flagged = await rewindFlag(arb);
  if (flagged) return { outcome: "rewound", alert: "AUDIT_REWOUND", reason: flagged.reason, anchor_last_seq: flagged.anchor_last_seq };

  // 2. Rewind check against the KV anchor. A stale (older) anchor is consistent and passes.
  const raw = await kv.get(ANCHOR_LATEST);
  const ck = await latestCheckpoint(arb);
  let anchoredSeq = null;
  if (raw) {
    let anchor = null, reason = null;
    try { anchor = JSON.parse(raw); } catch { reason = "anchor_unreadable"; }
    if (!reason) {
      const ok = anchor && isCheckpointPayload(anchor.payload) && anchor.key_id === key.kid
        && await verifyPayload(key.publicJwk, anchor.payload, anchor.signature, CHECKPOINT_TYPE).catch(() => false);
      if (!ok) reason = "anchor_signature_invalid";
    }
    if (!reason) {
      anchoredSeq = anchor.payload.last_seq;
      const ev = await arb.q("SELECT hash FROM events WHERE seq = ?", anchor.payload.last_seq).first();
      if (!ev) reason = "anchor_event_missing";
      else if (ev.hash !== anchor.payload.head_hash) reason = "anchor_hash_mismatch";
      else if (!ck || ck.last_seq < anchor.payload.last_seq) reason = "checkpoints_behind_anchor";
    }
    if (reason) {
      const flag = { reason, detected_at: secs, anchor_last_seq: anchoredSeq, anchor_head_hash: anchoredSeq === null ? null : anchor.payload.head_hash, d1_checkpoint_seq: ck?.last_seq ?? null };
      await arb.q("UPDATE audit_public SET rewound = ? WHERE id = 1 AND rewound IS NULL", JSON.stringify(flag)).run();
      return { outcome: "rewound", alert: "AUDIT_REWOUND", reason, anchor_last_seq: flag.anchor_last_seq };
    }
  }

  // 3. Verify a bounded batch from the cursor (or the latest checkpoint, or genesis).
  const cursor = await stateGet(arb, "verify_cursor");
  let from = cursor && cursor.seq > (ck?.last_seq ?? 0) ? cursor : null;
  if (!from) {
    const start = await fromCheckpoint(arb, ck);
    if (start.broken_at !== undefined) return { outcome: "broken", broken_at: start.broken_at };
    from = start.from;
  }
  const r = await verifyRange(arb, from, batchSize(env));
  if (!r.ok) return { outcome: "broken", broken_at: r.broken_at, checked: r.checked };
  if (!r.done) {
    await arb.db.batch([stateSet(arb, "verify_cursor", r.to, secs)]);
    return { outcome: "progress", last_seq: r.to.seq, checked: r.checked };
  }
  const clearCursor = arb.q("DELETE FROM audit_state WHERE name = 'verify_cursor'");
  if (!ck && !r.to.count) return { outcome: "unchanged", last_seq: 0, checked: 0 };
  if (ck && r.to.seq === ck.last_seq) {
    if (cursor) await arb.db.batch([clearCursor]);
    if (anchoredSeq !== ck.last_seq) {
      const envelope = { payload: JSON.parse(ck.payload), signature: ck.signature, key_id: ck.key_id };
      return publishAnchor(kv, envelope, r.checked);
    }
    return { outcome: "unchanged", last_seq: ck.last_seq, checked: r.checked };
  }

  // 4. At the head: sign and write the checkpoint (guarded on the event still carrying that hash),
  // then the KV anchor.
  const payload = {
    type: CHECKPOINT_TYPE, v: 1, env: typeof env.ENVIRONMENT === "string" ? env.ENVIRONMENT : "unknown",
    head_hash: r.to.hash, event_count: r.to.count, last_seq: r.to.seq,
    at: new Date(now).toISOString(), prev_checkpoint_hash: ck ? ck.hash : "genesis",
  };
  const signature = await signPayload(key.privateJwk, payload);
  const hash = await sha256Hex(canonicalJson(payload));
  let written;
  try {
    [written] = await arb.db.batch([
      arb.q(`INSERT INTO checkpoints (last_seq, event_count, head_hash, payload, signature, key_id, prev_checkpoint_hash, hash, created_at)
             SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT hash FROM events ORDER BY seq DESC LIMIT 1) = ?
               AND EXISTS (SELECT 1 FROM events WHERE seq = ? AND hash = ?)
               AND (SELECT rewound FROM audit_public WHERE id = 1) IS NULL`,
        payload.last_seq, payload.event_count, payload.head_hash, canonicalJson(payload), signature, key.kid, payload.prev_checkpoint_hash, hash, secs,
        payload.head_hash, payload.last_seq, payload.head_hash),
      arb.q("DELETE FROM audit_state WHERE name = 'verify_cursor' AND changes() > 0"),
    ]);
  } catch (e) {
    if (/UNIQUE constraint failed: checkpoints\.prev_checkpoint_hash/.test(String(e?.message))) return { outcome: "raced" };
    throw e;
  }
  if (!written.meta.changes) return { outcome: "raced" };
  return publishAnchor(kv, { payload, signature, key_id: key.kid }, r.checked);
}

async function publishAnchor(kv, envelope, checked) {
  const { payload } = envelope;
  const anchor = JSON.stringify(envelope);
  try {
    await kv.put(`checkpoint:${payload.last_seq}`, anchor);
    await kv.put(ANCHOR_LATEST, anchor);
  } catch {
    return { outcome: "anchor_failed", last_seq: payload.last_seq, event_count: payload.event_count };
  }
  return { outcome: "checkpoint", last_seq: payload.last_seq, event_count: payload.event_count, checked };
}

/**
 * POST /v1/audit/acknowledge-rewind (admin): record the incident in the chain, clear the flag and
 * the cursor, and point the KV anchor back at D1's latest checkpoint, so checkpoints resume.
 */
export async function acknowledgeRewind(arb, env) {
  const flag = await rewindFlag(arb);
  if (!flag) return { acknowledged: false, reason: "No rewind is recorded." };
  const ck = await latestCheckpoint(arb);
  const kv = env?.AUDIT_ANCHOR;
  if (!kv?.put || (!ck && !kv.delete)) throw new ArbiterError("misconfigured", "The audit anchor is unavailable.");
  if (ck) await kv.put(ANCHOR_LATEST, JSON.stringify({ payload: JSON.parse(ck.payload), signature: ck.signature, key_id: ck.key_id }));
  else await kv.delete(ANCHOR_LATEST);
  const committed = await arb.commit({
    events: [{ mandateId: null, kind: "AUDIT_REWIND_ACKNOWLEDGED", payload: flag }],
    statements: () => [
      arb.q("DELETE FROM audit_state WHERE name = 'verify_cursor'"),
      arb.q("UPDATE audit_public SET rewound = NULL WHERE id = 1"),
    ],
  });
  return { acknowledged: true, incident: flag, event_hash: committed.hashes[0] };
}
