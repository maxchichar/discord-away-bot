-- 0003_checkpoints (P1.12, ADR 0006): signed checkpoints of the audit chain, and the cron's state.
-- Additive only: the previous Worker never reads these tables (M2).
--  - checkpoints: append-only; UNIQUE (prev_checkpoint_hash) keeps the checkpoint chain linear.
--  - audit_state: the cron's verify cursor ('verify_cursor').
CREATE TABLE IF NOT EXISTS checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  last_seq INTEGER NOT NULL,
  event_count INTEGER NOT NULL,
  head_hash TEXT NOT NULL,
  payload TEXT NOT NULL,
  signature TEXT NOT NULL,
  key_id TEXT NOT NULL,
  prev_checkpoint_hash TEXT NOT NULL,
  hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS checkpoints_prev_unique ON checkpoints (prev_checkpoint_hash);
CREATE TABLE IF NOT EXISTS audit_state (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Public status and envelope share one row, including before the first checkpoint.
CREATE TABLE audit_public (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  rewound TEXT,
  payload TEXT,
  signature TEXT,
  key_id TEXT
);
INSERT INTO audit_public (id) VALUES (1);
CREATE TRIGGER publish_checkpoint AFTER INSERT ON checkpoints BEGIN
  UPDATE audit_public SET payload = NEW.payload, signature = NEW.signature, key_id = NEW.key_id WHERE id = 1;
END;
