-- The glassbox.* settings below are storage identifiers from before the rename
-- to helmlock: existing schemas use them. Never rename (docs/RENAMING.md).
-- Phase C (C8a): receipts, device keys and anchored checkpoints. Applied to
-- every org schema, new or existing; idempotent.

-- Decisions, approvals and integrity events as each device recorded them
-- (redacted summaries; the receipts themselves are chained in the ledger).
CREATE TABLE IF NOT EXISTS team_receipts (
    device_id   TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    kind        TEXT COLLATE "C" NOT NULL,
    id          TEXT COLLATE "C" NOT NULL,
    ts          BIGINT NOT NULL,
    session_id  TEXT COLLATE "C",
    body        TEXT NOT NULL,
    received_at BIGINT NOT NULL,
    PRIMARY KEY (device_id, kind, id)
);
CREATE INDEX IF NOT EXISTS team_receipts_ts ON team_receipts (kind, ts DESC);

-- Each device's checkpoint key, pinned on first sight.
CREATE TABLE IF NOT EXISTS device_keys (
    device_id  TEXT COLLATE "C" PRIMARY KEY,
    user_id    TEXT COLLATE "C" NOT NULL,
    public_key TEXT COLLATE "C" NOT NULL,
    key_id     TEXT COLLATE "C" NOT NULL,
    first_seen BIGINT NOT NULL
);

-- Signed ledger heads the server verified: the device can't later cut its
-- chain back below one unnoticed.
CREATE TABLE IF NOT EXISTS device_checkpoints (
    device_id   TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    seq         BIGINT NOT NULL,
    head_hash   TEXT COLLATE "C" NOT NULL,
    body        TEXT NOT NULL,
    received_at BIGINT NOT NULL,
    PRIMARY KEY (device_id, seq)
);

ALTER TABLE team_receipts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS visibility ON team_receipts;
CREATE POLICY visibility ON team_receipts FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
);
ALTER TABLE device_keys ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS visibility ON device_keys;
CREATE POLICY visibility ON device_keys FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
);
ALTER TABLE device_checkpoints ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS visibility ON device_checkpoints;
CREATE POLICY visibility ON device_checkpoints FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
);
