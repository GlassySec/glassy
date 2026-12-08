-- Phase C (C3): approvals. One row per approval receipt (requested,
-- answered, used, timed_out, refused). The receipts themselves are chained
-- in the ledger; this table is a view that can be rebuilt from it.
CREATE TABLE approvals (
    id           TEXT PRIMARY KEY,
    approval_id  TEXT NOT NULL,
    ts           INTEGER NOT NULL,
    step         TEXT NOT NULL,
    agent        TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    decision_id  TEXT,
    summary      TEXT NOT NULL,
    why          TEXT,
    verdict      TEXT CHECK (verdict IN ('approved', 'denied')),
    scope        TEXT CHECK (scope IN ('once', 'session', 'window')),
    channel      TEXT,
    answerer     TEXT,
    answer_ms    INTEGER,
    suspicious   INTEGER NOT NULL DEFAULT 0,
    signed       INTEGER NOT NULL,
    receipt_hash TEXT NOT NULL
) STRICT;
CREATE INDEX approvals_by_id ON approvals (approval_id, ts);
CREATE INDEX approvals_ts ON approvals (ts DESC);
