-- Phase C (C1a): enforcement receipts. One row per receipt the hook wrote
-- to the spool. The receipts themselves are chained in the ledger (their
-- raw lines), so these tables are views that can be rebuilt from it.
CREATE TABLE decisions (
    id                 TEXT PRIMARY KEY,
    -- The tool call this decision was about (linked by the agent's call id;
    -- NULL until that event is imported, or when the agent gave no id).
    event_id           TEXT,
    tool_use_id        TEXT,
    session_id         TEXT NOT NULL,
    agent              TEXT NOT NULL,
    ts                 INTEGER NOT NULL,
    phase              TEXT NOT NULL CHECK (phase IN ('pre', 'post', 'prompt')),
    decision           TEXT NOT NULL CHECK (decision IN ('observe', 'warn', 'guide', 'ask', 'block')),
    -- 1 when the agent was actually stopped or asked; 0 for "detected, not
    -- prevented" (post) and "would have …" (paused).
    enforced           INTEGER NOT NULL,
    kind               TEXT NOT NULL,
    tool_name          TEXT,
    summary            TEXT NOT NULL,
    rules              TEXT NOT NULL,          -- JSON [{id, decision, layer}]
    message            TEXT,
    guidance           TEXT,
    policy_fingerprint TEXT NOT NULL,
    policy_source      TEXT NOT NULL,
    paused             INTEGER NOT NULL,
    fail_mode          TEXT,
    fail_reason        TEXT,
    latency_us         INTEGER NOT NULL,
    signed             INTEGER NOT NULL,
    -- SHA-256 of the receipt's spool line (its raw blob in the ledger).
    receipt_hash       TEXT NOT NULL
) STRICT;
CREATE INDEX decisions_session ON decisions (session_id, ts);
CREATE INDEX decisions_event ON decisions (event_id);
CREATE INDEX decisions_tool_use ON decisions (session_id, tool_use_id);
CREATE INDEX decisions_enforced ON decisions (decision, ts DESC) WHERE decision <> 'observe';

CREATE TABLE integrity_events (
    id           TEXT PRIMARY KEY,
    ts           INTEGER NOT NULL,
    kind         TEXT NOT NULL,
    agent        TEXT,
    session_id   TEXT,
    detail       TEXT NOT NULL,
    receipt_hash TEXT NOT NULL
) STRICT;
CREATE INDEX integrity_events_ts ON integrity_events (ts DESC);
