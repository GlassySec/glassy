-- Postgres schema for one organization (V1 B1b). Created inside the org's
-- own schema (`org_<id>`); the connection's search_path points there, so
-- queries never name an org and can't reach another org's tables by
-- accident. B2 adds a database role per org to make that a hard boundary.
--
-- Mirrors the SQLite schema (crates/store/migrations, latest version) so the
-- shared read code (crates/store/src/read.rs) runs unchanged:
--   INTEGER -> BIGINT, REAL -> DOUBLE PRECISION, BLOB -> BYTEA, and text
--   columns use the "C" collation so ordering matches SQLite's BINARY.
-- Laptop-only tables (ingest_cursors) are omitted. Raw records never sync,
-- so raw_blob columns stay NULL on a team server.

CREATE TABLE meta (
    key   TEXT COLLATE "C" PRIMARY KEY,
    value TEXT COLLATE "C" NOT NULL
);

CREATE TABLE blobs (
    hash  TEXT COLLATE "C" PRIMARY KEY,
    codec TEXT COLLATE "C" NOT NULL,
    size  BIGINT NOT NULL,
    data  BYTEA NOT NULL
);

CREATE TABLE sessions (
    id                    TEXT COLLATE "C" PRIMARY KEY,
    agent                 TEXT COLLATE "C" NOT NULL,
    project_path          TEXT COLLATE "C",
    git_repo              TEXT COLLATE "C",
    git_branch            TEXT COLLATE "C",
    title                 TEXT COLLATE "C",
    started_at            BIGINT,
    ended_at              BIGINT,
    models                TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    user_id               TEXT COLLATE "C",
    input_tokens          BIGINT NOT NULL DEFAULT 0,
    output_tokens         BIGINT NOT NULL DEFAULT 0,
    cache_read_tokens     BIGINT NOT NULL DEFAULT 0,
    cache_creation_tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd              DOUBLE PRECISION,
    action_count          BIGINT NOT NULL DEFAULT 0,
    files_changed         BIGINT NOT NULL DEFAULT 0,
    risk_max              BIGINT NOT NULL DEFAULT 0,
    risk_counts           TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    updated_at            BIGINT NOT NULL
);
CREATE INDEX sessions_started ON sessions (started_at DESC);
CREATE INDEX sessions_project ON sessions (project_path, started_at DESC);

CREATE TABLE events (
    id               TEXT COLLATE "C" PRIMARY KEY,
    dedupe_key       TEXT COLLATE "C" NOT NULL UNIQUE,
    session_id       TEXT COLLATE "C" NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    parent_id        TEXT COLLATE "C",
    agent_id         TEXT COLLATE "C",
    seq              BIGINT NOT NULL,
    ts               BIGINT NOT NULL,
    kind             TEXT COLLATE "C" NOT NULL,
    tool_name        TEXT COLLATE "C",
    tool_use_id      TEXT COLLATE "C",
    prompt_id        TEXT COLLATE "C",
    text_preview     TEXT COLLATE "C",
    input_preview    TEXT COLLATE "C",
    input_blob       TEXT COLLATE "C",
    output_preview   TEXT COLLATE "C",
    output_blob      TEXT COLLATE "C",
    output_bytes     BIGINT,
    output_truncated BIGINT NOT NULL DEFAULT 0,
    exit_code        BIGINT,
    exit_code_origin TEXT COLLATE "C",
    is_error         BIGINT NOT NULL DEFAULT 0,
    duration_ms      BIGINT,
    model            TEXT COLLATE "C",
    file_path        TEXT COLLATE "C",
    file_change      TEXT COLLATE "C",
    sources          TEXT COLLATE "C" NOT NULL,
    raw_blob         TEXT COLLATE "C",
    raw_origin       TEXT COLLATE "C",
    raw_line         BIGINT,
    risk_max         BIGINT NOT NULL DEFAULT 0,
    fts_rowid        BIGINT,
    trace_id         TEXT COLLATE "C",
    span_id          TEXT COLLATE "C",
    parent_span_id   TEXT COLLATE "C",
    surface          TEXT COLLATE "C",
    context          TEXT COLLATE "C",
    -- Redacted searchable text (tool, path, previews), indexed with pg_trgm.
    search_body      TEXT COLLATE "C" NOT NULL DEFAULT ''
);
CREATE INDEX events_session_seq ON events (session_id, seq);
CREATE INDEX events_ts ON events (ts DESC);
CREATE INDEX events_tool ON events (tool_name, ts DESC);
CREATE INDEX events_parent ON events (parent_id);
CREATE INDEX events_tool_use ON events (tool_use_id);
CREATE INDEX events_risky ON events (risk_max, ts DESC) WHERE risk_max > 0;
CREATE INDEX events_surface ON events (surface, ts DESC);
CREATE INDEX events_trace ON events (trace_id);
CREATE INDEX events_search ON events USING gin (search_body public.gin_trgm_ops);

CREATE TABLE risk_tags (
    event_id    TEXT COLLATE "C" NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    rule_id     TEXT COLLATE "C" NOT NULL,
    severity    BIGINT NOT NULL,
    title       TEXT COLLATE "C" NOT NULL,
    explanation TEXT COLLATE "C" NOT NULL,
    owasp_id    TEXT COLLATE "C",
    heuristic   BIGINT NOT NULL DEFAULT 0,
    controls    TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    confidence  TEXT COLLATE "C",
    PRIMARY KEY (event_id, rule_id)
);
CREATE INDEX risk_tags_rule ON risk_tags (rule_id);

CREATE TABLE file_touches (
    session_id TEXT COLLATE "C" NOT NULL,
    event_id   TEXT COLLATE "C" NOT NULL,
    path       TEXT COLLATE "C" NOT NULL,
    op         TEXT COLLATE "C" NOT NULL,
    ts         BIGINT NOT NULL,
    PRIMARY KEY (event_id, path)
);
CREATE INDEX file_touches_path ON file_touches (path, ts DESC);
CREATE INDEX file_touches_session ON file_touches (session_id);

CREATE TABLE message_usage (
    session_id            TEXT COLLATE "C" NOT NULL,
    message_id            TEXT COLLATE "C" NOT NULL,
    input_tokens          BIGINT NOT NULL,
    output_tokens         BIGINT NOT NULL,
    cache_read_tokens     BIGINT NOT NULL,
    cache_creation_tokens BIGINT NOT NULL,
    PRIMARY KEY (session_id, message_id)
);

CREATE TABLE seen_entities (
    kind           TEXT COLLATE "C" NOT NULL,
    value          TEXT COLLATE "C" NOT NULL,
    first_seen     BIGINT NOT NULL,
    first_event_id TEXT COLLATE "C",
    PRIMARY KEY (kind, value)
);

CREATE TABLE secret_sightings (
    fingerprint TEXT COLLATE "C" NOT NULL,
    kind        TEXT COLLATE "C" NOT NULL,
    event_id    TEXT COLLATE "C" NOT NULL,
    session_id  TEXT COLLATE "C" NOT NULL,
    direction   TEXT COLLATE "C" NOT NULL CHECK (direction IN ('seen', 'sent')),
    channel     TEXT COLLATE "C",
    ts          BIGINT NOT NULL,
    PRIMARY KEY (fingerprint, event_id, direction)
);
CREATE INDEX secret_sightings_event ON secret_sightings (event_id, direction);
CREATE INDEX secret_sightings_fp ON secret_sightings (fingerprint, direction, ts);

CREATE TABLE mcp_servers (
    agent          TEXT COLLATE "C" NOT NULL,
    server         TEXT COLLATE "C" NOT NULL,
    version        TEXT COLLATE "C",
    first_seen     BIGINT NOT NULL,
    last_seen      BIGINT NOT NULL,
    first_event_id TEXT COLLATE "C",
    PRIMARY KEY (agent, server)
);

CREATE TABLE tools (
    agent            TEXT COLLATE "C" NOT NULL,
    server           TEXT COLLATE "C" NOT NULL DEFAULT '',
    name             TEXT COLLATE "C" NOT NULL,
    uses             BIGINT NOT NULL DEFAULT 0,
    description      TEXT COLLATE "C",
    description_hash TEXT COLLATE "C",
    first_seen       BIGINT NOT NULL,
    last_seen        BIGINT NOT NULL,
    changed_at       BIGINT,
    first_event_id   TEXT COLLATE "C",
    PRIMARY KEY (agent, server, name)
);

CREATE TABLE inventory_changes (
    id        BIGINT PRIMARY KEY,
    ts        BIGINT NOT NULL,
    agent     TEXT COLLATE "C" NOT NULL,
    server    TEXT COLLATE "C" NOT NULL,
    tool      TEXT COLLATE "C",
    change    TEXT COLLATE "C" NOT NULL,
    old_value TEXT COLLATE "C",
    new_value TEXT COLLATE "C",
    event_id  TEXT COLLATE "C",
    UNIQUE (agent, server, tool, change, new_value)
);
CREATE INDEX inventory_changes_event ON inventory_changes (event_id);

CREATE TABLE quarantine (
    id         BIGINT PRIMARY KEY,
    created_at BIGINT NOT NULL,
    session_id TEXT COLLATE "C",
    event_id   TEXT COLLATE "C",
    source     TEXT COLLATE "C" NOT NULL,
    raw_blob   TEXT COLLATE "C",
    raw_origin TEXT COLLATE "C",
    raw_line   BIGINT,
    reason     TEXT COLLATE "C" NOT NULL,
    UNIQUE (event_id, reason)
);

-- The tamper-evident ledger as received (team server: per device, B4).
CREATE TABLE ledger (
    seq       BIGINT PRIMARY KEY,
    ts        BIGINT NOT NULL,
    source    TEXT COLLATE "C" NOT NULL,
    record    TEXT COLLATE "C" NOT NULL,
    prev_hash TEXT COLLATE "C" NOT NULL,
    hash      TEXT COLLATE "C" NOT NULL UNIQUE,
    raw_blob  TEXT COLLATE "C"
);
CREATE INDEX ledger_raw_blob ON ledger (raw_blob);

CREATE TABLE checkpoints (
    seq        BIGINT PRIMARY KEY,
    created_at BIGINT NOT NULL,
    body       TEXT COLLATE "C" NOT NULL
);

-- Blobs deleted by the organization's retention policy (V1 B2c). The ledger
-- keeps its records (hashes and ids only), so verification still checks the
-- chain and reports these blobs as removed by policy, not as tampering.
CREATE TABLE pruned_blobs (
    hash      TEXT COLLATE "C" PRIMARY KEY,
    pruned_at BIGINT NOT NULL
);

-- Each device's tamper-evident ledger as synced (V1 B4). The server checks
-- every record as it arrives: its hash, and its link to the device's
-- previous record. Gaps, breaks and rewrites are recorded as problems, and
-- the first copy of a record is kept.
CREATE TABLE device_ledger (
    device_id   TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    seq         BIGINT NOT NULL,
    ts          BIGINT NOT NULL,
    source      TEXT COLLATE "C" NOT NULL,
    record      TEXT COLLATE "C" NOT NULL,
    prev_hash   TEXT COLLATE "C" NOT NULL,
    hash        TEXT COLLATE "C" NOT NULL,
    received_at BIGINT NOT NULL,
    PRIMARY KEY (device_id, seq)
);

CREATE TABLE device_chain_problems (
    device_id TEXT COLLATE "C" NOT NULL,
    user_id   TEXT COLLATE "C" NOT NULL,
    seq       BIGINT NOT NULL,
    kind      TEXT COLLATE "C" NOT NULL,
    detail    TEXT COLLATE "C" NOT NULL,
    at        BIGINT NOT NULL,
    PRIMARY KEY (device_id, seq, kind)
);
