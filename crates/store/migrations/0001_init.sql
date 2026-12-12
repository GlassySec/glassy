-- helmlock schema v1.
-- Timestamps are INTEGER milliseconds since the Unix epoch (UTC).
-- Privacy rule: raw, unredacted content lives ONLY in `blobs`. Every other
-- text column (previews, FTS) holds redacted content.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- Content-addressed store for raw source records and full tool outputs.
CREATE TABLE blobs (
    hash       TEXT PRIMARY KEY,          -- sha256 hex of the UNCOMPRESSED bytes
    codec      TEXT NOT NULL CHECK (codec IN ('raw', 'zstd')),
    size       INTEGER NOT NULL,          -- uncompressed length
    data       BLOB NOT NULL
) STRICT;

CREATE TABLE sessions (
    id                    TEXT PRIMARY KEY,
    agent                 TEXT NOT NULL,
    project_path          TEXT,
    git_repo              TEXT,
    git_branch            TEXT,
    title                 TEXT,
    started_at            INTEGER,
    ended_at              INTEGER,
    models                TEXT NOT NULL DEFAULT '[]',   -- JSON array
    user_id               TEXT,
    input_tokens          INTEGER NOT NULL DEFAULT 0,
    output_tokens         INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens     INTEGER NOT NULL DEFAULT 0,
    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd              REAL,
    action_count          INTEGER NOT NULL DEFAULT 0,
    files_changed         INTEGER NOT NULL DEFAULT 0,
    risk_max              INTEGER NOT NULL DEFAULT 0,
    risk_counts           TEXT NOT NULL DEFAULT '{}',   -- JSON {severity: count}
    updated_at            INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_started ON sessions (started_at DESC);
CREATE INDEX sessions_project ON sessions (project_path, started_at DESC);

CREATE TABLE events (
    id               TEXT PRIMARY KEY,               -- hash of dedupe_key
    dedupe_key       TEXT NOT NULL UNIQUE,
    session_id       TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    parent_id        TEXT,
    agent_id         TEXT,
    seq              INTEGER NOT NULL,
    ts               INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    tool_name        TEXT,
    tool_use_id      TEXT,
    prompt_id        TEXT,
    text_preview     TEXT,                           -- redacted
    input_preview    TEXT,                           -- redacted JSON
    input_blob       TEXT REFERENCES blobs (hash),
    output_preview   TEXT,                           -- redacted
    output_blob      TEXT REFERENCES blobs (hash),
    output_bytes     INTEGER,
    output_truncated INTEGER NOT NULL DEFAULT 0,
    exit_code        INTEGER,
    exit_code_origin TEXT,
    is_error         INTEGER NOT NULL DEFAULT 0,
    duration_ms      INTEGER,
    model            TEXT,
    file_path        TEXT,
    file_change      TEXT,                           -- redacted JSON (hunks)
    sources          TEXT NOT NULL,                  -- JSON array
    raw_blob         TEXT REFERENCES blobs (hash),
    raw_origin       TEXT,
    raw_line         INTEGER,
    risk_max         INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX events_session_seq ON events (session_id, seq);
CREATE INDEX events_ts ON events (ts DESC);
CREATE INDEX events_tool ON events (tool_name, ts DESC);
CREATE INDEX events_parent ON events (parent_id);
CREATE INDEX events_tool_use ON events (tool_use_id);
CREATE INDEX events_risky ON events (risk_max, ts DESC) WHERE risk_max > 0;

CREATE TABLE risk_tags (
    event_id    TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    rule_id     TEXT NOT NULL,
    severity    INTEGER NOT NULL,
    title       TEXT NOT NULL,
    explanation TEXT NOT NULL,
    owasp_id    TEXT,
    heuristic   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (event_id, rule_id)
) STRICT;
CREATE INDEX risk_tags_rule ON risk_tags (rule_id);

CREATE TABLE file_touches (
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    event_id   TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    op         TEXT NOT NULL,
    ts         INTEGER NOT NULL,
    PRIMARY KEY (event_id, path)
) STRICT;
CREATE INDEX file_touches_path ON file_touches (path, ts DESC);
CREATE INDEX file_touches_session ON file_touches (session_id);

-- Append-only, hash-chained log of every observation ingested.
-- hash = sha256(JCS(record) || prev_hash). Populated from milestone 5.
CREATE TABLE ledger (
    seq       INTEGER PRIMARY KEY,
    ts        INTEGER NOT NULL,
    source    TEXT NOT NULL,
    record    TEXT NOT NULL,        -- canonical JSON (RFC 8785)
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL UNIQUE
) STRICT;
-- Defense in depth against accidental mutation (not a security boundary:
-- anyone with file access can drop triggers; `verify` is the real check).
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;

-- Signed checkpoints over the ledger head. `body` is the canonical JSON
-- checkpoint, including a `witnesses` array reserved for remote witnesses.
CREATE TABLE checkpoints (
    seq        INTEGER PRIMARY KEY,   -- ledger seq covered (inclusive)
    created_at INTEGER NOT NULL,
    body       TEXT NOT NULL
) STRICT;

-- Incremental ingest state per source file.
CREATE TABLE ingest_cursors (
    path       TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    mtime_ms   INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,     -- byte offset after the last complete line
    line_no    INTEGER NOT NULL,      -- lines consumed so far
    head_hash  TEXT NOT NULL,         -- sha256 of the first 4 KiB, detects rewrites
    updated_at INTEGER NOT NULL
) STRICT;

-- First sightings of MCP servers, domains, etc. for "new X" risk rules.
CREATE TABLE seen_entities (
    kind           TEXT NOT NULL,
    value          TEXT NOT NULL,
    first_seen     INTEGER NOT NULL,
    first_event_id TEXT,
    PRIMARY KEY (kind, value)
) STRICT;

-- Full-text search over REDACTED text. Trigram tokenizer for substring
-- matches like `.env`, `id_rsa`, `rm -rf` (see DECISIONS.md).
CREATE VIRTUAL TABLE events_fts USING fts5 (
    event_id UNINDEXED,
    session_id UNINDEXED,
    body,
    tokenize = 'trigram'
);
