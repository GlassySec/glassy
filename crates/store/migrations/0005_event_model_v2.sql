-- V1 A1: event model v2. OpenTelemetry-compatible trace/span ids, the
-- AgentTrace surface (operational | cognitive | contextual) and derived
-- external-resource context (JSON). Existing rows are backfilled on open
-- (enrich::backfill; deterministic, so idempotent).
ALTER TABLE events ADD COLUMN trace_id TEXT;
ALTER TABLE events ADD COLUMN span_id TEXT;
ALTER TABLE events ADD COLUMN parent_span_id TEXT;
ALTER TABLE events ADD COLUMN surface TEXT;
ALTER TABLE events ADD COLUMN context TEXT;
CREATE INDEX events_surface ON events (surface, ts DESC);
CREATE INDEX events_trace ON events (trace_id);

-- Events that failed schema validation at ingest. Never shown as events;
-- counted and listed so nothing is silently dropped. The raw record stays
-- in the blob store and the ledger.
CREATE TABLE quarantine (
    id          INTEGER PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    session_id  TEXT,
    event_id    TEXT,
    source      TEXT NOT NULL,
    raw_blob    TEXT,
    raw_origin  TEXT,
    raw_line    INTEGER,
    reason      TEXT NOT NULL,
    UNIQUE (event_id, reason)
) STRICT;
