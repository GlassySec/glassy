-- Token usage per model API message. Claude Code repeats a message's usage on
-- every transcript line of that message, so usage is stored once per
-- (session, message) and session totals are recomputed as sums. Re-importing
-- is therefore idempotent.
CREATE TABLE message_usage (
    session_id            TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    message_id            TEXT NOT NULL,
    input_tokens          INTEGER NOT NULL,
    output_tokens         INTEGER NOT NULL,
    cache_read_tokens     INTEGER NOT NULL,
    cache_creation_tokens INTEGER NOT NULL,
    PRIMARY KEY (session_id, message_id)
) STRICT;
