-- Phase C (C4b): enforcement-gap detection. One row per tool call a
-- pre-execution hook saw (Claude Code `PreToolUse`). A transcript tool call
-- made while helmlock's hooks were installed, that ran, and has no row here
-- is an enforcement gap. Rebuildable from the spool lines in the ledger.
CREATE TABLE hooked_calls (
    session_id  TEXT NOT NULL,
    tool_use_id TEXT NOT NULL,
    PRIMARY KEY (session_id, tool_use_id)
) STRICT, WITHOUT ROWID;
