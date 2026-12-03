-- V1 A7: MCP server and tool inventory. Tool use comes from events; versions
-- and descriptions from sources that report them (OTLP, hooks). Descriptions
-- are hostile content: stored redacted and truncated, rendered as text.
CREATE TABLE mcp_servers (
    agent          TEXT NOT NULL,
    server         TEXT NOT NULL,
    version        TEXT,
    first_seen     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    first_event_id TEXT,
    PRIMARY KEY (agent, server)
) STRICT;

CREATE TABLE tools (
    agent            TEXT NOT NULL,
    server           TEXT NOT NULL DEFAULT '',   -- '' for built-in tools
    name             TEXT NOT NULL,
    uses             INTEGER NOT NULL DEFAULT 0,
    description      TEXT,                       -- redacted, truncated
    description_hash TEXT,                       -- sha256 of the normalized full text
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    changed_at       INTEGER,
    first_event_id   TEXT,
    PRIMARY KEY (agent, server, name)
) STRICT;

CREATE TABLE inventory_changes (
    id        INTEGER PRIMARY KEY,
    ts        INTEGER NOT NULL,
    agent     TEXT NOT NULL,
    server    TEXT NOT NULL,
    tool      TEXT,
    change    TEXT NOT NULL,                     -- server_version | tool_description
    old_value TEXT,                              -- redacted, truncated
    new_value TEXT,
    event_id  TEXT,
    UNIQUE (agent, server, tool, change, new_value)
) STRICT;
CREATE INDEX inventory_changes_event ON inventory_changes (event_id);

-- Backfill tool use from existing events.
INSERT INTO tools (agent, server, name, uses, first_seen, last_seen, first_event_id)
SELECT s.agent,
       CASE WHEN e.tool_name LIKE 'mcp\_\_%\_\_%' ESCAPE '\'
            THEN substr(e.tool_name, 6, instr(substr(e.tool_name, 6), '__') - 1) ELSE '' END,
       CASE WHEN e.tool_name LIKE 'mcp\_\_%\_\_%' ESCAPE '\'
            THEN substr(substr(e.tool_name, 6), instr(substr(e.tool_name, 6), '__') + 2) ELSE e.tool_name END,
       count(*), MIN(e.ts), MAX(e.ts), MIN(e.id)
FROM events e JOIN sessions s ON s.id = e.session_id
WHERE e.tool_name IS NOT NULL AND e.kind <> 'tool_result'
GROUP BY 1, 2, 3;
INSERT INTO mcp_servers (agent, server, first_seen, last_seen)
SELECT agent, server, MIN(first_seen), MAX(last_seen) FROM tools WHERE server <> '' GROUP BY 1, 2;
