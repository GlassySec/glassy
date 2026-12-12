-- The glassbox.* settings below are storage identifiers from before the rename
-- to helmlock: existing schemas use them. Never rename (docs/RENAMING.md).
-- Who can see what, enforced by Postgres (V1 B2, DECISIONS #104 decision 3).
-- Run inside an org's schema after 0001_org.sql.
--
-- Team-mode readers connect, then `SET ROLE` to the org's own role (which can
-- read only this schema and has no BYPASSRLS) and set:
--   glassbox.see_all  'on' for owners and admins, otherwise 'off'
--   glassbox.viewer   the reader's user id (sessions.user_id is set by sync)
--   glassbox.repos    newline-separated git repos of the reader's projects
-- A missing setting reads as NULL, so the default is to see nothing.
-- The server's own role owns the tables, so ingest and maintenance are
-- unaffected (policies don't apply to the owner).

ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON sessions FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
    OR git_repo = ANY (string_to_array(current_setting('glassbox.repos', true), E'\n'))
);

-- Everything that belongs to a session follows the session's visibility
-- (the subquery on sessions is itself filtered by the policy above).
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON events FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR session_id IN (SELECT id FROM sessions)
);

ALTER TABLE risk_tags ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON risk_tags FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR event_id IN (SELECT id FROM events)
);

ALTER TABLE file_touches ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON file_touches FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR session_id IN (SELECT id FROM sessions)
);

ALTER TABLE message_usage ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON message_usage FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR session_id IN (SELECT id FROM sessions)
);

ALTER TABLE secret_sightings ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON secret_sightings FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR session_id IN (SELECT id FROM sessions)
);

ALTER TABLE quarantine ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON quarantine FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR session_id IN (SELECT id FROM sessions)
);

-- Org-wide tables stay readable by every member: the tool and MCP
-- inventory (names, versions, description hashes), first-seen entities,
-- the ledger and checkpoints (verification needs the whole chain; the API
-- exposes only the verdict), and blobs (addressed by hashes that only
-- visible events reveal).

-- Device chains: owners and admins see every device's; members their own.
ALTER TABLE device_ledger ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON device_ledger FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
);
ALTER TABLE device_chain_problems ENABLE ROW LEVEL SECURITY;
CREATE POLICY visibility ON device_chain_problems FOR SELECT USING (
    current_setting('glassbox.see_all', true) = 'on'
    OR user_id = current_setting('glassbox.viewer', true)
);
