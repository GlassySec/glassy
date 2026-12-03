-- V1 A6: secret exposure tracking. One row per (secret, event, direction),
-- identified by a keyed fingerprint (HMAC-SHA256 with a per-install key in
-- `meta`, truncated to 128 bits). Secret VALUES are never stored.
CREATE TABLE secret_sightings (
    fingerprint TEXT NOT NULL,
    kind        TEXT NOT NULL,
    event_id    TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    session_id  TEXT NOT NULL,
    direction   TEXT NOT NULL CHECK (direction IN ('seen', 'sent')),
    channel     TEXT,
    ts          INTEGER NOT NULL,
    PRIMARY KEY (fingerprint, event_id, direction)
) STRICT;
CREATE INDEX secret_sightings_event ON secret_sightings (event_id, direction);
CREATE INDEX secret_sightings_fp ON secret_sightings (fingerprint, direction, ts);
