-- Alerts and exports (V1 B6): where an organization's findings are sent.
-- URLs often embed tokens, so they are stored encrypted with the
-- organization's key; so is the webhook signing secret.
CREATE TABLE org_destinations (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('slack', 'webhook', 'otlp')),
    sealed_url    BYTEA NOT NULL,
    sealed_secret BYTEA,
    -- Alerts: the lowest severity sent (secret exposure and high-confidence
    -- injection always are). OTLP exports send every finding.
    min_severity  INTEGER NOT NULL DEFAULT 4,
    created_at    BIGINT NOT NULL
);
CREATE INDEX org_destinations_org ON org_destinations (org_id);
