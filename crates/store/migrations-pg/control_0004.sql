-- Device login (V1 B3, RFC 8628 device authorization grant). A laptop asks
-- for a code, a signed-in user approves it in the browser, and the laptop
-- receives a device token scoped to that user and organization. Only
-- SHA-256 hashes of device codes and tokens are stored.
CREATE TABLE device_codes (
    device_code_hash TEXT PRIMARY KEY,
    user_code        TEXT NOT NULL UNIQUE,
    device_name      TEXT NOT NULL,
    created_at       BIGINT NOT NULL,
    expires_at       BIGINT NOT NULL,
    -- Set on approval.
    user_id          TEXT REFERENCES users (id) ON DELETE CASCADE,
    org_id           TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    denied           BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE devices (
    id           TEXT PRIMARY KEY,
    token_hash   TEXT NOT NULL UNIQUE,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    org_id       TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    last_seen_at BIGINT,
    revoked_at   BIGINT
);
CREATE INDEX devices_user ON devices (user_id);
