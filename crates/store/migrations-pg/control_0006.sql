-- Phase C (C8a): signed team policy and exemptions.
-- Each organization's policy key: an Ed25519 seed sealed with the
-- organization's data key; laptops pin the public key at login.
CREATE TABLE org_policy_keys (
    org_id      TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    sealed_seed BYTEA NOT NULL,
    public_key  TEXT NOT NULL,
    created_at  BIGINT NOT NULL
);
-- Every published version, signed (the JSON laptops verify).
CREATE TABLE org_policies (
    org_id     TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    version    BIGINT NOT NULL,
    document   TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    created_by TEXT,
    PRIMARY KEY (org_id, version)
);
-- Developers ask; admins grant (a new signed version) or deny.
CREATE TABLE exemption_requests (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL,
    rule       TEXT NOT NULL,
    project    TEXT,
    until      BIGINT NOT NULL,
    reason     TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('pending', 'granted', 'denied')),
    created_at BIGINT NOT NULL,
    decided_at BIGINT
);
CREATE INDEX exemption_requests_org ON exemption_requests (org_id, status);
