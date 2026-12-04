-- Encryption at rest (V1 B2b): each organization's data key, wrapped by the
-- server's master key (which is never stored in the database). Deleting the
-- row makes that organization's encrypted content unreadable.
CREATE TABLE org_keys (
    org_id      TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    wrapped_key BYTEA NOT NULL,
    created_at  BIGINT NOT NULL
);
