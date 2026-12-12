-- Phase C (C8b): team approvals. A laptop's `helmlock up` forwards an
-- approval request a rule sent to the team; an owner or admin (someone
-- other than the requester) answers it, and the server signs the answer
-- with the organization's policy key.
CREATE TABLE team_approvals (
    org_id      TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    id          TEXT NOT NULL,
    device_id   TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    agent       TEXT NOT NULL,
    session     TEXT NOT NULL,
    project     TEXT,
    kind        TEXT NOT NULL,
    tool        TEXT,
    summary     TEXT NOT NULL,
    why         TEXT NOT NULL,
    rules       TEXT NOT NULL,
    action_key  TEXT NOT NULL,
    created_at  BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied')),
    answer      TEXT,
    approver_id TEXT,
    answered_at BIGINT,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX team_approvals_pending ON team_approvals (org_id, status, created_at DESC);
