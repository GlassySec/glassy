-- Retention (V1 B2c): how long an organization keeps sessions, in days.
-- NULL keeps everything.
ALTER TABLE orgs ADD COLUMN retention_days INTEGER CHECK (retention_days BETWEEN 1 AND 36500);
