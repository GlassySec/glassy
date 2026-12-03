-- V1 A2: control references (e.g. ["SOC2:CC8.1","OWASP-ASI:ASI02"]) on each
-- finding, copied from the rule. The built-in rules changed with this
-- migration, so every event is re-tagged on the first open (rules
-- fingerprint), filling this column.
ALTER TABLE risk_tags ADD COLUMN controls TEXT NOT NULL DEFAULT '[]';
