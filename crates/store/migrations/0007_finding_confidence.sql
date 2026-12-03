-- V1 A5: confidence (low | medium | high) of heuristic findings such as
-- prompt-injection detection. NULL for pattern rules. The built-in rules
-- changed with this migration, so events are re-tagged on first open.
ALTER TABLE risk_tags ADD COLUMN confidence TEXT;
