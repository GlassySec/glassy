-- Milestone 5: the ledger chains each distinct raw record once. `raw_blob`
-- (also inside the canonical record) is indexed so ingest can skip records
-- already chained.
ALTER TABLE ledger ADD COLUMN raw_blob TEXT;
CREATE INDEX ledger_raw_blob ON ledger (raw_blob);

-- Records ingested before the ledger existed aren't chained yet. Forgetting
-- the cursors makes the next import re-read every file. Events are
-- idempotent, and records not yet in the ledger get appended. (Files Claude
-- Code already deleted can't be backfilled.)
DELETE FROM ingest_cursors;
