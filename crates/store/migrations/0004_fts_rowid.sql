-- V0: remember which search-index row belongs to each event, so indexing
-- an event never scans the index (`event_id` is UNINDEXED in events_fts).
-- Filled by the search rebuild (FTS_VERSION 2) and by every index_event.
ALTER TABLE events ADD COLUMN fts_rowid INTEGER;
