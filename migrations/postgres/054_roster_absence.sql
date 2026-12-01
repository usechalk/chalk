-- Absence marking -- full snapshots mark records that left the roster
-- roster_record_sources records which feed (the sync run provider, such as
-- powerschool or csv-import) last wrote each roster record. A complete
-- bulk snapshot from one feed only marks the absent records that feed
-- wrote, or that no feed has claimed yet (rows written before this table
-- existed), so a CSV import of staff never deprovisions SIS students and
-- the other way round. Keyed by the collection (org, user, enrollment and
-- so on) and the sourcedId, with no foreign key -- a withheld record is
-- claimed without a row of its own.
-- sync_runs.warning carries what a completed run held back, such as a
-- collection the mass-deletion guard refused to mark.

CREATE TABLE IF NOT EXISTS roster_record_sources (
    collection TEXT NOT NULL,
    sourced_id TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (collection, sourced_id)
);

ALTER TABLE sync_runs ADD COLUMN IF NOT EXISTS warning TEXT;
