-- Google sync records a per-user conflict instead of stopping the run
-- A create whose address is already held in Google Workspace by an account
-- Chalk may not adopt (another roster user's account, an unmarked account
-- with adopt_existing = "marker", a group or an alias) is stored with
-- sync_status 'conflict'. status_reason says why, in words an operator can
-- act on. NULL for every other status.

ALTER TABLE google_sync_state ADD COLUMN IF NOT EXISTS status_reason TEXT;
