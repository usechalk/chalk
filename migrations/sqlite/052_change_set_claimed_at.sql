-- When a commit claimed the change set.
--
-- A `committing` set past the liveness window is shown as interrupted. That
-- window was measured from created_at, which is when the set was PLANNED --
-- so a set an operator reviewed for half an hour and then committed was
-- reported as interrupted the moment its commit began, while the worker was
-- still applying it. claim_for_commit now stamps claimed_at, and the window
-- runs from there. Sets claimed before this column fall back to created_at.
--
-- Re-runnable: ALTER ADD COLUMN raises "duplicate column" on a second run,
-- which the migration runner swallows. No semicolons inside comments.

ALTER TABLE change_sets ADD COLUMN claimed_at TEXT;
