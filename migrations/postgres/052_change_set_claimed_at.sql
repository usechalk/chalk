-- When a commit claimed the change set. See the SQLite copy -- the
-- interrupted-commit window runs from the claim, not from planning.

ALTER TABLE change_sets ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
