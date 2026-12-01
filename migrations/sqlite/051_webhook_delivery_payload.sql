-- Webhook deliveries keep the event they carry.
--
-- A delivery row used to record only the event id, so a retry could not
-- resend the event -- it sent a bare ping that is not the documented
-- envelope, and the data in a failed first attempt never reached the
-- receiver. The row is now written before the first send with the event
-- JSON in payload, and every retry redelivers exactly that event.
--
-- Rows from before this column have no payload and cannot be redelivered.
--
-- Re-runnable: ALTER ADD COLUMN raises "duplicate column" on a second run,
-- which the migration runner swallows. No semicolons inside comments.

ALTER TABLE webhook_deliveries ADD COLUMN payload TEXT;
