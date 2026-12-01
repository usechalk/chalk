-- Webhook deliveries keep the event they carry. See the SQLite copy -- the
-- row is written before the first send and retries redeliver its payload.

ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS payload TEXT;
