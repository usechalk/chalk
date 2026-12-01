-- TOTP replay protection for console 2FA (RFC 6238 section 5.2)
-- The verifier must not accept a one-time password a second time once it
-- has been accepted. A code stays valid for three 30-second steps of clock
-- skew, so without this a code read over a shoulder or out of a proxy log
-- could be replayed with the password for about a minute and a half.
-- totp_last_step is the time step of the last code accepted for this
-- account -- an accepted code must belong to a strictly later step,
-- claimed with one conditional UPDATE so two concurrent submissions of the
-- same code cannot both pass. NULL means no code accepted yet.

ALTER TABLE console_users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT;
