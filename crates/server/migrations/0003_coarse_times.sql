-- Stored times are kept to the UTC day, or not kept, unless the server
-- needs them exact. A copy of the database then no longer shows when
-- people work: which hour a file was added, a space made, a device used.
--
-- Exact on purpose: expiry times (they end things), sessions (the idle
-- sign-out needs their last activity; they are short-lived and deleted),
-- pending requests (minutes), and audit_events (owned by sign-in history).
-- The exact time of a change is only inside the encrypted entry, for members.

CREATE FUNCTION sealstone_today() RETURNS timestamptz
    LANGUAGE sql STABLE AS $$ SELECT date_trunc('day', now(), 'UTC') $$;

ALTER TABLE accounts      ALTER COLUMN created_at   SET DEFAULT sealstone_today();
ALTER TABLE invites       ALTER COLUMN created_at   SET DEFAULT sealstone_today();
ALTER TABLE devices       ALTER COLUMN created_at   SET DEFAULT sealstone_today();
ALTER TABLE devices       ALTER COLUMN last_seen_at SET DEFAULT sealstone_today();
ALTER TABLE spaces        ALTER COLUMN created_at   SET DEFAULT sealstone_today();
ALTER TABLE space_members ALTER COLUMN added_at     SET DEFAULT sealstone_today();
ALTER TABLE blobs         ALTER COLUMN created_at   SET DEFAULT sealstone_today();

UPDATE accounts      SET created_at   = date_trunc('day', created_at, 'UTC');
UPDATE invites       SET created_at   = date_trunc('day', created_at, 'UTC'),
                         used_at      = date_trunc('day', used_at, 'UTC');
UPDATE devices       SET created_at   = date_trunc('day', created_at, 'UTC'),
                         last_seen_at = date_trunc('day', last_seen_at, 'UTC');
UPDATE spaces        SET created_at   = date_trunc('day', created_at, 'UTC');
UPDATE space_members SET added_at     = date_trunc('day', added_at, 'UTC');
UPDATE blobs         SET created_at   = date_trunc('day', created_at, 'UTC');

-- Nothing reads these. Entries are ordered by seq and the log by index.
ALTER TABLE entries          DROP COLUMN created_at;
ALTER TABLE tlog_checkpoints DROP COLUMN created_at;
ALTER TABLE tlog_witness_state DROP COLUMN updated_at;
