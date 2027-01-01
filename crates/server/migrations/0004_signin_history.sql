-- Sign-in history, sealed to each account's own key (core::history).
--
-- Only the account's devices can open `sealed`. What the row itself shows
-- is kept to what the server needs to page and prune: the account, the
-- UTC day and which account key it was sealed to.
CREATE TABLE signin_history (
    id          BIGSERIAL PRIMARY KEY,
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    day         DATE NOT NULL,
    key_id      BYTEA NOT NULL CHECK (length(key_id) = 8),
    sealed      BYTEA NOT NULL
);
CREATE INDEX signin_history_account ON signin_history (account_id, id DESC);
CREATE INDEX signin_history_day ON signin_history (day);

-- A sign-in that never finishes is, with OPAQUE, usually a wrong password
-- (the device finds it and stops). Its address and browser are kept with
-- the attempt (two minutes) so the sweep can record it when it expires.
ALTER TABLE login_attempts ADD COLUMN ip TEXT NOT NULL DEFAULT '';
ALTER TABLE login_attempts ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
-- A finish that failed is put back as a failed attempt, expiring at once,
-- so the request does the same work whether the username exists or not;
-- the sweep records it.
ALTER TABLE login_attempts ADD COLUMN failed BOOLEAN NOT NULL DEFAULT FALSE;

-- Failed tries past the daily number listed one by one wait here (readable,
-- normally an hour, at most 8 days) until the sweep seals them into one
-- summary record.
ALTER TABLE audit_events ADD COLUMN pending BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX audit_events_pending ON audit_events (account_id) WHERE pending;
CREATE INDEX audit_events_at ON audit_events (at);

-- The sealed history holds each session's address now.
ALTER TABLE sessions DROP COLUMN ip;
