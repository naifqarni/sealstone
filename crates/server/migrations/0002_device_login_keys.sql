-- REV-04: each device proves at sign-in that it holds its own login key.
-- NULL for devices approved before this; they prove themselves once with
-- their device key from the logged identity (POST /devices/claim).
ALTER TABLE devices ADD COLUMN login_pk BYTEA CHECK (length(login_pk) = 32);
ALTER TABLE device_requests ADD COLUMN login_pk BYTEA CHECK (length(login_pk) = 32);

-- One open device claim per session (a sealed nonce, ten minutes).
CREATE TABLE device_claims (
    session_id  UUID PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    device_id   BYTEA NOT NULL CHECK (length(device_id) = 16),
    nonce       BYTEA NOT NULL CHECK (length(nonce) = 32),
    expires_at  TIMESTAMPTZ NOT NULL
);

-- REV-11: /recovery/start answers every username the same way; the
-- challenge is kept here until /recovery/open proves the recovery code.
CREATE TABLE recovery_challenges (
    challenge   BYTEA PRIMARY KEY CHECK (length(challenge) = 32),
    username    TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX recovery_challenges_expires ON recovery_challenges (expires_at);
