-- Sealstone server schema, version 1.
--
-- The server stores and orders data it cannot read. Nothing in this schema is
-- a key that decrypts a file, a file name or a folder. Columns holding client
-- ciphertext are named *_sealed or are opaque entry/leaf bytes.

CREATE TABLE accounts (
    id               BIGSERIAL PRIMARY KEY,
    username         TEXT NOT NULL UNIQUE,
    -- Ed25519 public key from the identity record; authors of entries must match it.
    sign_pk          BYTEA NOT NULL UNIQUE CHECK (length(sign_pk) = 32),
    -- postcard(IdentityRecord), as logged.
    identity_record  BYTEA NOT NULL,
    identity_log_index BIGINT NOT NULL,
    -- OPAQUE password file (ServerRegistration). Cannot be used offline to test guesses.
    opaque_file      BYTEA NOT NULL,
    -- The password key wrapped under the OPAQUE export key (opens nothing alone:
    -- each device bundle needs it and that device's own secret).
    password_wrap_sealed   BYTEA NOT NULL,
    -- AccountSecrets sealed under the recovery code.
    recovery_bundle_sealed BYTEA NOT NULL,
    storage_used     BIGINT NOT NULL DEFAULT 0 CHECK (storage_used >= 0),
    storage_quota    BIGINT NOT NULL CHECK (storage_quota >= 0),
    disabled         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Every logged version of every account's identity (the current one is
-- also in accounts.identity_record). Version 0 is made at sign-up; each
-- later one passed identity::check_successor before it was logged.
CREATE TABLE identity_versions (
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    version     BIGINT NOT NULL CHECK (version >= 0),
    record      BYTEA NOT NULL,
    log_index   BIGINT NOT NULL UNIQUE,
    PRIMARY KEY (account_id, version)
);

CREATE TABLE invites (
    code_hash   BYTEA PRIMARY KEY CHECK (length(code_hash) = 32),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_by     BIGINT REFERENCES accounts(id) ON DELETE SET NULL,
    used_at     TIMESTAMPTZ,
    note        TEXT NOT NULL DEFAULT ''
);

-- In-flight OPAQUE logins (between login/start and login/finish). Single use, short-lived.
CREATE TABLE login_attempts (
    id          BYTEA PRIMARY KEY CHECK (length(id) = 16),
    username    TEXT NOT NULL,
    -- NULL when the username is unknown (the server still answers, with a fake record).
    account_id  BIGINT REFERENCES accounts(id) ON DELETE CASCADE,
    state       BYTEA NOT NULL,
    -- 'reauth': a signed-in user re-entering the password (before a password change).
    purpose     TEXT NOT NULL CHECK (purpose IN ('login', 'reauth')),
    session_id  UUID,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX login_attempts_expires ON login_attempts (expires_at);

-- Single-use challenges for password change and recovery; the account key
-- must sign each step (sealstone_core::api::account_proof).
CREATE TABLE pending_registrations (
    challenge   BYTEA PRIMARY KEY CHECK (length(challenge) = 32),
    purpose     TEXT NOT NULL CHECK (purpose IN ('password', 'recovery')),
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- Set when the matching session must be the one finishing (password change).
    session_id  UUID,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX pending_registrations_account ON pending_registrations (account_id);

-- Approved devices: each holds AccountSecrets sealed under its own device
-- secret and the password key (DESIGN, SEAL-05).
CREATE TABLE devices (
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id   BYTEA NOT NULL CHECK (length(device_id) = 16),
    name        TEXT NOT NULL,
    bundle_sealed BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, device_id)
);

CREATE TABLE sessions (
    id            UUID PRIMARY KEY,
    -- SHA-256 of the cookie token; the token itself is never stored.
    token_hash    BYTEA NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    account_id    BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- The approved device this session runs on; NULL until approved.
    -- Removing the device signs its sessions out.
    device_id     BYTEA CHECK (length(device_id) = 16),
    FOREIGN KEY (account_id, device_id) REFERENCES devices(account_id, device_id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    user_agent    TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_account ON sessions (account_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

-- A signed-in browser asking the account's devices for the keys.
CREATE TABLE device_requests (
    id          BYTEA PRIMARY KEY CHECK (length(id) = 16),
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- Only this session may poll; it ending ends the request.
    session_id  UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    device_id   BYTEA NOT NULL CHECK (length(device_id) = 16),
    name        TEXT NOT NULL,
    kem_pk      BYTEA NOT NULL,
    -- Set once a device logged the identity version that adds this device
    -- and bound the requesting session to it.
    approved    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX device_requests_account ON device_requests (account_id);

CREATE TABLE spaces (
    id            BYTEA PRIMARY KEY CHECK (length(id) = 32),
    -- Account whose quota pays for the space's blobs (its creator).
    billing_account BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    personal      BOOLEAN NOT NULL DEFAULT FALSE,
    -- Next sequence number and the hash of the last entry (zeros when empty).
    next_seq      BIGINT NOT NULL DEFAULT 0 CHECK (next_seq >= 0),
    head_hash     BYTEA NOT NULL CHECK (length(head_hash) = 32),
    entry_bytes   BIGINT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX spaces_one_personal ON spaces (billing_account) WHERE personal;

-- Server-side access list. Defense in depth only: devices never trust it.
CREATE TABLE space_members (
    space_id    BYTEA NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, account_id)
);
CREATE INDEX space_members_account ON space_members (account_id);

CREATE TABLE entries (
    space_id    BYTEA NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    seq         BIGINT NOT NULL CHECK (seq >= 0),
    entry       BYTEA NOT NULL,           -- postcard(SignedEntry), exactly as signed
    entry_hash  BYTEA NOT NULL CHECK (length(entry_hash) = 32),
    log_index   BIGINT NOT NULL UNIQUE,
    author      BIGINT NOT NULL REFERENCES accounts(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq)
);

CREATE TABLE blobs (
    space_id    BYTEA NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    blob_id     BYTEA NOT NULL CHECK (length(blob_id) = 32),   -- SHA-256 of the ciphertext
    size        BIGINT NOT NULL CHECK (size >= 0),
    uploader    BIGINT NOT NULL REFERENCES accounts(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, blob_id)
);

-- Global transparency log (RFC 9162 tree, C2SP checkpoints). One row.
CREATE TABLE tlog_head (
    id          SMALLINT PRIMARY KEY CHECK (id = 1),
    size        BIGINT NOT NULL CHECK (size >= 0),
    root        BYTEA NOT NULL CHECK (length(root) = 32)
);
-- sha256 of the empty string: RFC 9162 root of an empty tree.
INSERT INTO tlog_head (id, size, root)
VALUES (1, 0, decode('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'hex'));

CREATE TABLE tlog_leaves (
    idx         BIGINT PRIMARY KEY CHECK (idx >= 0),
    leaf        BYTEA NOT NULL                     -- postcard(LogLeaf)
);

-- Complete subtree hashes: node (level, idx) covers leaves [idx*2^level, (idx+1)*2^level).
-- Immutable once written. Level 0 is the leaf hash.
CREATE TABLE tlog_nodes (
    level       SMALLINT NOT NULL CHECK (level >= 0 AND level < 64),
    idx         BIGINT NOT NULL CHECK (idx >= 0),
    hash        BYTEA NOT NULL CHECK (length(hash) = 32),
    PRIMARY KEY (level, idx)
);

-- Checkpoints signed by this server's log key, with witness cosignatures merged in.
CREATE TABLE tlog_checkpoints (
    size        BIGINT PRIMARY KEY,
    root        BYTEA NOT NULL CHECK (length(root) = 32),
    note        TEXT NOT NULL,                     -- signed note, cosignature lines included
    cosigners   INT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tlog_witness_state (
    witness     TEXT PRIMARY KEY,
    size        BIGINT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only security events (sign-ins, failures, membership changes). No content.
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    account_id  BIGINT REFERENCES accounts(id) ON DELETE SET NULL,
    kind        TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_events_account ON audit_events (account_id, at);
