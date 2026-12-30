# Sealstone design

Sealstone is an end-to-end encrypted web drive. The server stores and orders
data it cannot read; every device checks everything itself. This document is
the contract between the parts. **Owner of this document and of
`crates/core` + `crates/policy`: the core thread.** If two parts disagree
about an interface, the core thread decides; ask it rather than working
around it.

Status markers: **[settled]** = build against it now; **[draft]** = likely
to change, ask before depending on details; **[open]** = not decided.

## 1. Threat model in one paragraph [settled]

The server, its database, its storage and its operators are untrusted for
confidentiality and integrity. They may read, change, drop, reorder or replay
anything they hold, and show different users different data. Devices must
detect all of that except: refusing or delaying service, and learning
metadata listed in section 9. Witnesses are run by independent parties; the
design is safe as long as fewer than `quorum` of them collude with the
server. The web app's code is served by the same server (section 9 says what
that means).

## 2. Crate layout [settled]

| Path | Crate | Owner | What |
|---|---|---|---|
| `crates/policy` | `sealstone-policy` | core | Space rules (membership, roles, key epochs). Verus-verified. `no_std`, no deps but `vstd`. |
| `crates/core` | `sealstone-core` | core | Primitives, encodings, identities, OPAQUE suite, Merkle/C2SP, space logs, file chunk encryption, API types. Compiles to `wasm32-unknown-unknown`. |
| `crates/server` | `sealstone-server` | server thread | Axum + Postgres. Stores accounts, entries, blobs; runs the transparency log; asks witnesses to cosign. |
| `crates/witness` | `sealstone-witness` | witness thread | Standalone C2SP tlog-witness. |
| `crates/web` | `sealstone-web` | web thread | Leptos CSR app; all crypto via `sealstone-core` in WASM. |
| `tests/e2e` | – | testing thread | Headless-browser tests (Playwright), attack tests. |

Workspace: Rust 2024 edition, toolchain 1.100. Licence AGPL-3.0-only.
Product name lives only in `sealstone_core::PRODUCT_NAME`.

Commits: author and committer `naifqarni` (the account's commit email); no
Co-Authored-By or "generated" lines. Branch per thread, PR to `main`.

## 3. Primitives [settled]

All from Cryspen **libcrux** (formally verified), wrapped in
`sealstone_core::crypto`. Never call libcrux directly from other crates.

| Use | Algorithm | Function |
|---|---|---|
| Signatures | Ed25519 | `SigningKey::sign(label, msg)`, `crypto::verify` (labelled, domain-separated) |
| Wrapping keys to a person | X-Wing (X25519 + ML-KEM-768), then HKDF, then XChaCha20-Poly1305 | `kem_seal(pk, pt, context)`, `kem_open` |
| Symmetric encryption | XChaCha20-Poly1305, random 24-byte nonce, `nonce‖ct‖tag` | `seal(key, pt, aad)`, `open` |
| Hash / KDF | SHA-256 / HKDF-SHA-256 | `sha256`, `sha256_parts`, `hkdf`, `SecretKey::derive` |
| Password sign-in | OPAQUE (RFC 9807), ristretto255, TripleDH-SHA512, Argon2id 64 MiB/t=3/p=1 | `auth::Suite` (opaque-ke 4.0.1) |

Every signature and KDF use carries a `sealstone/v1/...` label.

## 4. Encodings [settled]

* Everything hashed, signed or sent between client and server is
  **postcard** via `fixed::encode` / `fixed::decode`. `decode` rejects
  trailing bytes and non-canonical encodings.
* HTTP bodies for structured data: `application/octet-stream`, postcard of
  the types in `sealstone_core::api` (section 7). Blobs: raw bytes.
  Witness traffic: C2SP text formats.
* Byte arrays use `#[serde(with = "fixed")]` (fixed size) or
  `fixed::vec` (variable).

## 5. Accounts and devices [settled]

* Username: ASCII `[a-z][a-z0-9._-]{1,30}[a-z0-9]` (`identity::check_username`).
* `AccountSecrets` = two 32-byte seeds (Ed25519, X-Wing). Never leaves a device unencrypted.
* `IdentityRecord` = `PublicIdentity {username, sign_pk, kem_pk, created_at}` + self-signature. Goes into the transparency log at sign-up. Safety number: `IdentityRecord::safety_number()` (60 digits).
* **The password alone never protects the keys** (review finding SEAL-05).
  The server can run OPAQUE's OPRF itself, so it could guess passwords
  offline against anything sealed under the export key. So:
  * `password_key = HKDF(AccountSecrets, "sealstone/v1/password-key")`. The
    server keeps it only as `password_wrap` = seal under the OPAQUE export
    key, and hands it out only after a successful, rate-limited sign-in.
  * Each device has a `DeviceState {username, device_id, secret}` with a
    256-bit secret that never leaves it (web: IndexedDB, wrapped by a
    non-extractable WebCrypto key). Its copy of the secrets is sealed under
    `HKDF(device_secret ‖ password_key, username, device_id)`.
  * So the server alone lacks the device secret, and a copied browser
    profile alone lacks the password key: a thief still needs an online
    sign-in.
  * Recovery copy: key from a 160-bit recovery code shown once (32
    Crockford base32 characters in 8 groups). Sign-up asks the person to
    type one group back (`RecoveryCode::confirm_group`), because losing
    every device and the code loses the account.
* Sign-up: OPAQUE registration, identity, `password_wrap`, recovery bundle
  and this browser's device bundle in one request.
* Sign-in: OPAQUE login with the device id, if the browser has one. The
  server returns `password_wrap` and that device's bundle. A browser with
  no device (or a removed one) gets a session that can only ask for
  approval (`client::Login::NeedsApproval`).
* New device: it makes a one-time X-Wing key and posts a request. It shows
  `approval_code = H(username, request_id, device_id, kem_pk, name)[..16]`
  as 26 characters and a QR code. A signed-in device lists requests,
  recomputes the code from what the server shows, and approves only if the
  typed or scanned code matches (so the server can't swap the key or the
  name). The secrets go `kem_seal`ed to the new device, which registers
  its bundle with a signature by the account key. Requests last 10
  minutes, work once, and at most 5 are pending. The screen says: "Only
  enter a code shown on a device you are holding right now."
* Reload: the tab keeps `password_key` under a session-only,
  non-extractable key (`Session::reload_key`); with the device state and
  the session cookie it reopens the account (`Session::resume`).
* Password change: re-register OPAQUE (signed by the account key after
  re-entering the password), re-wrap the same `password_key`. Every device
  keeps working.
* Recovery: opens the recovery copy, sets a new password and a new code,
  and registers this browser as a device. Other devices keep working.
* Removing a device deletes its bundle and signs it out. **Limit:** a
  device stolen while unlocked keeps the keys it already has until account
  key rotation exists (not built). The device list is not logged yet
  (planned: signed, logged like identities).

## 6. Spaces: signed, encrypted logs [settled shape; op list draft]

A *space* is a shared folder tree (each account also has a personal space,
"My files"). Its whole state is a hash-chained log of signed entries.

```text
SignedEntry { header: EntryHeader, sig: [u8;64] }   // sig by header.author, label "sealstone/v1/entry"
EntryHeader {
  version: u8 = 1, space: [u8;32] (random, chosen by creator), seq: u64,
  prev: [u8;32] (entry_hash of seq-1; zeros for seq 0),
  author: [u8;32] (Ed25519 public key), epoch: u64 (key epoch of body),
  wraps: Vec<Vec<u8>>  (keyring sealed to each recipient, kem_seal),
  body: Vec<u8>        (seal(epoch body key, postcard(Op), aad)),
}
entry_hash = sha256_parts("sealstone/v1/entry", [postcard(SignedEntry)])
```

The server sees the header fields in clear (space id, seq, prev, author key,
epoch, number and size of wraps, body size) and nothing else.

Ops (inside `body`) **[draft]**: `Create{name, owner}`, `AddMember{member: IdentityRecord, role, log_index}`,
`SetRole{member, role}`, `RemoveMember{member, recipients}`, `Rekey{recipients}`,
`Rename{name}`, `Content(ContentOp)` where ContentOp is `NewFolder`, `PutFile`
(new file or new version), `Rename`, `Move`, `Trash`, `Restore`, `Purge`.

Keys: each space has epoch keys `k0, k1, ...`. A wrap carries the whole
keyring up to the entry's epoch. Removing a member always starts a new epoch
wrapped to exactly the remaining members (proven, section 8).

Devices replay the log through `sealstone_policy::{genesis, apply}`. An entry
that breaks the rules, fails its signature, or fails to decrypt with a key the
device has is **skipped** deterministically (and shown as a problem); a gap or
broken hash chain stops the space ("history was tampered with").

## 7. Server API [draft: shapes settle with the server thread]

Base path `/api/v1`. **The Rust types are now in `crates/core/src/api.rs`
[settled names; fields may still grow]; where this table and api.rs differ,
api.rs wins.** All state-changing requests need header
`X-Sealstone: 1` (CSRF; forces a CORS preflight) and the session cookie
`__Host-sealstone` (HttpOnly, Secure, SameSite=Strict, Path=/). Request and
response bodies are postcard of `sealstone_core::api::*` types (being added
to `crates/core/src/api.rs` now; until it lands, treat this table as the
plan).

| Method, path | Auth | Purpose |
|---|---|---|
| `POST /signup/start`, `/signup/finish` | none | OPAQUE registration; identity, `password_wrap`, recovery bundle, device, personal space genesis → session |
| `POST /login/start`, `/login/finish` | none | OPAQUE login (+ device id) → session cookie, `SessionInfo` (server answers for unknown usernames too) |
| `GET /session`, `POST /logout`, `GET /sessions`, `DELETE /sessions/{id}` | session | session management |
| `POST /reauth/start`, `/reauth/finish` | session | re-check the password → single-use challenge |
| `POST /password/start`, `/password/finish` | session + challenge + account signature | re-register OPAQUE; new `password_wrap` |
| `POST /recovery/start`, `/recovery/register-start`, `/recovery/register-finish` | challenge + account signature | account recovery; registers a device |
| `POST /devices/request`, `GET /devices/requests/{id}` | session | new device asks and polls |
| `GET /devices/requests`, `POST /devices/requests/{id}/approve` | session on an approved device | approve a new device |
| `POST /devices/register` | session whose request was approved + account signature | store the new device's bundle |
| `GET /devices`, `DELETE /devices/{id}` | session | device list, removal |
| `GET /identities/{username}` | session | `IdentityRecord` + its log index |
| `GET /spaces` | session | spaces the account can access (server-side ACL) |
| `GET /spaces/{id}/entries?from=seq` | member | `SignedEntry`s with their log leaf index |
| `POST /spaces/{id}/entries` | member | append one entry, answered only once a witnessed checkpoint covers it; `409` if not the head. Includes plaintext ACL change for membership ops |
| `PUT`, `GET`, `DELETE /spaces/{id}/blobs/{blob_id}` | writer, member, owner | encrypted chunks (≤ 4 MiB + overhead) |
| `GET /log/checkpoint` | none | latest witnessed checkpoint (C2SP signed note with cosignatures) |
| `POST /log/inclusion`, `GET /log/consistency?old=&new=` | session | proofs |
| `GET /log/leaf?index=`, `GET /log/leaves?start=&end=` | session (leaves: public for auditors) | raw leaves |
| `POST /map/proofs` | session | map proofs at a checkpoint size; `409 stale_map` if the server no longer keeps that size |

The server's ACL (who may read/append a space) is defense in depth only;
devices never trust it.

## 8. Transparency log and witnesses [settled]

* One global RFC 9162 Merkle log per server (`core::merkle`). Leaves are
  postcard of `LogLeaf::Identity(IdentityRecord)`,
  `LogLeaf::Entry{space, seq, entry_hash, epoch}` or
  `LogLeaf::MapRoot{root, covers}` (see api.rs).
* **Verifiable map** (`core::map`, review finding SEAL-01): a sparse Merkle
  tree keyed by username (→ the first identity record for it) and by space
  (→ next seq, head hash, last epoch). It is a pure function of the log:
  the first identity per username wins, and a space's entries must arrive
  in order with no gaps. Every published checkpoint's last leaf is a
  `MapRoot` of everything before it; devices check its inclusion at
  `size - 1`, then check map proofs: a looked-up identity must be the
  map's one, and a space's newest entry must be exactly where the device's
  view ends. That is what proves absence: a server can't hide a removal or
  show a second key for a username. Auditing witnesses replay the log with
  `map::Auditor` and refuse to cosign a checkpoint that breaks a rule or
  doesn't end on a correct `MapRoot`.
  The trust policy names the auditing witnesses (`TrustPolicy::with_auditors`)
  and requires `audit_quorum` of them on every checkpoint; production builds
  must require at least one (SEAL-29). On top of that, every `sync_all`
  checks the map still holds the account's own identity, so a server that
  shows others a second key for someone is seen by that person's devices.
* **Only confirmed entries are used** (SEAL-17): devices apply only entries
  under a witnessed checkpoint. An entry the server never logs (a private
  fork) is never shown or built on, and the writer is told the change was
  not confirmed.
* **Memory between visits** (SEAL-18): `Session::export_trust` /
  `import_trust` carry the last checkpoint, pinned contacts and space heads
  across sign-ins on one device; the next sign-in must be consistent with
  them.
* Checkpoints: C2SP `tlog-checkpoint` text, signed as a C2SP signed note by
  the log key (`note::sign_checkpoint`). Origin is configured per deployment,
  e.g. `drive.example.com/sealstone-log`.
* Witnesses: C2SP `tlog-witness` `POST /add-checkpoint` with
  `note::AddCheckpoint` bodies; they answer with `cosignature/v1` lines
  (`note::cosign`). Any C2SP-compatible witness should work.
* Devices accept a checkpoint only via `note::TrustPolicy::verify`: log
  signature plus `quorum` distinct witness cosignatures. The trust policy
  (log key, witness keys, quorum) is compiled into the web app, not fetched
  from the server. Devices keep their last checkpoint and require a
  consistency proof to the next one, and an inclusion proof for every
  entry and identity they use.

## 8a. When rights are checked [settled]

Each space has one total order (seq, hash-chained through `prev`). An
entry's author must hold the needed role in the state after entries
`0..seq-1`, as computed by `sealstone_policy::apply`. There are no parents
or DAGs. An entry that fails is skipped by every device the same way (its
seq is consumed, nothing else changes). Entries a device can't decrypt
because it lacks the epoch key stop that device's view of the space at that
point (it was removed, or was given a bad key).

Every entry header carries `key_commit = H(space, epoch, key)`. A device
uses an epoch key only if it matches, so an owner can't give two members
different keys that decrypt one ciphertext to two different things
(XChaCha20-Poly1305 does not commit to its key).

## 8b. Where trust comes from [settled]

* Log key, witness keys and quorum: compiled into the web bundle at build
  time from the deployment config. Never fetched at runtime.
* OPAQUE server identity: the log origin string (`auth::identifiers`).
* The web bundle itself: served by the server (section 9).

## 9. Known limits [settled; to be repeated in the README]

* The server learns: account names, who belongs to which space (ACL), entry
  times and sizes, blob counts and sizes, IP addresses.
* It can refuse service or delay entries. It can't freeze a space at an
  older head without also freezing the witnessed log, which devices notice
  through the checkpoint's age (`max_age_secs`).
* It can hide a whole space from someone's space list (the map indexes
  spaces by id, not by member).
* The web app is served by the server; a malicious server could serve
  malicious code. Mitigations planned: reproducible builds with published
  hashes, strict CSP, SRI. A desktop app would remove this gap.
* A removed member keeps whatever they already downloaded and the keys of
  earlier epochs.
* Losing every device and the recovery code means losing the account. A
  forgotten password needs the recovery code (every sign-in needs the
  password).
* A device stolen while unlocked keeps the account keys until key rotation
  exists.

## 10. Proofs [settled scope; see docs/PROOFS.md once written]

Machine-checked with Verus: the space rules in `crates/policy` (only owners
change membership or keys; at least one owner always; a removed member is
not the remover, is gone, and the new key goes to exactly the remaining
members; viewers never write; epochs and sequence numbers only move forward).
Primitives: verified by Cryspen (libcrux), not by us. Merkle verification,
C2SP parsing, chunk framing: tested (with RFC vectors), proofs planned.
