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

Commits: author and committer `naifqarni <nalqarni0@gmail.com>`; no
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

## 5. Accounts [settled except recovery details]

* Username: ASCII `[a-z][a-z0-9._-]{1,30}[a-z0-9]` (`identity::check_username`).
* `AccountSecrets` = two 32-byte seeds (Ed25519, X-Wing). Never leaves a device unencrypted.
* `IdentityRecord` = `PublicIdentity {username, sign_pk, kem_pk, created_at}` + self-signature. Goes into the transparency log at sign-up. Safety number: `IdentityRecord::safety_number()` (60 digits).
* Sign-up: OPAQUE registration; client seals `AccountSecrets` twice:
  * password copy: key = `auth::bundle_key_from_export(export_key, username)`;
  * recovery copy: key from a 160-bit recovery code shown once (format **[draft]**: 32 Crockford base32 chars in 8 groups).
  The server stores both sealed bundles, the OPAQUE password file and the identity record.
* Sign-in: OPAQUE login. Server returns the password-sealed bundle; client opens it with the export key.
* Reload without retyping the password **[draft]**: on sign-in the server issues a per-session random `unlock_secret`; the client keeps the bundle key in `sessionStorage` sealed under it. Neither half alone opens anything.
* Recovery **[draft]**: client fetches the recovery-sealed bundle by username, opens it, proves possession by signing a server challenge with the account key, then sets a new password (new OPAQUE registration) and a new recovery code.
* Password change: re-register OPAQUE while signed in; re-seal the bundle. Keys don't change.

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
| `POST /signup/start` | none | OPAQUE `RegistrationRequest` + username → `RegistrationResponse` |
| `POST /signup/finish` | none | `RegistrationUpload`, `IdentityRecord`, both sealed bundles, personal space genesis entry → session |
| `POST /login/start` | none | username + `CredentialRequest` → `CredentialResponse` (server must answer for unknown usernames too: opaque-ke fake records) |
| `POST /login/finish` | none | `CredentialFinalization` → session cookie, sealed bundle, identity, unlock_secret |
| `POST /logout`, `GET /sessions`, `DELETE /sessions/{id}` | session | session management |
| `GET /session/unlock` | session | the session's `unlock_secret` |
| `POST /password/start`, `/password/finish` | session | re-register OPAQUE; new sealed bundle |
| `GET /recovery/{username}`, `POST /recovery/finish` | challenge | account recovery (draft) |
| `GET /identities/{username}` | session | `IdentityRecord` + its log index + inclusion proof |
| `GET /spaces` | session | spaces the account can access (server-side ACL) |
| `GET /spaces/{id}/entries?from=seq` | member | `SignedEntry`s with their log leaf index |
| `POST /spaces/{id}/entries` | member | append one entry; body includes the expected `seq`; `409` if not the head. Includes plaintext ACL change for membership ops (server can't read the body) |
| `PUT /spaces/{id}/blobs/{blob_id}` | writer | upload one encrypted chunk (≤ 4 MiB + overhead) |
| `GET /spaces/{id}/blobs/{blob_id}` | member | download one encrypted chunk |
| `DELETE /spaces/{id}/blobs/{blob_id}` | owner | delete a chunk (after Purge) |
| `GET /log/checkpoint` | none | latest witnessed checkpoint (C2SP signed note with cosignatures) |
| `GET /log/proof/inclusion?index=&size=` | session | inclusion proof |
| `GET /log/proof/consistency?old=&new=` | session | consistency proof |

The server's ACL (who may read/append a space) is defense in depth only;
devices never trust it.

## 8. Transparency log and witnesses [settled]

* One global RFC 9162 Merkle log per server (`core::merkle`). Leaves are
  postcard of `LogLeaf::Identity(IdentityRecord)` or
  `LogLeaf::Entry{space, seq, entry_hash}` **[settled names, see api.rs]**.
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
* It can refuse service, delay entries, or freeze a space at an older head
  (devices notice that only by staleness of the witnessed checkpoint).
* The web app is served by the server; a malicious server could serve
  malicious code. Mitigations planned: reproducible builds with published
  hashes, strict CSP, SRI. A desktop app would remove this gap.
* A removed member keeps whatever they already downloaded and the keys of
  earlier epochs.
* Losing the password and the recovery code means losing the account.

## 10. Proofs [settled scope; see docs/PROOFS.md once written]

Machine-checked with Verus: the space rules in `crates/policy` (only owners
change membership or keys; at least one owner always; a removed member is
not the remover, is gone, and the new key goes to exactly the remaining
members; viewers never write; epochs and sequence numbers only move forward).
Primitives: verified by Cryspen (libcrux), not by us. Merkle verification,
C2SP parsing, chunk framing: tested (with RFC vectors), proofs planned.
