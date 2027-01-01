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
metadata listed in section 9. Witnesses are run by independent parties. Two
different histories each need `quorum` (q) cosignatures out of n
witnesses, so they share at least 2q - n of them: the design stops a split
view as long as fewer than 2q - n witnesses collude with the server
(`TrustPolicy::colluders_tolerated` gives 2q - n - 1, and at most
audit_quorum - 1: plain witnesses don't check the map, so a lying map needs
only audit_quorum colluding auditors, with no fork). Policies with q at or
below n/2 are refused, since honest witnesses alone could cosign both. With
one witness, or 2 of 3, a single colluding witness is enough (formal
analysis F1, SEAL-51). Writes need a checkpoint witnessed in the last
`WRITE_MAX_AGE_SECS` (90 s), so a server can hide a removal or a key change
from a writer for at most that long; reads accept `max_age` (SEAL-50). The web app's code is served by the same server (section 9 says what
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
* `IdentityRecord` = `PublicIdentity {username, version, prev, sign_pk, kem_pk, recovery_sign_pk, recovery_kem_pk, devices, created_at}` + self-signature by `sign_pk` + `authority`. Every version goes into the transparency log, and the verifiable map holds the current one. Safety number: `IdentityRecord::safety_number()` (60 digits, over the account keys only).
* **Versions** (`identity::check_successor`, applied by the map, replayed by auditing witnesses, and checked again by devices):
  * v0 has `authority = Genesis`, `prev = 0`. Every later version has `version + 1`, `prev = hash(previous record)`.
  * `Authority::Account(sig)`: signed by the previous version's account key. May change the account keys and the device list, never the recovery keys: otherwise anyone holding a device for a moment could kill the owner's code and keep the account (SEAL-41). Other sessions follow a device-only change silently (`Session::new_devices` lists what was added) when their keys are unchanged and their device is still listed; otherwise they get `AccountChanged`.
  * `Authority::Recovery(sig)`: signed by the previous version's recovery key (derived from the recovery code). May change anything, and must set new recovery keys (the old code has been typed into a browser).
  * Removing a device requires new account keys (the device held the old ones).
  * `devices`: 1 to 32 `DeviceKey {device_id, kem_pk}`; the device list is logged, so a device the account didn't add can't hide.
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
* New device: it makes its device state (its X-Wing key comes from the device secret) and posts a request. It shows
  `approval_code = H(username, request_id, device_id, kem_pk, name)[..16]`
  as 26 characters and a QR code. A signed-in device lists requests,
  recomputes the code from what the server shows, and approves only if the
  typed or scanned code matches (so the server can't swap the key or the
  name). The approving device signs the next identity version with the new
  device added, seals the key history for it, and posts both; the server
  logs the version and stores the bundle. Requests last 10
  minutes, work once, and at most 5 are pending. The screen says: "Only
  enter a code shown on a device you are holding right now."
* Reload: the tab keeps `password_key` under a session-only,
  non-extractable key (`Session::reload_key`); with the device state and
  the session cookie it reopens the account (`Session::resume`).
* Password change: re-register OPAQUE (signed by the account key after
  re-entering the password), re-wrap the same `password_key`. Every device
  keeps working.
* Bundles hold a `KeyHistory {current, older}` (at most 16 older), so a
  device can still read spaces that have not moved to the newest keys.
  Any device that has the secrets can seal them for another listed device
  from its public key alone; that is how new keys reach every device.
* **Key rotation** (`Session::rotate_keys`, "my keys may have leaked";
  also `remove_devices`): re-enter the password, make new account keys,
  sign the next version with the old key, seal the new key history for
  every remaining device and the recovery key, post `/identity/rotate`.
  Then the device moves itself to the new keys in every space
  (`Op::ReplaceMember`, new epoch for everyone).
* **Recovery** (`Session::recover`): the recovery code opens the recovery
  copy and signs the next version (`Authority::Recovery`) with new account
  keys, a new code, this browser as a device, and either the other devices
  (they get the new keys) or none. Spaces move on the next sync.
* Others follow: a newer logged version of a contact is accepted (and
  shown in `Session::key_changes`, saying whether recovery was used); an
  older one, or a different record of the same version, is refused. Owners
  swap in members whose keys changed (`replace_stale_members` in
  `sync_all`), so a leaked old key stops working even if its owner never
  syncs that space. A change signed with the member's **recovery code**
  is never swapped in automatically (someone may have found the code,
  SEAL-42): it waits in `held_replacements()` until an owner compares the
  new safety number and calls `let_back_in`. Every device enforces this:
  a recovered member's new keys may move themselves only into spaces where
  the member was an owner.
  The owner's device also suspends the member at once (removes the old
  keys, which the recovery bundle opens too; SEAL-44); `let_back_in`
  re-adds the new keys with the old role. Like any re-add, it hands over
  every epoch key, including those from while the person was out, because
  newcomers get the full keyring: letting someone back in shows them what
  was added while they were suspended. Limits: until some owner's
  device syncs, new files still reach the old keys; the held card lives in
  that owner's session only (other owners see a plain removal).
* A device removed and later added back replays the space with the keys
  from the re-add, and uses the replay only if an accepted AddMember or
  ReplaceMember of its keys follows the removal (SEAL-46). A device whose own account changed elsewhere gets
  `ClientError::AccountChanged` and signs in again.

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
epoch, number and size of wraps, body size) and, from version 2, membership
changes (see below); not names or contents.

Ops (inside `body`) **[draft]**: `Create{name, owner}`, `AddMember{member: IdentityRecord, role, log_index}`,
`SetRole{member, role}`, `RemoveMember{member, recipients}`, `Rekey{recipients}`,
`ReplaceMember{old, between, new, log_index, recipients}` (a member's newer keys; `between` holds the versions in between so every device checks the whole signed chain itself; signed by the new keys or an owner; new epoch to exactly the members after the swap),
`Rename{name}`, `Content(ContentOp)` where ContentOp is `NewFolder`, `PutFile`
(new file or new version), `Rename`, `Move`, `Trash`, `Restore`, `Purge`,
`Link{id, parent, name, space, node}` (personal spaces only: a shared item
shown in place, see 6a) and `Batch(Vec<ContentOp>)` (several changes as
one entry: checked in order on a scratch copy, kept only if all pass; no
nesting; at most 4096).

### 6a. Sharing any file or folder

People share items, not spaces. Sharing an item of My files makes a space
for it behind the scenes: the item (every version of every file, not what
is in its trash) is copied into the new space as its only top item, reusing
the file keys and chunks (the server copies the ciphertext between spaces,
`POST /spaces/{id}/blobs/copy`), and then one personal entry swaps the
original for a `Link` to it, so it stays where it was. Items that were in its
trash stay in the personal trash. Members are added to the new space as
before; its keys, history and removals are its own, so everything in
sections 6 to 8 holds per shared item. The link is signed by the owner in a
space only they read, so the server can't point it elsewhere; who may read
the shared space is decided by that space alone.

Spaces show by who made them: your own appear in My files (through their
link, or at the top if they have none), other people's under Shared with
me (as their single top item, or as a folder when they hold several).
Not in the first version: sharing something inside a shared folder on its
own, or a folder that holds a shared item (refused, `holds_shared`), and
moving items between a shared folder and the rest of My files.

Keys: each space has epoch keys `k0, k1, ...`. Entry version 2: a wrap
to someone new (Create, AddMember, the new keys in ReplaceMember) carries
every epoch's key; a key change wraps only the new epoch's key to members
who already hold the older ones, so an entry is about members × 1.2 KB
however many key changes the space has had (version 1 put the whole
keyring in every wrap, which capped a 1,000-member space at about 94 key
changes under the 4 MiB entry limit). Version 1 entries are still read.
Each key is accepted only if it matches the epoch's signed commitment. Removing a member always starts a new epoch
wrapped to exactly the remaining members (proven, section 8).

Open membership changes (version 2, SEAL-48): `AddMember`, `SetRole`,
`RemoveMember`, `Rekey` and `ReplaceMember` are signed but not encrypted
(`Body::Open`); `Create`, `Rename` and `Content` stay encrypted
(`Body::Sealed`, with a flag telling a rename from a content change). The
server keeps the same access list anyway, so this tells it nothing new, and
it means every member applies the rules to the same facts whether or not a
key reached it. A key change whose wrap gives this device no key matching the
commitment leaves a gap at that epoch and a problem naming the author; it
does not end access (only an accepted removal of our keys does). Entries at
an epoch the device has no key for still count for the rules (content or
rename), but their contents can't be read. An owner's device that is missing
the current key moves everyone to a fresh one on its next sync, and the owner
can remove the author. Every entry at an epoch must carry the commitment
recorded when the epoch started. Once a space has a version 2 entry, version
1 entries are refused.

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
| `GET /history?before=&limit=` | device | sign-in history, sealed to the account key (`core::history`) |
| `GET /history?before=&limit=` | device | sign-in history, sealed to the account key (`core::history`) |
| `POST /reauth/start`, `/reauth/finish` | session | re-check the password → single-use challenge |
| `POST /password/start`, `/password/finish` | session + challenge + account signature | re-register OPAQUE; new `password_wrap` |
| `POST /recovery/start`, `/recovery/register-start`, `/recovery/register-finish` | challenge + signature (start: current account key; finish: the new key, in a recovery-signed version) | account recovery: logs the new version, stores bundles, drops every session and every device not listed |
| `POST /identity/rotate` | session + challenge + signature by the new key | logs the next version (`Authority::Account`), new `password_wrap`, recovery bundle, one bundle per listed device; devices not listed lose bundle and sessions → `IdentityUpdated` |
| `POST /devices/request`, `GET /devices/requests/{id}` | session | new device asks and polls (`approved`); then `GET /session` carries its bundle |
| `GET /devices/requests`, `POST /devices/requests/{id}/approve` | session on an approved device | the next identity version adding exactly the requested `{device_id, kem_pk}`, plus its bundle; logged → `IdentityUpdated` |
| `GET /devices` | session | names and dates; must list exactly the logged devices |
| `GET /identities/{username}[?version=v]` | session | current (or one older) `IdentityRecord` + its log index |
| `GET /identities/{username}/history?from=v` | session | every version after v, oldest first, ending at the current one |
| `GET /spaces` | session | spaces the account can access (server-side ACL) |
| `GET /spaces/{id}/entries?from=seq` | member | `SignedEntry`s with their log leaf index |
| `POST /spaces/{id}/entries` | member | append one entry, answered only once a witnessed checkpoint covers it; `409` if not the head. Includes plaintext ACL change for membership ops |
| `PUT`, `GET`, `DELETE /spaces/{id}/blobs/{blob_id}` | writer, member, owner | encrypted chunks (≤ 4 MiB + overhead) |
| `POST /spaces/{id}/blobs/copy` | writer here, member of `from` | copies up to 256 chunks from another space (same rules as downloading and uploading them again; this space's billing account pays) |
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
* Large downloads stream through a service worker (`/dl/sw.js`). A service
  worker outlives the server's control until the browser's next update
  check (at most 24 h), so a server serving a bad `sw.js` could keep it
  that long. Its scope is `/dl/` only: it never sees the app's pages,
  scripts or API calls, just the bytes the worker has checked. Keep that
  scope; never widen it or add a service worker for `/`.
* A streamed download reaches the browser's download before the whole-file
  check (each chunk is checked first, in order). A failure at the end
  errors the stream and the browser drops the partial file; files under
  16 MiB are saved only after the check.
* A removed member keeps whatever they already downloaded and the keys of
  earlier epochs.
* Losing every device and the recovery code means losing the account. A
  forgotten password needs the recovery code (every sign-in needs the
  password).
* A device stolen while unlocked can use the keys it holds until someone
  removes it (`remove_devices`: new keys, logged; spaces move). It keeps
  what it already decrypted and the older epochs' keys.
* A recovery code can only be replaced with the code itself
  (`new_recovery_code(password, current_code)`). A lost code can't be
  replaced from a device, on purpose (SEAL-41); keep the code safe.
* Whoever holds the recovery code can take the account over; the logged
  `Authority::Recovery` version makes it visible to the owner's devices
  (`AccountChanged { by_recovery: true }`) and contacts (`KeyChange`).

## 10. Proofs [settled scope; see docs/PROOFS.md once written]

Machine-checked with Verus: the space rules in `crates/policy` (only owners
change membership or keys; at least one owner always; a removed member is
not the remover, is gone, and the new key goes to exactly the remaining
members; viewers never write; epochs and sequence numbers only move forward).
Primitives: verified by Cryspen (libcrux), not by us. Merkle verification,
C2SP parsing, chunk framing: tested (with RFC vectors), proofs planned.
