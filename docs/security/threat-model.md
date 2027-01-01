# Sealstone threat model

Status: draft 1, 2026-12-30, written by the independent test and review thread before the
design document landed. It is based on the architecture memo
(`research/zero-trust-drive-architecture.md`) and the choices recorded so far (all Rust, no
OpenMLS, per-space keys wrapped to members and replaced on removal, C2SP checkpoint and witness
formats, Verus for policy rules, libcrux primitives). Sections marked **[check]** are claims the
review will test against the code as it lands. Each item has an ID so findings can point at it.

## 1. What Sealstone promises

Sealstone's claim is stronger than a normal "end-to-end encrypted" drive. It is that **the
server is not trusted for confidentiality or integrity**: a fully malicious operator can make
the service unavailable and can see a stated amount of metadata, but cannot read files, cannot
change, invent, reorder, hide or roll back history without clients noticing, cannot add a device
or a member, and cannot give two users different histories without a witness signing both.

Every item below is a way that claim could fail.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS1 | File contents and versions | The main secret |
| AS2 | File and folder names, tree shape, sizes, types, timestamps | Often as sensitive as contents |
| AS3 | Space keys (each epoch) and per-version file keys | Read access to AS1/AS2 |
| AS4 | Device private keys, account root key, passkey PRF output, password-derived keys | Everything else follows from these |
| AS5 | Space membership and roles (who may read, write, administer) | Integrity of permissions |
| AS6 | Space history: the signed, ordered log | Integrity of everything |
| AS7 | Recovery material: recovery codes, contact shares, org recovery key | A second way in, so a second way to attack |
| AS8 | The client code (WASM bundle, JS glue, HTML, service worker) | It holds the keys; a bad bundle defeats all the above |
| AS9 | Session tokens and server accounts | Availability, quota and abuse control |
| AS10 | Witness signing keys and the client's trusted witness list | The fork-detection guarantee |

## 3. Attackers

| ID | Attacker | Capabilities assumed |
|---|---|---|
| T1 | **Malicious server operator** (or anyone who fully compromises the server) | Full control of the API, database, blob store, TLS termination, the static files it serves, timing, and what it shows each client. Can register accounts, create spaces, sign as the log operator. This is the attacker the design exists for. |
| T2 | Network attacker | Sees and changes traffic up to TLS; can replay, delay or drop. Matters mostly where TLS is broken or a proxy is in the middle. |
| T3 | Removed member | Kept every key and file they had at removal time; keeps a valid account and devices; may collude with T1. |
| T4 | Current member with lower rights (viewer, or editor trying to act as admin) | Holds the space key; tries to write, add members, change policy or forge capabilities. |
| T5 | Outsider with an account | Can call every API; tries to read, write or flood other people's spaces, enumerate users, guess sign-in secrets. |
| T6 | Colluding witnesses | Up to (threshold minus 1) witnesses sign anything T1 asks. |
| T7 | Hostile file | A file shared into a space, crafted to exploit previewers, parsers or the browser. |
| T8 | Supply chain | A malicious crate, toolchain or CI step; a malicious Sealstone release. |
| T9 | Compromised device while unlocked | Out of scope for prevention (no drive design stops it). In scope: limiting what it can do after the device is removed, and detecting it. |

Out of scope, stated so nobody claims otherwise: T9 prevention; files a removed member already
downloaded; availability against T1; traffic analysis beyond what section 7 lists; side channels
in the browser's own WebCrypto/WASM runtime; physical attacks on user devices.

## 4. Trust boundaries

1. **Browser tab and its origin storage** (IndexedDB, non-extractable WebCrypto keys, service
   worker). Trusted only as far as the code running there is the genuine bundle (AS8).
2. **Everything that arrives from the server** is untrusted bytes: operations, receipts,
   checkpoints, inclusion and consistency proofs, wrapped keys, blobs, account and key-log
   entries, error messages, configuration, and the web bundle itself.
3. **Witnesses** are trusted collectively (threshold), never individually.
4. **The server** trusts nothing from clients beyond what it checks: signatures, capability
   chains, quotas, sizes, rates.

## 5. Threats and required defences

Each threat lists the defence the design must have. The review will mark each as
**met / partly met / not met** against the code, with a test that shows it.

### 5.1 Code delivery (AS8): the biggest open problem

| ID | Threat | Required defence |
|---|---|---|
| CD1 | T1 serves a modified bundle (to everyone, or to one targeted user) that leaks keys. In a web-only product this defeats every other defence. | The design must say plainly what protects the bundle. Options, best first: (a) a signed, versioned bundle whose hash is in a public release log, checked by a browser extension (WEBCAT-style) or an installed Isolated Web App; (b) a service worker that pins the bundle hash on first install and refuses silent changes, with updates only after the user sees a release-log entry (trust on first use, still defeated on first load and by clearing site data); (c) serving the static bundle from an origin the API operator doesn't control (a customer's own host, or a CDN with signed releases). Without at least (b) plus (c), the honest description is "zero trust against the server **except for the code it serves**". |
| CD2 | Bundle loads third-party script or anything dynamic | Strict CSP: `default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'` with hashes, no `unsafe-inline`, no `unsafe-eval`, `connect-src` limited to the API origin, `frame-ancestors 'none'`, `base-uri 'none'`, Trusted Types. SRI on every script and the WASM module. |
| CD3 | Reproducibility | The WASM bundle builds byte-identically from a tagged commit, and CI checks it. |
| CD4 | Hostile file executes in the app origin (T7) | Previews render in a sandboxed iframe on a separate origin or a `blob:` with `sandbox` and no `allow-same-origin`; never `innerHTML` of decrypted data; SVG and HTML never rendered inline; `Content-Disposition: attachment` and `nosniff` on downloads. |

### 5.2 History integrity (AS6)

| ID | Threat | Required defence |
|---|---|---|
| HI1 | T1 forges or edits an operation | Every operation is signed by a device key that the client has verified through the key log (KT1). Signature covers the full canonical encoding, including protocol version, space id, epoch, parents and payload hash. |
| HI2 | T1 replays an operation into another space, another position, or twice | Space id and a unique op id inside the signed bytes; clients reject duplicates and ops for the wrong space. |
| HI3 | T1 reorders or drops operations | Ops chain to parents by hash; the space head is committed in the Merkle log; client checks inclusion of every op it applies and consistency between every pair of checkpoints it sees. |
| HI4 | **T1 rolls back** a client to an older history | The client stores its last verified checkpoint (size + root) per log, durably, and rejects any checkpoint that is smaller or not proven consistent. **[check]** that this state survives reloads, and what happens when site data is cleared (should be treated as a new device, not silently accepted). |
| HI5 | **T1 forks** (shows Alice history A and Bob history B) | Clients accept only checkpoints cosigned by the threshold of witnesses from a **pinned** list (WT1). Witnesses refuse non-consistent checkpoints. Clients gossip checkpoints where possible. |
| HI6 | T1 freezes a client at an old but consistent state ("you haven't seen anything for 6 hours") | Witness cosignatures carry timestamps (C2SP cosignature/v1 has one); client warns when the newest cosigned checkpoint is older than a stated limit. Receipts for one's own ops let a user prove withholding. |
| HI7 | Malformed log input crashes or confuses the client | Every parser of server input is fuzzed (section 8) and rejects non-canonical encodings (two encodings of one op must not both verify). |
| HI8 | Signed checkpoint of space state (snapshot) is wrong | The snapshot's signer must have had write rights at that position; in org spaces two signers; any device with the full history re-checks and can publish a proof of a bad snapshot. |

### 5.3 Identity and keys (AS4)

| ID | Threat | Required defence |
|---|---|---|
| KT1 | T1 hands out its own public key for Sara | Clients accept no key without an inclusion proof in the key log under a witnessed checkpoint. |
| KT2 | T1 registers a key for Sara before Sara exists, or adds a device to Sara's account | Device list is a chain signed by Sara's existing devices; first device is the only TOFU point. Sara's devices monitor their own entries and alarm on any they didn't make. First contact: show a verifiable fingerprint / QR check; org spaces can require keys signed by the org directory. **[check]** monitoring actually runs in the web app, not just in the core. |
| KT3 | **T1 weakens password-derived key** (Bitwarden-class: server sends lower KDF cost or a different salt) | Argon2id parameters are fixed by protocol version in the client; the server cannot choose them. Salt is bound to the account identity. OPAQUE (RFC 9807) or passkey PRF for the secret that unlocks keys. |
| KT4 | T1 substitutes ciphertext of a wrapped account key ("key-overwrite" class from the 2024 and 2026 studies) | Wrapped keys are authenticated (AEAD with context: account id, device id, purpose, version) and the decrypted key is checked against a public key the client has verified. |
| KT5 | Key confusion: a key used for two purposes or two algorithms | Domain separation labels on every KDF, signature and HPKE use; one fixed suite per protocol version; version bytes are inside the signed data. |
| KT6 | Post-quantum: record now, decrypt later | Key wrapping is hybrid X25519 + ML-KEM-768 (X-Wing). **[check]** that every path that wraps a space or file key uses it, including recovery. |

### 5.4 Permissions and membership (AS5, AS3)

| ID | Threat | Required defence |
|---|---|---|
| PM1 | T4 (viewer) writes; editor adds members or changes roles | Every client checks, for every op, that the author held the needed right; rights derive from a chain of signed grants back to the space's genesis op. This is the rule Verus should prove (section 9). |
| PM2 | **T3 keeps writing after removal by backdating**: signs an op whose parents are from before the removal, so it "was allowed at its parents" | The design must define the rule precisely. Recommended: an op is valid only if its author holds the right **both** at its parents and at its sequenced position (after every removal already sequenced before it). Concurrent ops that race a removal are rejected if sequenced after it. **[check]** the Verus model and the code use the same rule. |
| PM3 | T3 + T1: removed member gets the new space key | On removal the new epoch key is wrapped only to the remaining members' current devices; every client checks that the wrap list in the rotation op equals the membership set at that position (no extra recipients, none missing); clients refuse to encrypt under an old epoch once they've seen a newer one. |
| PM4 | T1 injects a key: wraps an attacker-chosen "space key" to a member so new content goes to a key T1 knows | Key rotations are signed ops by an authorised member; the epoch key's public commitment (hash) is in the signed op; clients verify the decrypted key matches it. Unsigned or server-supplied wraps are never accepted. |
| PM5 | Removal of the last admin, self-demotion races, two admins removing each other concurrently | Deterministic rule for conflicts (sequenced order wins), a space never left without an admin unless deleted. Model-check these races. |
| PM6 | Server write-right checks leak the membership graph (tension with metadata-blind storage) | The design must say what the server can see to check write rights (author device key and capability chain are probably visible). List it in section 7. |
| PM7 | Removed member still downloads new blobs | Server stops serving them (courtesy); new blobs are under the new key anyway. Test both. |
| PM8 | Share links / guests (if added later) | Out of this draft; any link secret must stay in the URL fragment, never sent to the server. |

### 5.5 File encryption (AS1)

| ID | Threat | Required defence |
|---|---|---|
| FE1 | Chunk swap, reorder, truncation, extension | STREAM-style: per-version file key, nonce from chunk index, last-chunk flag in the nonce or AAD; manifest (chunk count, chunk hashes, padded size) committed in the signed op. |
| FE2 | Key-commitment attacks (one ciphertext decrypting under two keys) | Key-committing AEAD or an explicit key commitment per file. |
| FE3 | Nonce reuse | Fresh random file key per version, or deterministic nonces only under a key used once. **[check]** that resuming an interrupted upload never reuses a (key, nonce) pair. |
| FE4 | Deduplication across users leaks contents | No cross-space dedup. |
| FE5 | Size leak | Whole-file Padmé with a 4 KiB floor (content::padded_size): blob count and lengths follow from the padded size only; encrypted change records padded too. Tested in server tests/metadata.rs. |

### 5.6 Witnesses (AS10)

| ID | Threat | Required defence |
|---|---|---|
| WT1 | T1 picks the witnesses the client trusts | The witness list and threshold are pinned in the bundle (and/or in the space's genesis op, signed by the owner); never fetched from the server at run time. Changing the list is a signed op. |
| WT2 | Witness signs a non-consistent checkpoint | Witness verifies the consistency proof against its stored last checkpoint, atomically (compare-and-swap); refuses rollback; refuses a different root at the same size. |
| WT3 | Witness state lost or rolled back (restore from backup) | Witness must fail closed; document that a restored witness must not sign until resynced; test it. |
| WT4 | Parsing attacks on the witness (it reads untrusted checkpoints and proofs) | Fuzz the C2SP note/checkpoint parser and proof verifier; strict size limits. |
| WT5 | Witness key confusion | C2SP key IDs and signature types; reject unknown types. |

### 5.7 Recovery and org access (AS7)

| ID | Threat | Required defence |
|---|---|---|
| RC1 | A hidden reset path (support, server flag, email link) | None exists. Every recovery method is a signed member of the account's device chain or a space's key graph, visible to the user. |
| RC2 | T1 adds an "org recovery key" to a personal space | Clients reject recovery members not signed by the space owner; org keys never on personal spaces. |
| RC3 | Brute force of a recovery code | High-entropy code (at least 128 bits), stretched; no server-side guessing oracle. |

### 5.8 Server, sign-in and API (AS9)

| ID | Threat | Required defence |
|---|---|---|
| SV1 | T5 reads or writes others' spaces through the API | Authorization on every route by session and by signed capability; contract tests for each route with a second user. |
| SV2 | Flooding, huge uploads, deep proofs, giant ops | Size limits per request, per op, per blob; quotas; rate limits on sign-in and expensive routes. |
| SV3 | Account enumeration and sign-in guessing | Uniform responses; OPAQUE gives no offline-guessing material; rate limits. |
| SV4 | Session theft | `HttpOnly`, `Secure`, `SameSite=Strict` cookies or bearer tokens never in URLs; CSRF defence on cookie auth; short idle timeouts. |
| SV5 | SQL injection, path traversal in blob ids | Parameterised queries only (sqlx); blob ids are fixed-format random ids, validated. |
| SV6 | Logs leak secrets | No request bodies, tokens or key material in logs. |

## 6. Assumptions the guarantees rest on

1. The browser runs the genuine bundle (see CD1). This is the weakest assumption.
2. Fewer than the threshold of pinned witnesses collude with the server.
3. libcrux / RustCrypto primitives are correct (libcrux's ML-KEM is verified; the rest is not).
4. WebCrypto non-extractable keys and IndexedDB are not readable by other origins.
5. The user's first device and first key-log entry were created honestly (TOFU).
6. Clocks are roughly right for freshness checks (HI6).

## 7. What the server can see (must match the UI and the docs)

To be filled from the design and then measured by the dishonest-server harness: account ids,
device public keys, space ids, op sizes and timing, blob counts and padded sizes, which devices
fetch which space, IP addresses, and whatever the server needs to check write rights (PM6).
Any UI or marketing sentence must stay within this list.

## 8. Untrusted-input surfaces to fuzz

Every one gets a `cargo fuzz` target and a CI smoke run:

- Operation decoding and signature verification
- Checkpoint / signed note parsing (C2SP), cosignature parsing
- Inclusion and consistency proof verification (including size 0, size 1, equal sizes, huge sizes)
- Key-log entries and device-chain replay
- Wrapped key decoding and decryption (HPKE / X-Wing)
- Chunk decryption and manifest parsing
- Space log replay (the state machine): random op sequences, checked against invariants
- Witness `add-checkpoint` request body
- Server request bodies (JSON or binary) at each route

## 9. Proof claims to check

For whatever the Verus proofs claim, the review checks:

1. **What is specified**: write down each proven property in plain words and check it is the
   property we need (for example, PM2's exact rule), not a weaker one.
2. **What is assumed**: count `assume`, `admit`, `#[verifier::external_body]`, `external_fn_specification`
   and trusted specs; each one is an unproven claim and must be listed.
3. **Is the running code the proven code**: the functions the server and WASM bundle call must be
   the verified ones, not a copy. If Verus code is compiled with `verus` and shipped code with
   plain `rustc`, check the build uses the same source and that ghost code erasure can't change
   behaviour. CI must run Verus on every push and fail on an unverified function.
4. **Coverage**: which rules are proven, which are only tested, which are neither.

## 10. Tests that prove the defences (the dishonest server)

A test server that implements the API but, per scenario, lies: forged op, edited op, replayed
op, dropped op, reordered ops, rollback to an earlier checkpoint, fork between two clients,
stale-but-consistent freeze, wrong witness set, injected device, injected key wrap, wrap to a
removed member, backdated op from a removed member, lowered KDF cost, swapped / truncated chunks,
non-canonical encodings, oversized proofs. Each scenario has an expected client reaction
(reject with a named error, warn, or show an alarm) and runs in CI against the core, and in the
headless browser against the real web app.
