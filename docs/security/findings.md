# Sealstone security findings

Kept by the independent test and review thread. Each finding has an owner (the thread that
fixes it), a severity, and, where possible, a test in `crates/attack` that fails until it is
fixed (`#[ignore = "open finding SEAL-NN"]`; CI's "open findings" job runs them). The owning
thread removes the `ignore` in its fix PR; the review thread then re-checks and closes the
finding here. **Sealstone is not called ready while any High finding is open.**

Severity: **High** = breaks a promise in DESIGN.md section 1 against a malicious server or
member; **Medium** = weakens a defence or a proof claim; **Low** = hardening.

Review 1: design document and core at commit `1d6e95f` (2026-12-30).
Review 2: core at `b31d840` (space logs, content, accounts, API types, Verus build).

| ID | Severity | Owner | Status | Title |
|---|---|---|---|---|
| SEAL-01 | High | core | fixed (`396f466` + `1785ad7`, with an auditing witness) | No proof of a space's latest head or of a username's only identity (global log has no verifiable map) |
| SEAL-02 | High | core | fixed in `52477c6` (proven `skip`/`apply_or_skip`) | "Skip a rejected entry" is not in the proven policy; decryption-dependent skips let devices disagree |
| SEAL-03 | Medium | core | fixed in `52477c6`; re-check with mutation pending | Verus `ensures` for SetRole and RemoveMember don't pin the other members |
| SEAL-04 | Medium | core | fixed in `ceb4bda` | `witnessed_at` takes one witness's timestamp: one colluding witness hides a freeze |
| SEAL-05 | High | core | mostly fixed (`396f466`: device keys, approval codes); logged device list still open | One account key, unlocked only by a password the server can attack offline; no rotation or device revocation |
| SEAL-06 | Medium | core | fixed in `52477c6` | Small-order Ed25519 public keys accepted (anyone can sign as such a key) |
| SEAL-07 | Medium | server | fixed (server checks the ACL change against the signed entry) | Server ACL changes come from client claims; any member could make the server re-admit a removed member |
| SEAL-08 | Medium | core | fixed in `908568c` (key_commit, wrap context) | Proofs cover recipient ids, not the wraps: members can be given different epoch keys |
| SEAL-09 | Low | core | fixed in `908568c` (body_aad) | Entry body AAD not specified |
| SEAL-10 | High (known) | web + core | open | The web bundle is served by the untrusted server |
| SEAL-11 | Low | core | fixed in `52477c6` (renamed, compile_error in release) | `test-fast-ksf` feature makes a no-cost password suite available outside tests |
| SEAL-12 | Low | web | fixed (`396f466`: reload key replaces sessionStorage unlock) | Session unlock key kept in `sessionStorage` |
| SEAL-13 | High | core | fixed in `52477c6` (all three variants pass) | Any member, even a viewer, can end every member's access to a space (and poison the next epoch key) |
| SEAL-14 | Low | core | fixed (`396f466`), test un-ignored | File and space names may contain bidi controls and invisible characters |
| SEAL-16 | Low | core | fixed (`396f466`), test un-ignored | One future-dated cosignature (from a single witness) rejects the whole checkpoint |
| SEAL-17 | High | core | fixed (`396f466`), test un-ignored | Entries no witness has confirmed are applied, shown and written on top of |
| SEAL-18 | Medium | core + web | fixed (`396f466`), test un-ignored | Checkpoints and pinned contacts are not kept between sessions |
| SEAL-19 | Low | core | open | Verus used for proofs (main, 2026-12-30) is not the version of the `vstd` macros that compile the shipped code (2026-12-27) |
| SEAL-20 | Low | core | open | `verify-proofs.sh` counts any Verus failure (even a compile error) as a caught mutation |
| SEAL-21 | Medium | server | fixed (server `cf2054c`, re-checked) | Anyone can lock any account out of sign-in by starting 10 sign-ins for its username |
| SEAL-22 | Medium | server + web | fixed (server `cf2054c`, re-checked) | Logout sends `Clear-Site-Data: "storage"`, which will erase the device key in the SEAL-05 design |
| SEAL-23 | Low | server | fixed (server `cf2054c`; must be confirmed in the browser, see e2e) | Web CSP lacks `require-trusted-types-for 'script'` |
| SEAL-24 | Low | server | fixed (server `cf2054c`, decoy answers) | Unauthenticated `/recovery/start` reveals which usernames exist and can evict a user's pending password-change challenge |
| SEAL-25 | Low | witness + core | closed (design: map root only in a leaf) | The witness cosigns any extension lines, so the SEAL-01 map root must go in a log leaf, never an extension line |
| SEAL-26 | Low | witness | fixed (witness PR 2) | A stored timestamp from a clock that ran ahead is carried into every later cosignature |
| SEAL-27 | Low | web | fixed (PR 33, `4aaeaa5`: unknown codes show our own words plus the filtered code) | Server-supplied error text is shown verbatim inside the trusted UI |
| SEAL-28 | Low | web | open | A release build without `SEALSTONE_TRUST` silently bakes in the dev trust file (fails closed at run time, should fail the build) |
| SEAL-29 | High | core + witness | fixed (core `1785ad7`; needs the auditing witness and `audit_quorum >= 1` in production builds) | Nothing checks that the map matches the log: no witness audits, and `check_own_identity` is never called, so a server can publish a lying map with a second identity |
| SEAL-30 | Medium | server (+ core design) | fixed (server `340f801`, not merged yet) | `/log/leaf` and `/log/leaves` are public, so anyone can download every username and public key (undoes SEAL-24) |
| SEAL-31 | Low | server | fixed (server `340f801`, not merged yet) | A password-only session can list device names and fill the pending device-request slots |
| SEAL-32 | High | witness | fixed (witness PR 2 `c2ca14e`) | The auditing witness sent no credential, so with SEAL-30 every audit would fail and no checkpoint could verify |
| SEAL-33 | High (availability) | web + server | fixed (web PR 5 `acb0a56`, server `79b912c`); verified in headless Chromium | CSP `trusted-types 'none'` blocks `new Worker()` and the worker's `importScripts`: the app is a blank page |
| SEAL-34 | High (functional) | web | fixed (web PR 5 `acb0a56`, server `79b912c`); verified in headless Chromium | The worker sets `onmessage` only after async wasm init, so the page's first command is lost and the app never leaves the spinner |
| SEAL-35 | Low | web | fixed (web PR 5 `9a4879a`) | The Trusted Types default policy's HTML filter can be bypassed with entities, tabs/newlines in URLs, or a form feed/CR before an `on…` attribute |
| SEAL-37 | Low | web | fixed (web PR 5 `f05b7cf`) | The template filter skips to the first `-->`, but browsers also end a comment at `<!-->`, `<!--->` and `--!>`, so markup after them is never checked |
| SEAL-38 | Low | server | fixed (PR 6) | quick-xml 0.38.4 (via object_store 0.12) has RUSTSEC-2026-0194/0195: a hostile storage endpoint can make XML parsing slow or exhaust memory; fix is object_store 0.14 |
| SEAL-39 | Medium | server | fixed (PR 6); residual accepted as Low | The recovery decoy's `created_at` was `now - offset`, so it changed every second while a real account's doesn't: two signed-out `/recovery/start` calls told whether a username exists. Residual: decoys are dated before install, real accounts after, so the newest decoy date approximates the install time; accepted because signed-in members can look up usernames anyway |
| SEAL-40 | Medium | server | fixed (PR 7 `a79f79d`) | Signed-in rate limiting charged forged-cookie requests only after the handler ran, so a made-up cookie lifted a client from 1200 to 30000 requests a minute on expensive public routes |
| SEAL-41 | High | core | fixed (PR 9 `12f6007`) | An account-key-signed identity version may also replace the recovery keys, so whoever briefly holds an approved device can lock the owner's recovery code out for good; the change is adopted silently by the owner's other devices |
| SEAL-42 | Medium | core | fixed (PR 9 `12f6007`) | Owners' devices re-wrap space keys to a member's new keys automatically, even after a recovery-signed change, so a leaked recovery code opens every space that member is in without any owner confirming |
| SEAL-43 | Low (proof scope) | core + policy | fixed (PR 9 `f052781`) | The Verus-checked policy lets the holder of `new` keys author a ReplaceMember of any member, an owner included, even after being removed; only space.rs's identity-chain check (outside the proof) stops it |
| SEAL-44 | Medium | core | fixed (PR 12 `4ebb829`; until an owner's device syncs, new files still reach the old keys) | A recovered member's old keys stay a member while the owner's "let back in" waits, and recovery hands the old key history to whoever used the code, so new files in shared spaces stay readable to them (seen in the browser run, tests/e2e/rotation.js) |
| SEAL-45 | Medium | core | fixed (PR 12 `4ebb829`) | check_members pins a member record from the space's AddMember before it is proven in the log; a malicious owner can plant a high-version record that every member's device pins and saves, blocking the real person's lookups for good |
| SEAL-46 | Low | core | fixed (PR 12 `3dd8142`) | After removal, any opening wrap marks the device as rejoined and its replay ignores its own removal, so any remaining member can make a removed device show the space as still open |
| SEAL-47 | Low | core | fixed (PR 13 `ee13e46`) | One member's broken version history (a lying server) made the owner's whole sync fail |
| SEAL-48 | High | core | fixed (PR 15 `f700467`: membership changes are open, a missing key leaves a gap and a problem) | A key-change entry whose wraps hold junk for everyone but its author ends every other member's access silently (Skip::NoKey sets access_ended_at). Any member can do it through a ReplaceMember of their own keys, so a viewer can take a space away from its owners. Test: /mnt/project-files/sealstone-review/seal-48-junk-wraps-test.diff |
| SEAL-49 | Low | core | fixed (PR 15 `c0510b0`) | Junk in an AddMember wrap leaves the newcomer with no keys and no problem shown (the gap problem only fires when an epoch starts) |
| SEAL-50 | Medium | core | fixed (PR 23: writes need a checkpoint witnessed in the last 90 s; residual: a write within 90 s after a removal) | (formal F2) A writer accepted any checkpoint younger than max_age (1 h), so the server could hide a confirmed removal from them; the new file was encrypted with the old epoch key and the removed member read it. Test: `seal50_stale_checkpoint_hides_a_removal_from_a_writer` |
| SEAL-51 | Medium | design | fixed (PR 23: the trust policy refuses q at or below n/2) | (formal F1) A witness quorum q of n only stops a split view while fewer than 2q - n witnesses collude with the server, not fewer than q: 2 of 3 fell to a single colluding witness |
| SEAL-52 | High | core | fixed (PR 25, `b5ecbe2`) | (formal F3) An entry naming a member record that was never logged could make a space fail for everyone. An AddMember or ReplaceMember now stands only if the log holds exactly that record at the named index, before the entry. Test: `seal52_unlogged_successor_does_not_brick_the_space` (attack) |
| SEAL-53 | Medium | core | fixed (PR 25, `b5ecbe2`) | Found in PR 25's first fix: refusing such an entry depended on when a device synced, so devices could disagree on members. The rule now uses only facts of the log. Test: `seal52_logging_the_record_later_does_not_split_members` (attack) |
| SEAL-54 | High | core + web | fixed (PR 31, `998af25`) | (REV-01) A space someone else made could show as your "My files". The app now asks `Session::is_personal` (made by you, you the only member), and nobody can be added to a personal space. Test: `seal54_stranger_cannot_plant_a_personal_space` (core client_flow) |
| SEAL-55 | High | core + web | fixed (PR 31, `998af25`) | (REV-02) One space failing its checks stopped sync and sign-in. Now that space is marked broken, refuses reads and writes until a clean sync, and the others go on. Test: `seal55_stranger_cannot_lock_victim_out_of_sync_all` (core client_flow) |
| SEAL-56 | High | core | fixed (PR 31, `998af25`) | (REV-03) A change to your own account (device removal, new keys) had no deadline to reach the witnessed log. It now must within 300 s, and the timer is kept across reloads. Test: `seal56_unlogged_device_removal_is_noticed` (attack review_accounts) |
| SEAL-57 | High | server | fixed (PR 29, `501329e`) | (REV-04) The password and a public device id were enough for a device session. Each device now signs in with its own login key; older devices prove themselves once with their device key. Test: `seal57_password_alone_gets_no_device_session` (server review_server) |
| SEAL-58 | High | web | fixed (PR 36, `25490fb`) | (REV-05, reopened SEAL-12) The reload key was kept in browser storage in a form a copied profile could open later. It is now sealed under the device secret and a secret the server gives only while the session lasts, so it opens nothing once the session ends (while the session lasts, a copy of the whole profile still does). Test: `devices_reload_password_change_and_recovery` (server flows) |
| SEAL-59 | Medium | core + proofs | fixed (PR 31, `998af25`) | (REV-06) `colluders_tolerated()` ignored that plain witnesses never check the map; it is now also at most `audit_quorum - 1`, and DESIGN §1 says so. Checked in the formal model (PR 38, formal/auditors.spthy). Caveat: audit-quorum 1 is still allowed and tolerates no colluding auditor; use 2 or more. Test: `seal59_colluders_tolerated_counts_the_audit_quorum` (witness review_tlog) |
| SEAL-60 | Medium | core | fixed (PR 25, `b5ecbe2`) | (REV-07) A batch was applied before it was proven. It is now applied to a copy and kept only once every entry is proven. Test: `seal60_chain_break_mid_batch_applies_nothing` (core client_flow) |
| SEAL-61 | Medium | core | fixed (PR 31, `998af25`) | (REV-08) A new recovery code kept the account keys that the old code's bundle held. The new code now comes with new account keys in one version. By code reading |
| SEAL-62 | Medium | server | fixed (PR 29, `501329e`) | (REV-09) Anyone could use up an account's sign-in budget. Malformed requests are refused before counting, the bucket is per name and source, and known devices skip it. Test: `seal62_stranger_cannot_lock_owner_out_of_sign_in` (server review_server) |
| SEAL-63 | Medium | server | fixed (PR 29, `501329e`) | (REV-10) Space entries weren't charged to the storage quota; now they are, and an entries page stops at 16 MiB. Test: `seal63_entries_count_against_the_storage_quota` (server review_server) |
| SEAL-64 | Medium | server | fixed (PR 29, `501329e`) | (REV-11) Recovery decoys could be told from real accounts. Decoys are gone: /recovery/start returns only a challenge, and the record comes only after the recovery code signs it; a wrong code and an unknown name get the same answer |
| SEAL-65 | Low | core | fixed (PR 31, `998af25`) | (REV-12) Restoring out of a trashed folder skipped the name check where the item lands; slash look-alikes were allowed in names. Test: `seal65_restore_out_of_trashed_folder_keeps_names_unique` (core client_flow) |
| SEAL-66 | Low | witness | fixed (PR 26, `b407bb4`) | (fresh review REV-13) Replaying the public checkpoint to a witness made a disk write and a history row each time. Now a replay of the same tree within 10 s gets the stored cosignature back and writes nothing, and the history keeps one row per tree. Test: `seal66_replayed_checkpoint_does_not_grow_witness_history` |
| SEAL-67 | Low | witness | fixed (PR 26, `b407bb4`) | (REV-14) An auditing witness now keeps at most 512 MiB of unverified leaves per log |
| SEAL-68 | Low | web | fixed (PR 31, `998af25`) | (REV-15) A just-approved device overwrote this browser's saved pins; they are now loaded first |
| SEAL-69 | Low | core | fixed (PR 31, `998af25`) | (REV-16) A recovering browser could be dropped from a full device list; it now always keeps its place. The other half (recovery signs before a map check) is covered by the 300 s logging deadline and the map rule, since map proofs need a device session |
| SEAL-70 | Low | core + web | fixed (PR 32, `37cc308`) | (REV-17) A space the server stopped listing vanished silently, and a contact's key-change warning looked only at the newest version. Unlisted spaces are now reported once (also across sign-ins), and the warning walks every version in between. Tests: `a_recovery_before_the_newest_version_still_counts`, `a_space_withheld_across_sign_ins_is_reported` (core client_flow) |
| SEAL-71 | Low | server | fixed (PR 29, `501329e`) | (REV-18) Rotation now ends password-only sessions, known-device cookies end on a password change, the events socket closes when idle, all X-Forwarded-For lines are read, recovery challenges can't evict each other. Not fixed here: a header-read timeout, which the front proxy must provide (docs/SERVER.md says how). Accepted on the ranlab test server, whose shared nginx keeps its 60 s default |
| SEAL-72 | Low | web | fixed (PR 30, `6e79a9b`) | (REV-19) A link with an approval code picked the only waiting request for the person, and Enter approved it; the recovery code stayed on the clipboard. Now the person picks the request, sees its name and time, and confirms with a click; a copied code is cleared after a minute if the clipboard still holds it. Checks in tests/e2e/flows.js |
| SEAL-73 | Low | deploy | fixed (PR 26, `b407bb4`) | (REV-20) .dockerignore now leaves deploy secrets and data out of the image build context |
| SEAL-74 | Low | CI | fixed (PR 26, `b407bb4`) | (REV-21) Actions pinned by commit SHA, web.yml has a read-only token, the fast-KSF check can fail again. Verus revision pinning is still open with the proofs thread |
| SEAL-75 | Low | web | fixed (PR 31, `998af25`) | (REV-22) The no-crypto development client could be compiled into a release build; it is now refused there |
| SEAL-77 | High | core | fixed (PR 31, `998af25`) | Found in PR 31's review: a recovery could keep the account keys and rotate them afterwards with an account signature, so other people's devices never held the new keys for an owner (SEAL-42). A recovery-signed version must now bring new account keys, and the server checks the stored log against this rule at start |
| SEAL-15 | Medium | web | fixed (`ed0f2ba`) | `AddMember.log_index` is not checked by the core; the app must check the identity's inclusion (and, with SEAL-01, that it is the only one) |

---

### SEAL-01 (High, core): no proof of "latest" or "only"

*Reproduced end to end against the real client* (`dishonest_server.rs`):
`logged_second_identity_is_refused` (Sara shares with a server-made "omar" whose record is
really in the log) and `hidden_removal_is_detected_before_writing` (the server freezes Bob's
view before Ali's removal; Bob uploads "salaries.xlsx"; Ali, removed, replays it and reads it).


**What.** The transparency log is one global RFC 9162 tree of `Identity` and `Entry{space, seq,
entry_hash}` leaves. An inclusion proof shows a leaf **is** in the log. Nothing shows a leaf is
the **latest** for its space, or the **only** identity for a username. A Merkle log can't prove
absence; that is why key transparency systems (CONIKS, Google/Apple KT, IETF keytrans, AKD)
add a verifiable map.

**Attacks.**
1. *Hide a removal (confidentiality).* Alice (owner) removes Omar at seq 40 (new epoch 3). The
   server logs it but keeps serving Bob the space as of seq 39. Bob keeps uploading under epoch
   2, which Omar holds. The server hands Omar Bob's entry body and blobs (it never needs to log
   them). Omar reads files written after his removal. Bob sees no error until much later, if
   ever. DESIGN section 9 calls this "freeze a space at an older head" and treats it as
   availability; it is a confidentiality break.
2. *Second identity for a real user.* The server appends `Identity{username: "sara", sign_pk:
   server's, kem_pk: server's}`. Alice adds "sara"; the server returns this record with a valid
   inclusion proof; Alice wraps the keyring to the server. The safety number would catch it
   only if Alice and Sara compare numbers. Sara's device can't notice without scanning the
   whole global log.
3. *Second genesis for a space id.* Same mechanism: two seq-0 leaves for one space.

**Fix (recommended).** Commit a verifiable map in each checkpoint, keyed by
`H("user", username)` and `H("space", space_id)`, valued by the identity hash and by `(seq,
entry_hash)` of the space's head. A sparse Merkle tree or a prefix tree (as in AKD / keytrans)
works; its root can go into each checkpoint as a C2SP extension line, so existing witnesses
still cosign it. Then:
* **AddMember** requires a map lookup proof that this record is *the* value for the username
  under a fresh, witnessed checkpoint.
* **Before writing content**, a device requires a map proof of the space's head under a
  checkpoint witnessed within N minutes (N stated in the design; a few minutes is typical), and
  refuses to encrypt if its view is older.
* **Each device checks its own username** in the map at every sign-in (KT monitoring).
* Somebody must check the map was updated consistently with the log (an auditor, or the
  witnesses if they're extended; at minimum each device checks the map values for its own
  spaces equal what it replayed).

### SEAL-02 (High, core): skips are not proven, and can diverge

*Update after `908568c`:* `SpaceView::apply_one` now skips a rejected entry by bumping the
policy state's `next_seq` (DESIGN 8a). That fixes the freeze, but the skip is outside the
proven code (PROOFS.md says so), and the "decryption-dependent" half is now SEAL-13. Remaining
ask: put `skip` in the policy crate and prove `replay` with skips, or at least move the
`next_seq` bump into a policy function so the glue can't change state any other way.


DESIGN section 6: "An entry that breaks the rules, fails its signature, or fails to decrypt
with a key the device has is **skipped** deterministically". But `sealstone_policy::apply`
rejects any step whose `seq != next_seq`, and a rejected step leaves `next_seq` unchanged, so
after one bad entry every later entry fails `BadSeq`. `replay` (the proven one) stops at the
first error. So either one garbage entry from any member (the server can't read bodies, so it
can't filter a viewer's "Content") freezes the space for everyone, or the shipped replay is a
different, unproven function. Test: `policy_attacks::rejected_entry_is_skipped_and_later_entries_apply`.

Second problem: "fails to decrypt with a key the device has" makes the outcome depend on the
device. An owner device (buggy or compromised) can send a `RemoveMember` whose wrap to Bob is
garbage: Bob skips it and still sees Omar as a member and epoch 2; Carol applies it. The space
has split, and Bob may keep writing under epoch 2 (see SEAL-01, attack 1).

**Fix.** Add `skip(s, seq) -> s'` to the policy (advances `next_seq`, nothing else) and prove
`replay` with skips. Make every skip decision depend only on what every member can check
(signature, body decrypts under the epoch key that all current members hold, policy). A wrap
that fails for *me* is an alarm ("an owner sent you a broken key; this space is unsafe"), not a
skip. The server should also refuse appends from authors its own records say are viewers.

### SEAL-03 (Medium, core): the proof is weaker than the claim

`apply`'s `ensures` for `SetRole` says the target has the new role and the member count is the
same. It doesn't say the other members are unchanged, so code that also promoted the author
to Owner would still verify. Same for `RemoveMember`: ids are pinned, roles of the remaining
members are not. The current code is right (the property test
`policy_attacks::random_logs_keep_the_rules` checks it in plain Rust), but "proven" should mean
the spec says it.

**Fix.** `t.members@ == s.members@.update(m, Member{id: member, role})` and
`t.members@ == s.members@.remove(m)`; similarly assert `t.members@ == s.members@` for Content,
Settings and Rekey (already there via `same_members`).

### SEAL-04 (Medium, core): one witness can fake freshness

`TrustPolicy::verify` returns `witnessed_at` = the newest timestamp among counted cosignatures.
With quorum 2 of 3, the server serves an old checkpoint that two honest witnesses cosigned long
ago plus a fresh cosignature from one colluding witness, and `witnessed_at` looks current: the
freeze defence (and the fix for SEAL-01) is beaten by fewer than quorum witnesses. Test:
`core_attacks::freshness_needs_a_quorum_not_one_witness`.

**Fix.** Return the quorum-th newest timestamp (sort counted timestamps descending, take index
`quorum - 1`). The caller must also compare with its own clock and treat a timestamp more than
a few minutes in the future as invalid.

### SEAL-05 (High, core): the whole account rests on one password

Each account has one signing key and one KEM key, shared by all its devices, sealed under a key
derived from the OPAQUE export key. OPAQUE protects the password from the network and from a
passive server, but **a malicious server holds the OPAQUE record and the sealed bundle, so it
can run an offline dictionary attack** at the cost of one Argon2id (64 MiB, t=3) per guess. A
weak or reused password gives the server every key of the account and therefore every space
the account is in. On top of that:
* there are no device keys, so a lost or stolen device can't be revoked;
* a password change "doesn't change keys", so anyone who ever had an old password and an old
  bundle keeps access forever;
* `IdentityRecord` has no rotation, so a leaked account key can never be replaced.

**Fix (pick and write down).** At minimum: enforce a strong password at sign-up (zxcvbn score 4,
or a generated passphrase), and say plainly in the UI that the password protects the files
against the server. Better: passkey with the PRF extension as the primary unlock (no offline
attack), and per-device keys under a signed device list (memo Idea 2), so devices can be
revoked. Add an identity rotation entry (new keys signed by old keys, logged, re-wrapped
spaces) before the first customer, because the format is hard to change later.

### SEAL-06 (Medium, core): small-order Ed25519 keys

libcrux's `ed25519::verify` accepts the neutral element as a public key, and with `R =
neutral, S = 0` every message verifies. A self-signed `IdentityRecord` with such a key passes
`verify()`. Anyone (including the server) can then write entries "by" that identity. Tests:
`core_attacks::ed25519_rejects_small_order_key_universal_forgery`,
`core_attacks::identity_record_with_small_order_key_is_rejected`. (`S + L` malleability is
correctly rejected.)

**Fix.** Reject the eight small-order points and non-canonical point encodings wherever a key
is accepted from outside (`IdentityRecord::verify`, `NoteVerifier::new`/`from_vkey`, and in
`crypto::verify` itself as a guard), as libsodium does.

### SEAL-07 (Medium, server): ACL changes taken on the client's word

DESIGN section 7: membership appends "include plaintext ACL change for membership ops (server
can't read the body)". If the server applies whatever plaintext change any member sends, an
editor or viewer can re-admit a removed member (or add anyone) to the server ACL. That member
still lacks new keys, but can fetch every new ciphertext and blob, which defeats the "server
stops serving removed members" layer and helps SEAL-01-style attacks by a non-server attacker.

**Fix.** The server keeps its own role table from previous plaintext claims and accepts a
membership change only from an account it records as owner (mirroring the policy), refuses
appends from viewers, and has contract tests for each case.

### SEAL-08 (Medium, core): wraps aren't checked against each other

The policy checks that the *recipient id list* equals the members. Nothing makes the wrap
ciphertexts agree: an owner device (buggy or compromised) could wrap different epoch keys to
different members, or wrap the right key under the wrong recipient's KEM key. Recipients can't
check each other's wraps.

**Fix.** Put a key commitment `H("sealstone/v1/epoch-key", space, epoch, k_epoch)` in the signed
body of every `Create`/`RemoveMember`/`Rekey`; every recipient checks its decrypted key
against it (and rejects the space as unsafe if not). Bind each wrap's KEM context to `(space,
epoch, seq, recipient sign_pk, author sign_pk)`.

### SEAL-09 (Low, core): body AAD

DESIGN section 6 says `seal(epoch body key, postcard(Op), aad)` without saying what `aad` is.
Use the postcard encoding of the header without `body` and `sig` (space, seq, prev, author,
epoch, wraps hash), so a body can't be decrypted in any other context even before the signature
check.

### SEAL-10 (High, known; web + core): code delivery

Already in DESIGN section 9. Everything else in this list assumes the browser runs the genuine
bundle; a malicious server can serve a different one to one user. Recommended steps, best
value first: (1) serve the static bundle from a separate origin the deployment controls (it can
be a plain static host or CDN) and keep the API origin separate, so an API compromise alone
doesn't change code; (2) a strict CSP (`default-src 'none'; script-src 'self'
'wasm-unsafe-eval'` with hashes; `connect-src` only the API; `frame-ancestors 'none'`;
`base-uri 'none'`; `require-trusted-types-for 'script'`) and SRI on every script and the WASM
file; (3) reproducible builds with the release hash published in the Sealstone log as its own
leaf type, and a service worker that pins the installed hash and shows "a new version is
available, published at log index N" instead of updating silently; (4) state the remaining
limit in the README and UI. The test thread will check (2) and (3) in the browser.

Update, 2027-01-01: the browser extension ([EXTENSION.md](../EXTENSION.md)) closes this for
an account whose devices all use it (and, for a shared folder, whose members all do). All of
the app's code is inside the extension, so the server has no code to swap there; it is built
reproducibly, release hashes are published in `docs/extension-releases.txt`, and store updates
can be required to carry a signature from a key kept off the store account. Any device on the
website stays open to this finding and holds the same keys, so the row stays open.

### SEAL-11 (Low, core): fast KSF feature

`auth::TestSuite` (OPAQUE with no password hardening) is compiled whenever feature
`test-fast-ksf` is on, not only under `cfg(test)`. If any shipped crate enables it (for
example the server's dev-dependencies leaking through feature unification), the type exists in
the release and one wrong generic parameter makes passwords free to guess. CI will check
`cargo tree -e features` for the release builds.

### SEAL-12 (Low, web): unlock key in sessionStorage

Any script on the origin reads `sessionStorage`. Prefer a non-extractable WebCrypto AES key in
IndexedDB that wraps the bundle key, so even an injected script can only use the key while the
page is open, not copy it.

### SEAL-13 (High, core): any member can end everyone's access to a space

`SpaceView::check_and_apply` looks up the epoch key (`key_for`) **before** it checks that the
author may write at all, and treats "no key matches this entry's `key_commit`" as "my access has
ended" (`Skip::NoKey` sets `access_ended_at` and every later entry is ignored, silently). A
correctly chained, correctly signed entry is all it takes, and any member can append one
because the server can't read bodies. Three variants, each with a test in
`crates/attack/tests/space_attacks.rs`, all reproduced against `b31d840`:

1. A **viewer** appends an entry at the current epoch with a wrong `key_commit`: every device,
   including the owner's, sets `access_ended_at` and stops reading the space.
2. A viewer appends an entry claiming epoch + 1: nobody has that key, same result.
3. An **editor** wraps its own key to everyone with a matching commitment for epoch + 1.
   `key_for` stores it in `verified` before the rules reject the entry; the owner's real
   rotation later fails the commitment check, and everyone's access ends.

Related: `try_take_keyring` collects up to 16 candidate keys per epoch from wraps in **any**
entry by **any** author, so a member can also fill the 16 slots with junk before the real wrap.

**Fix.** Order the checks so only entries that could legitimately change keys can affect keys:
signature, then the author's role in the current policy state (from the plaintext header), then
keys. A key-commit mismatch at an epoch the device already holds is `Bad` (skip), never `NoKey`.
An unknown epoch is only `NoKey` if the author is an owner and `epoch == current + 1`. Insert
into `verified` only after the entry is accepted by the policy, and take candidates only from
wraps in entries by current owners (or the creator, or the adder in `AddMember`). Show
`access_ended_at` to the user with its reason, and don't treat it as final until a later valid
entry by an owner confirms it (a removed member still can't read anything new either way).

### SEAL-14 (Low, core): spoofable names

`check_name` rejects `char::is_control` (category Cc) but not format characters (Cf) such as
U+202E RIGHT-TO-LEFT OVERRIDE, U+2066..2069 isolates, U+200B zero width space, U+FEFF, or line
separators U+2028/2029. "invoice\u{202E}fdp.exe" shows as "invoiceexe.pdf". Also no Unicode
normalization, so "é" and "e\u{301}" are two different names that look the same (the duplicate
check uses `to_lowercase` only). **Fix:** reject Cf/Zl/Zp characters and require NFC. Test:
`space_attacks::file_names_reject_bidi_and_invisible_characters`.

### SEAL-15 (Medium, web): adding a member needs the log check

`Writer::add_member` checks the identity's self-signature but not its place in the log (the
`log_index` field is carried, not checked). The web app must fetch and verify the inclusion
proof under a witnessed checkpoint before calling it, and must refuse if it can't. With
SEAL-01 open, even that doesn't show the record is the only one for the username, so the UI
should show the safety number on first share.

### SEAL-16 (Low, core): one witness can stop verification

Since `ceb4bda`, `TrustPolicy::verify` returns an error as soon as **any** counted witness's
cosignature is dated more than `MAX_CLOCK_SKEW_SECS` in the future. A single faulty or hostile
witness (below quorum) can then make every checkpoint unusable for every device, which turns a
minority witness into a kill switch. **Fix:** ignore that witness's cosignature (don't count it)
and report it, and fail only if the remaining witnesses don't reach the quorum. Test:
`core_attacks::one_future_dated_witness_does_not_block_a_quorum`.

### SEAL-17 (High, core): unconfirmed entries count as real

`Session::sync_space` applies every entry the server sends. Entries whose log index is past the
current checkpoint are only counted as "pending" in `space_status`; they are shown, used as the
head for the next write, and their wraps are taken. The server can keep a user on a private fork
for as long as it likes by giving the fork's entries indices past each new checkpoint, so the
witnesses never see it. Combined with SEAL-01 this is how the hidden-removal attack lands: Bob's
upload "succeeds" although its entry never reaches the log. Test:
`dishonest_server::unconfirmed_entries_are_not_built_upon`.

**Fix.** Keep unconfirmed entries out of the view (or show them as "not yet confirmed" and
never build on them). `append` must wait for its own entry to be proven in a checkpoint
witnessed after the append before calling the write done, and must not upload blobs for a
write until the space head it builds on is confirmed under a fresh checkpoint (plus the SEAL-01
map proof). Raise an alarm if an entry stays unconfirmed past `max_age_secs`.

### SEAL-18 (Medium, core + web): no memory between sessions

A `Session` starts with `checkpoint: None` and empty `contacts`. Within a session, rollback and
key changes are caught (tests pass); across sign-ins the server can serve an older checkpoint
(still inside `max_age_secs`) or a different key for a contact the user already shared with.
**Fix.** Export/import the last verified checkpoint and the pinned contacts (and each space's
last verified head) so the web app can keep them in IndexedDB, and require consistency from the
stored checkpoint on every sign-in. Test: `dishonest_server::rollback_across_sessions_is_refused`.

## Proof review (policy at `52477c6`)

What I checked, independently of the core thread:

* **The spec says what PROOFS.md says.** Items 1 to 9 match the `ensures` clauses of `genesis`,
  `apply`, `skip`, `apply_or_skip` and `replay`. Since `52477c6`, SetRole and RemoveMember pin
  every other member exactly (SEAL-03 closed).
* **No escape hatches.** Zero `assume`, `admit`, `external_body`, `external_fn_specification`
  or `assume_specification` in `crates/policy` (CI now fails if one appears).
* **The spec rules out realistic bugs.** My own 10 mutations (`crates/attack/proofs/mutations.sh`,
  separate from the core thread's 4) are all rejected by verification, and the script checks the
  failure is a *verification* failure, not a compile error: SetRole ignoring the requested role,
  an editor adding members, content at any epoch, Rekey without the recipient check, Settings by
  an editor, no seq check, removal without the epoch check, skip dropping members, genesis at any
  seq, a non-member acting.
* **The running code is the proven code.** `crates/core/src/space.rs` calls
  `sealstone_policy::{genesis, apply, skip}` directly; there is no second copy of the rules. The
  plain-Rust property tests and the `policy_replay` fuzz target run against the erased build and
  agree with the spec.
* **What it rests on.** Verus and Z3 4.16.0 being sound, and the erasure of ghost code by the
  `vstd` macros being faithful. See SEAL-19: the verifying Verus and the compiling `vstd` are
  different snapshots. The interning of signing keys to `u64` ids, the mapping of decrypted ops
  to `Action`s, and everything cryptographic are outside the proof (tested only), as PROOFS.md says.

### SEAL-19 (Low, core): two Verus versions

`scripts/verify-proofs.sh` uses Verus built from `main` (2026-12-30); `cargo build` compiles the
same file through `vstd = "=0.0.0-2026-12-27-0304"` from crates.io. Ghost-code erasure is done
by the macro version in the build, which is not the one that verified the file. Pin the Verus
source revision that matches the `vstd` version (CI reads `.verus-rev`), and bump both together.

### SEAL-20 (Low, core): mutation check can pass vacuously

`verify-proofs.sh` treats any non-zero exit of `verus` on a mutant as "caught". A mutation that
no longer compiles (after a refactor) or a broken Verus install would count as caught. Require
the output to show `N verified, M errors` with M > 0, as `crates/attack/proofs/mutations.sh` does.

## Server review (branch `claude/project-thread-z0pnj8` at `26dfec3`)

Good: OPAQUE with fake records for unknown names, single-use login attempts bound to purpose and
session, re-authentication plus an account-key signature for password change, recovery signed by
the account key, hashed session tokens in a `__Host-` cookie with SameSite=Strict, CSRF header +
Origin + Sec-Fetch-Site checks, per-route body limits, row locks on the space head, the server's
own ACL with owner-only membership changes and no appends from viewers (SEAL-07 closed),
content-addressed blobs with quota reserved in the same transaction.

### SEAL-21 (Medium, server): sign-in lockout by anyone

`opaque_login_start` counts every start as a failure until a finish succeeds, and after 10 in
15 minutes refuses that username for everyone. An attacker who knows a username can keep that
person locked out forever with 10 requests every 15 minutes, spread over a few IPs. OWASP
advises against hard per-account lockout for this reason. Because OPAQUE gives no offline
attack, online guessing only needs to be slow, not stopped: count failures per (username, IP
prefix), keep a slower global per-username limit with exponential backoff instead of a hard
lock, and let devices that signed in successfully before (a device cookie, per OWASP's "device
cookies") skip the shared limit.

### SEAL-22 (Medium, server + web): logout would erase the device

`logout` sends `Clear-Site-Data: "cache", "storage"`. In the SEAL-05 design the device secret
lives in IndexedDB, so signing out would destroy the device and force a new device approval or
the recovery code every time. Either keep storage and drop only the session's keys in the app, or
offer two actions: "Sign out" (keeps the device) and "Remove this device" (clears storage and
deletes the device's bundle on the server).

### SEAL-23 (Low, server): Trusted Types

Add `require-trusted-types-for 'script'; trusted-types 'none'` (or a named policy if the app
needs one) to `WEB_CSP`, so a DOM XSS sink can't take a string.

### SEAL-24 (Low, server): recovery start

`/recovery/start` is unauthenticated and answers 404 for unknown names, so it confirms which
usernames exist (rate-limited, and sign-up reveals it too, so Low). Each call also inserts a
challenge and trims the account's pending challenges to 4, so repeated calls can evict the
owner's in-progress password-change challenge. Keep recovery challenges in their own budget, and
answer unknown names with a fake challenge and a random bundle of the right size.

## Witness review (branch `claude/project-thread-tcggqc`)

Read: `crates/witness` (lib, store, server, config, main) and `crates/witness-rules`.
Verus: 17 verified, 0 errors locally. Two extra mutations of my own (drop the
proof check in spec and code together; drop the `max` on timestamps) were
both caught (2 errors, 1 error). The running witness calls `rules::decide`
directly and computes `proof_verifies` from the *stored* size and root, never
from the request, which is what the proof's `proof_sound` assumption needs.
The store refuses rollback with SQLite triggers, opens exclusively, and
`init` refuses to overwrite. Key files are written 0600 and refused if
group/world readable. 12 tests pass.

What the proof does not cover: `verify_consistency` itself (tested and
fuzzed, not proven), parsing and signature checks before `decide`, and an
operator restoring an old disk image (documented).

### SEAL-25 (Low, design constraint): extension lines
Two checkpoints with the same size and root but different extension lines
are both cosigned (equal sizes, equal roots, empty proof). Today clients
reject extension lines, so this is harmless. If SEAL-01's map root were put
in an extension line, the server could get honest witnesses to cosign two
different maps for one tree. Put the map root in a leaf (as proposed).

### SEAL-26 (Low): timestamps stuck in the future
`decide` cosigns with `max(now, stored.timestamp)`. If the witness clock once
ran ahead (say a day), every later cosignature carries that future time and
clients reject it as future-dated (with SEAL-16, the whole checkpoint) until
real time catches up. Fix: refuse (503) and log loudly when
`stored.timestamp > now + 300`, rather than signing a future time.

First checkpoint is trust-on-first-use (spec behaviour); install docs should
say to start a witness before the log has history, or seed it from a known
checkpoint.

## Web review (branch `claude/project-thread-qtq18o` at `8674395`)

Good: keys and the core live only in a dedicated worker; the page gets display
data. Fetch is same-origin, `redirect: error`, `no-store`, CSRF header on
writes. Downloads are always `application/octet-stream`; previews only for
raster images (no SVG) and text shown as a text node. The trust policy is
compiled in and quorum 0 is refused by the core. The inline boot script is
moved to a file with SRI.

SEAL-15 is still present in core `Session::share`: the record is proven at
the index from `lookup`, but `add_member` is given `log_index` from a second,
unproven fetch. Owner: core.

### SEAL-27 (Low): server text in the trusted UI
`ClientError::Refused { message }` shows the server's message as is. A lying
server can put instructions in Sealstone's own UI ("your key is compromised,
re-enter your recovery code at ..."). Map known codes to local strings and
show a generic text with the code for anything else.

### SEAL-28 (Low): dev trust file in release builds
`build.rs` falls back to `trust.dev.conf` when `SEALSTONE_TRUST` is unset. It
fails closed at run time, but a release build should refuse to build
(`PROFILE=release` without `SEALSTONE_TRUST`), so a broken bundle never ships.

## Re-check of core `396f466` / `ed0f2ba`

The dishonest server was rebuilt from the new reference server (all old
lies kept, plus `push_raw` and `publish_map_skipping`). Now caught: hidden
removal (Bob's write on a frozen view fails), a logged second identity with
an honest map, unconfirmed (shadow) appends (the writer gets an error and
nobody applies them), and rollback across sign-ins via `import_trust`.
Three new fuzz targets: `map_proof` (soundness against a real map),
`auditor`, `local_state` (trust state, device state, recovery and approval
codes); 40 s each, clean.

### SEAL-29 (High, core + witness): the map is not audited
DESIGN.md says auditing witnesses replay the log with `map::Auditor` and
refuse bad checkpoints, but the witness (branch tcggqc) is a plain C2SP
witness and nothing else calls `Auditor`. The client trusts the map root in
the last leaf. So a server can log a second identity for "omar" and publish
a map built as if omar's real record were not there: Sara's `share`
succeeds and wraps the space key to the server's key
(`lying_map_for_a_second_identity_is_refused`, ignored, fails when run).
The self-check that would catch it, `Session::check_own_identity`, is only
called by a test.

Fix, both halves:
1. Witness: an auditing mode that fetches `/log/leaves` from its last size,
   replays them with `map::Auditor`, and refuses (422, kept as evidence) a
   checkpoint that breaks a rule or does not end on the right MapRoot. The
   trust policy should mark which witnesses audit, and the client should
   require at least one auditing cosignature in the quorum (ideally the
   quorum itself).
2. Client: run `check_own_identity` on every sign-in and resume and with
   `sync_all`, and stop with a clear warning if it fails.

### SEAL-29 re-check (core `1785ad7`)
`TrustPolicy::with_auditors` plus `audit_quorum`; `sync_all` now runs
`check_own_identity`. Tests: with an auditing witness (w0 replays with
`map::Auditor`) the lying map is refused; without one, the victim's own
device notices at its next sync; an audited honest server works. All pass.
Still needed before "ready": the witness's auditing mode (witness thread),
and production builds that refuse `audit_quorum = 0` (web thread's build
config). `TrustPolicy::new` defaults to no auditors, so this is easy to get
wrong; I'd rather the core refuse a policy with no auditors outside tests.

## Server review, second pass (branch `claude/project-thread-z0pnj8` at `92c9c46`)

Read: devices.rs, logmap.rs, log.rs, spaces.rs (`confirmed`), session.rs
(`Device`), events.rs, tlog.rs, checkpoints.rs. Server tests pass on
Postgres 16. SEAL-21..24 fixes re-checked in the code.

Holds: device requests are per session, collected once, registered only
with the account-key proof and in one transaction; removing a device
cascades to its sessions. `LogMap` replays and re-checks the stored log,
applies leaves to a copy and swaps it in only on commit, and every batch
ends on a MapRoot. Proofs and leaves are limited to the newest *served*
(witnessed) size. Appends answer only once a served checkpoint covers them.
Event streams need a device session, check Origin, filter by membership and
end with the session.

### SEAL-30 (Medium): the user directory is public
`GET /log/leaf` and `/log/leaves` need no session. Identity leaves carry
usernames and public keys in clear, so anyone can list every account,
which defeats SEAL-24's decoy recovery answers. Require a session or an
auditor credential (per-witness token) for both. Longer term: VRF-derived
map keys and committed (not clear) usernames in identity leaves, as CONIKS
and Google Key Transparency do.

### SEAL-31 (Low): password-only sessions
A session that has the password but no approved device can `GET /devices`
(device names) and can fill the five pending request slots from five
sessions, blocking the owner's new browser for ten minutes. Require a
device for the list; let a new request evict the oldest pending one.

## Browser run (server `cf2054c` + web `8674395`, headless Chromium)

`tests/e2e/stack.sh` brings up Postgres-backed server, one witness and the
web build with that stack's trust policy; `tests/e2e/boot.js` checks the app
renders under the real CSP with no console errors. It fails today:

### SEAL-33 (High, availability)
`require-trusted-types-for 'script'; trusted-types 'none'` (the SEAL-23 fix)
blocks `new Worker(url)` (main.rs panics, blank page) and the loader's
`importScripts`. Fix: one named policy ("sealstone") allowing only the
same-origin worker URLs, in the page and the loader; CSP
`trusted-types sealstone`. No TrustedHTML sinks were seen with TT relaxed.

### SEAL-34 (High, functional)
With TT removed, the worker loads but `onmessage` is set only after the
async `wasm_bindgen` init; messages posted before that are dropped, so the
first command never gets an answer. Queue early messages in the loader (or
a "ready" handshake).

Also: Chrome ignores `integrity` on `modulepreload` links; SRI must be
carried by the script tags and imports themselves.

### SEAL-35 (Low, web, defense in depth): `template_ok` bypasses
The `default` Trusted Types policy (web `src/trusted.rs`) checks raw text,
but the HTML parser normalises first. Each of these passes today and would
run script if data ever reached `innerHTML`:

```text
<a href="java&#x61;script:alert(1)">x</a>
<a href="java&Tab;script:alert(1)">x</a>
<a href="java	script:alert(1)">x</a>        (a real tab)
<img src=xonerror=alert(1)>             (a real form feed)
<img src=x
onerror=alert(1)>               (a real CR)
```

Fix: refuse `&` inside tags, treat every HTML whitespace and `/ " '` as a
separator before `on`, strip tab/newline/CR before scheme checks; or allow
only the attribute set Leptos templates use.

### SEAL-37 (Low, web, defense in depth): comment endings

`template_ok` treats everything from `<!--` to the next `-->` as a comment. The
HTML tokenizer also closes a comment at `<!-->` and `<!--->` (abrupt closing of
an empty comment) and at `--!>` (incorrectly closed comment). A string that
starts with one of those, then an image tag with an `onerror` attribute, then
`-->` passes the filter, and Chromium's template parsing yields the image with
its handler (checked in headless Chromium, Dec 30). Only matters if
attacker-controlled text ever reaches an HTML sink, which Leptos templates
don't do; the default policy is the backstop for exactly that case.
Fix: accept a comment only when its body holds no `>` and isn't empty or `-`.

### Browser run, Dec 30 (tests/e2e/flows.js)

Against server main `f2c8bd1`, an auditing witness and web `9a4879a` under the
real CSP with Trusted Types: 20 checks pass (sign-up with recovery-code
confirm, upload/download, shared space, identity proven before adding, the
member decrypts, reload keeps the session, a new browser sees nothing before
approval, approval by code, a wrong code hands over nothing, a removed member
loses the space and never sees files added later, no console errors).

## Fresh review, Dec 31

An independent review of main `dd70045` (REV-01 to 22; REV-n is SEAL-(53+n)
here). Rows are added here as their fixes land. Numbers without a row are
findings whose fixes are still in progress.
