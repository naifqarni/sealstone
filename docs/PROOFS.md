# What is proven, what is tested, what needs experts

This file is the honest account. "Proven" means a machine checked it for
every possible input; "tested" means we ran examples.

## Machine-checked (Verus)

`crates/policy` is the rulebook every device runs on every space entry.
Verus proves, for **every** state and **every** entry, that `apply` and
`genesis` meet their `ensures` clauses (run `scripts/verify-proofs.sh`;
current result: 42 verified, 0 errors):

1. **Well-formedness is kept**: member ids stay unique and at least one
   owner always exists. Nobody can lock everyone out by demoting or removing
   the last owner.
2. **Only members act** (or a member's own new keys, replacing them), and entries are numbered one after another.
3. **Only owners change who is in a space, their roles, or its keys**, except that a member may swap in their own new keys.
4. **Removal is clean**: the removed member is not the person removing them
   (so the remover can't keep the new key while leaving), is gone afterwards,
   every other member stays, the epoch goes up by exactly one, and the new
   key is wrapped to **exactly** the remaining members: none left out, nobody
   extra, nobody twice.
5. **Key rotation** (Rekey) also goes to exactly the current members.
6. **Adding a member** wraps the current keys to that member alone.
7. **Viewers never write**: content needs owner or editor; space settings
   need owner; both must use the current epoch.
8. **Epochs never go back**, and change only through Remove, Rekey or ReplaceMember.
9. Replaying a whole log yields a well-formed state.
10. **Skipping** a refused entry uses up its number and changes nothing else (`skip`, `apply_or_skip`); devices use exactly this step.
11. **Role changes and removals touch only the named member**: everyone else keeps their place and role.
12. **Replacing a member's keys** (ReplaceMember) needs a valid chain of identity versions (`successor`) and is done by an owner, or by the new keys themselves, and then, if the recovery code was used (`recovered`), only where the old keys were an owner; the old keys are gone afterwards, the new ones hold the same role in the same place, nobody else changes, the new keys were not already a member, the epoch goes up by one, and the new key goes to exactly the members after the swap.

The script also runs **mutation checks**: it plants eight realistic bugs
(allow self-removal, skip the recipient check, let viewers write, allow
demoting the last owner, let anyone replace a member, allow replacing with
keys that are already a member, skip the successor fact, let a recovered
account back in by itself) and requires Verus to reject each one, which shows
the specification really constrains the code.

Trusted for this result (build: put Verus's `target-verus/release` on PATH and set `VERUS_Z3_PATH`): Verus itself, Z3 4.16.0, and Rust compiling the
erased code faithfully. Verus was built from its main branch (snapshot of
2026-12-30); normal builds use `vstd` 0.0.0-2026-12-27 from crates.io, which
contributes no runtime code beyond the prelude.

What the proofs do *not* cover: the glue in `crates/core/src/space.rs` that
turns decrypted entries into policy steps and picks keys, and the identity
version rules in `identity::check_successor` (both tested, see below).
ReplaceMember's two facts, `successor` and `recovered`, are computed by
that glue from the signed chain; the proof shows the policy is safe given
them (SEAL-43).

### The witness's decision rule (`crates/witness-rules`)

`scripts/verify-witness-proofs.sh` (current result: 18 verified, 0 errors;
7 planted bugs, each caught). Verus proves, for **every** stored state,
request and clock value, that the rule `sealstone-witness` runs:

1. follows c2sp.org/tlog-witness exactly (400 / 409 with our size / 422,
   in the spec's order), and refuses (503) rather than sign a timestamp more
   than 5 minutes ahead of its clock;
2. **never cosigns a fork**: over any sequence of requests, every tree it
   cosigns has all the leaves of every tree it cosigned before, so two
   different histories of one log can never both get its cosignature;
3. never lets cosigned sizes or timestamps go backwards.

Assumed for (2): an accepted RFC 9162 consistency proof means a prefix
(true unless SHA-256 collides; the check itself is tested, not proven), and
the stored state isn't rolled back behind the witness's back (the SQLite
store refuses to shrink or delete it, but can't stop an operator restoring
an old disk). The witness's optional auditing mode only adds refusals, so it
can't weaken (2).

## Verified by others (we rely on it)

All cryptography comes from Cryspen's **libcrux**, whose implementations
are formally verified (HACL* in F*, and hax): Ed25519, X-Wing / ML-KEM-768,
X25519, XChaCha20-Poly1305, SHA-256, HKDF. OPAQUE comes from `opaque-ke`
(audited by NCC Group), built on `curve25519-dalek` and `argon2`.

## Tested, not proven

* RFC 9162 Merkle proofs: generation and verification, checked against the
  Certificate Transparency test vectors, every tree up to 40 leaves, and
  tampering cases.
* C2SP signed notes, checkpoints, cosignatures, witness request bodies:
  round trips, forged and duplicated witness signatures, wrong origins.
* Witness and transparency log (`crates/witness`, `crates/tlog`): one test
  per tlog-witness rule, concurrent requests, restart and rollback guards,
  random mutation fuzzing (a mutated request never gets a dishonest tree
  cosigned), node-store proofs identical to `core::merkle` for every pair of
  sizes up to 70 and random trees, and interop in both directions with Go's
  reference code (`interop/run.sh`: x/mod/sumdb/tlog, torchwood,
  litewitness). ML-DSA-44 cosignatures match vectors made with Go's
  crypto/mldsa.
* Space logs: dropped, reordered, replayed and altered entries; forged
  authors; outsiders, viewers and removed members writing; bad removals;
  folder rules (no cycles, unique names, trash and purge).
* File encryption: chunk reordering, truncation, swapped blobs, early end.
* OPAQUE sign-up and sign-in, wrong passwords.
* Device keys: a bundle needs both the device secret and the password key;
  approval codes change when the key, name or username changes; a wrong
  code or a swapped key is refused; removed devices can't open the
  account; password change and recovery keep other devices working.
* Identity versions and key rotation: each rule of `check_successor`
  (wrong version or prev, account key changing recovery keys, recovery
  not changing them, removal without new keys, forged signatures); the
  map refusing a bad version; a ReplaceMember forged by someone else, or
  done by a non-owner for someone else, is skipped; after a rotation the
  old keys read nothing new; rotation, device removal, recovery with and
  without the other devices, a stale session noticing, an owner swapping
  in a member's new keys, and a server serving an old version (refused).
* Verifiable map: proofs of presence and absence, forged values, keys off
  the path, duplicate usernames, forks and gaps, wrong map roots.
* A dishonest reference server (`crates/core/tests/client_flow.rs`, and
  the attack thread's `crates/attack`): dropped and hidden entries, a
  swapped identity, a private fork, a forked log, rollback between visits.

Candidates for proofs next: Merkle verification soundness (relative to a
collision-resistant hash), the folder-tree rules (no cycles), and chunk
framing.

## Needs outside experts

* A cryptographic design review of the whole protocol (key wrapping,
  commitments, recovery, sessions), by a firm that does this for a living.
* Penetration testing of the server and web app.
* Formal analysis of the protocol as a whole (for example with Tamarin or
  ProVerif); the proofs above cover rules, not the protocol.
* Review of the web-delivery gap (the server serves the app's code).
* Open gaps we know: the server learns membership from its ACL; whoever
  has the recovery code can take the account over (visible, not
  prevented).
