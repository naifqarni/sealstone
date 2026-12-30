# Formal analysis of the Sealstone protocol (Tamarin)

These models check the protocol as a whole: what an attacker who runs the
server can do across accounts, devices, recovery, shared spaces and the
witnessed log. `docs/PROOFS.md` covers the rules inside one component
(Verus); this covers how the components work together.

Tool: Tamarin prover 1.10.0 with Maude 3.5. ProVerif was not used (it
could not be downloaded in the environment where this was done). Run
everything with `formal/run.sh [seconds per lemma]`; one lemma at a time
needs up to about 6 GB of memory. All 25 checks finish in about 4 minutes
on 4 cores. For an `exists-trace` lemma, Tamarin's "verified" means it found
the trace: for the two lemmas marked "attack found", that trace is the attack.

Analysed: `main` at 3c0a7ee, plus core PR 12 (suspending recovered
members). PR 15 (v2 entries: only the new epoch key wrapped to existing
members, membership changes public and signed) changes nothing modelled
here; see "Not covered".

## Results

"Proven" means Tamarin checked the statement for every run of the model,
with any number of sessions, unless a bound is named.

### 1. Witnesses and split views (`witnesses.spthy`)

| Lemma | Result |
|---|---|
| honest_witness_no_fork | proven (restates the Verus rule) |
| no_split_view_without_collusion (quorum 2 of 3, and 3 of 3) | proven |
| split_view_with_one_colluder (quorum 2 of 3) | **attack found** |
| no_split_view_with_two_colluders (quorum 3 of 3) | proven |

**Finding F1 (design claim wrong).** DESIGN.md section 1 says the design is
safe "as long as fewer than `quorum` of them collude with the server". That
is false. With 3 witnesses and quorum 2, one colluding witness is enough:
it cosigns both histories, and each honest witness cosigns only the one it
was shown. Two devices then accept different logs (and different maps:
"sara" has the server's key for Alice, her own key for Sara). The correct
rule (pigeonhole, and the model agrees on the cases checked): two views
can be split only if the colluders number at least `2 * quorum - n`, where
n is the number of witnesses. So safety needs fewer than `2q - n`
colluders: q = n tolerates n - 1, q = 2 of 3 tolerates none, and a quorum
of half the witnesses or fewer can be split with no colluder at all
(TrustPolicy accepts such a policy today). The same holds
for `audit_quorum`. Fix: state the rule in DESIGN.md, and have
`TrustPolicy::check` (or the build) warn when `2q - n < 2`. Gossip between
devices (comparing checkpoints) is the other standard defence.

### 2. Account keys (`account_keys.spthy`)

Attacker: runs the server, knows **every** password key (it can guess weak
passwords offline against OPAQUE), chooses every request and bundle a
device sees. Devices and codes can be compromised at any time.

| Lemma | Result |
|---|---|
| only_own_devices_approved | proven: the server can't get its own device approved; the approval code binds the requesting key |
| account_keys_secret | proven: any account key, current or older, reaches the attacker only from a device or a recovery code that was given it |
| rotation_heals | proven: a device compromised before a rotation that removed it learns nothing about the new keys |
| recovery_heals | proven: after recovery, even with the old code and every old device leaked, only the new browser and the new code hold the new keys |

Bounds and simplifications: each device rotates at most once (other
devices rotate more times); device state may be reused after rotation
(more than a real device does). The map is left out on purpose, which only
makes the attacker stronger; its one input (the recovery key a version
shows is the person's own) is proven in part 3.

### 3. Identity versions in the map (`identity_map.spthy`)

Bounded: up to three versions per account (every two-step story: rotate
then recover, a thief's change then the owner's recovery, two recoveries).

| Lemma | Result |
|---|---|
| recovery_key_only_from_owner | proven: only the recovery code changes the recovery key (SEAL-41's rule); stolen devices can't |
| map_keys_are_owners | proven: every logged account key was made by the person, unless their keys or code leaked; so a forged bundle is refused by a device that checks the map |
| recovery_locks_out_old_secrets | proven: after the owner's recovery is logged, every later version is signed by secrets made at or after it |
| takeover_then_recovery | trace found (expected): a thief with a device can take the account, and the owner's code still takes it back |

The first attempt at recovery_key_only_from_owner found a trace, but it was
a slip in the model (the "person owns the name" test compared only the
account key), not in the design.

### 4. Removing a member while the server shows a stale view (`spaces.spthy`)

| Lemma | Result |
|---|---|
| new_key_secret | proven: the removed member never gets the new epoch key |
| stale_view_leaks_new_file | **attack found** |
| no_leak_after_max_age | proven: the leak window closes one `max_age` after the removal |

**Finding F2 (Medium, confidentiality).** Alice removes Omar; the removal is
logged and witnessed. Bob's device has not fetched a checkpoint since.
When Bob uploads a file, the server answers `/log/checkpoint` with the last
checkpoint from **before** the removal. It is still fresh (its
cosignatures are younger than `max_age`), it extends what Bob saw, and the
space's head in its map matches Bob's view, so Bob's device encrypts the
file key under the old epoch key and uploads chunks and entry. Bob is told
afterwards that the change was not confirmed, but Omar (with the server)
already has the entry and chunks and can read the file. The same window
lets the server show an old identity of someone who just rotated "leaked"
keys, so others keep wrapping to the leaked key.

The window is `max_age`: 3600 s by default on the server
(`SEALSTONE_WITNESS_MAX_AGE_SECS`), 86400 s in `crates/web/trust.dev.conf`.
SEAL-01's attack 1 is therefore only bounded, not closed.

Fix (standard practice: a write must be based on a recent view): the
server already has witnesses re-cosign every 60 s (`publish::REFRESH_SECS`),
so require a much shorter age for anything that encrypts to a key set or
picks recipients (content writes, adds, removals, rekeys, identity
lookups before sharing), for example 3 to 5 minutes, and keep `max_age`
for reading. That shrinks the window from an hour to minutes without new
round trips. A concurrent write that genuinely races a removal remains
readable by the removed member, as in every group protocol (MLS too).

## What is assumed (not proven here)

* Perfect cryptography: signatures can't be forged, encryption hides
  everything, hashes don't collide, X-Wing and XChaCha20-Poly1305 behave
  as ideal primitives (their implementations are libcrux's, verified by
  Cryspen). Key commitment (`key_commit`) is assumed to work.
* OPAQUE is not modelled; the attacker simply gets every password key,
  which is stronger than what OPAQUE allows.
* The web app's code is honest (SEAL-10: the server serves it).
* The person compares the device approval code honestly, and a recovery
  code is typed only into the person's own browser.
* Parts 2 and 3 assume one map that all devices see (honest witness
  quorum as in part 1). Part 4 abstracts membership to "before" and
  "after" one removal.

## Not covered (left for more work or outside experts)

* Unbounded identity histories in part 3 (the bounded model covers three
  versions; an inductive proof didn't finish in the time available).
* The space log glue (`space.rs`) beyond one removal: adds, role changes,
  `ReplaceMember` with recovered members (SEAL-44, PR 12), v1/v2 entry
  formats (PR 15), skips. The Verus proofs cover the rules; the glue that
  turns entries into rule steps is still only tested.
* Agreement of honest members on membership and epoch (PR 15's claim);
  under one map it follows from the log being one chain, but it isn't
  stated as a lemma yet.
* Sessions, cookies, rate limits, the HTTP API, and the browser.
* Metadata the server learns (listed in DESIGN.md section 9).
