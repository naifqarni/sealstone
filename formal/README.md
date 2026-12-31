# Formal analysis of the Sealstone protocol (Tamarin)

These models check the protocol as a whole: what an attacker who runs the
server can do across accounts, devices, recovery, shared spaces and the
witnessed log. `docs/PROOFS.md` covers the rules inside one component
(Verus); this covers how the components work together.

Tool: Tamarin prover 1.10.0 with Maude 3.5. ProVerif was not used (it
could not be downloaded in the environment where this was done). Run
everything with `formal/run.sh [seconds per lemma]`; one lemma at a time
needs up to about 9 GB of memory. All 49 checks finish in about 10 minutes on 4 cores;
`results.txt` is the last full run. For an `exists-trace` lemma, Tamarin's "verified" means it found
the trace: for the two lemmas marked "attack found", that trace is the attack.

Analysed: parts 1 to 4 on `main` at 3c0a7ee plus PR 12; parts 5 to 7 on
`main` at dd70045 and 25490fb (PR 15's version 2 entries, PR 23's write
freshness, PR 31's auditor rule and
quorum rule).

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
(TrustPolicy accepted such a policy at the time). Gossip between devices
(comparing checkpoints) is the other standard defence.

*Fixed in PR 23 (SEAL-51):* TrustPolicy refuses a quorum of half the
witnesses or fewer, DESIGN.md states the `2q - n` rule, and
`colluders_tolerated()` reports it. Part 5 checks the fix.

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

*Fixed in PR 23 (SEAL-50):* writes need a checkpoint whose quorum
cosigned within `WRITE_MAX_AGE_SECS` (90 s). Part 5 checks the fix.

### 5. Write freshness and the quorum rule together (`write_freshness.spthy`)

PR 23's two fixes, with time cut into 90 s periods (Tick) as in part 4.
`-D=N3Q2`: three witnesses, quorum 2. `-D=N2Q1`: two witnesses, quorum 1,
the kind of policy PR 23 now refuses.

| Lemma | Result |
|---|---|
| removal_can_be_confirmed, stale_write_within_window | traces found (expected): a write racing the removal inside the 90 s window still uses the old key, as in every group protocol |
| no_stale_write_after_window (3 of 3, quorum 2) | proven: once the removal is witnessed and 90 s have passed, no device writes on the old view |
| one_colluder_reopens_it (quorum 2 of 3) | trace found (expected): one colluding witness reopens the window; 2q - n = 1, so this policy tolerates no colluder (part 1) |
| stale_write_forever_with_small_quorum (quorum 1 of 2) | trace found: with quorum at half or less, honest witnesses that never saw the removal keep cosigning the old tree, so the window never closes |

So the two fixes depend on each other: the 90 s rule closes the window
only because a quorum above half can't be met without a witness that saw
the removal.

### 6. Plain and auditing witnesses (`auditors.spthy`)

A plain witness checks only that the log grows append-only, so it cosigns
whatever map root a checkpoint carries; an auditor replays the leaves and
cosigns only the true map. Three witnesses, quorum 2, no fork.

| Lemma | Result |
|---|---|
| true_map_accepted | trace found (expected) |
| one_auditor_lies_map (audit quorum 1) | trace found: audit quorum 1 tolerates no colluding auditor, whatever the plain witnesses do |
| false_map_needs_audit_quorum (audit quorum 2) | proven: a false map needs both auditors on the server's side |

This matches `colluders_tolerated()` since PR 31 (SEAL-59):
min(2q - n - 1, audit_quorum - 1). So parts 2, 3 and 7's "one map all
devices see" holds while fewer than that many witnesses collude.

### 7. Spaces over any number of key changes (`spaces_epochs.spthy`)

Unbounded: any number of epochs, members added, removed, suspended and
added back, version 2 wrapping (only the new key to existing members, the
whole keyring to newcomers), and any member except the owner taken over
at any time. A recovery code used by someone else is a takeover: the
recovery bundle holds the current account keys. The owners' suspension
(PR 12) is a removal of those keys; let_back_in is an add of the new keys.
The attacker (the server and every compromised member) can send any wrap,
the junk keys of SEAL-48 included. The owner is honest (a dishonest owner
can hand keys to anyone) and all devices see the owner's entries.

| Lemma | Result |
|---|---|
| knows_only_members | proven (induction): only members of an epoch, or of a later one, ever hold its key |
| epoch_key_secret | proven: an epoch key reaches the attacker only through someone compromised who was a member of that epoch or a later one |
| held_keys_are_epoch_keys, files_use_epoch_keys | proven: a device takes a key only if it matches the owner's signed `key_commit`, so every file is under a real epoch key |
| files_use_epoch_keys with `-D=NOCOMMIT` | **falsified, as intended**: without the commitment check, any member or the server can plant a key it chose and read new files. The check is load-bearing |
| file_secret | proven: the same as epoch_key_secret, for every file |
| removed_reads_nothing_new | proven: someone removed (or suspended after a recovery) reads nothing written from the removal on, unless an owner adds them back or another compromised person is a member then |
| readded_reads_history | trace found (by design): someone added back gets the keys of the epochs while they were out, so they read what was written meanwhile |

The last row is a design choice worth knowing: let_back_in, and any re-add
of an earlier member, hands over everything written while they were
away, because newcomers get the whole keyring.

What these proofs cover about wraps: the owner wraps each new key to
exactly the members after the change (the Verus policy checks the declared
recipient list). Wraps are anonymous KEM ciphertexts, so readers can't
check who can open each one; the models trust the honest owner on that.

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
* Parts 2, 3 and 7 assume one map that all devices see (honest witness
  quorum as in part 1). Part 4 abstracts membership to "before" and
  "after" one removal; part 7 drops that.
* Clocks: the 300 s skew allowance for cosignature times is not modelled;
  a period in parts 4 and 5 stands for the window including it.

## Not covered (left for more work or outside experts)

* Identity histories longer than three versions (part 3). Four unbounded
  models (hash-chained bodies, persistent version facts, three search
  strategies and a custom goal order) all ran out of memory, so this is
  not practical with Tamarin here. What covers it: `check_successor` is a
  rule about one step, and every property in part 3 is a step invariant
  (a recovery key changes only with a recovery-code signature; an account
  key at step n+1 is signed by the key at step n; after a recovery every
  next step is signed by secrets made at or after it). The three-version
  model checks every way two steps combine, and by induction on the
  number of steps the same holds for any length. That last step is an
  argument on paper, not a machine proof.
* The glue in `space.rs` that turns entries into rule steps (decoding,
  v1/v2 formats, skips, problems, and which records may become members)
  is tested, not proven. Part 7 models the key handling, the Verus proofs
  the rules.
* Agreement of honest members on membership and epoch (PR 15's claim):
  under one map it follows from the log being one chain and the policy
  being deterministic (Verus), but it isn't stated as a lemma.
* Sessions, cookies, rate limits, the HTTP API, and the browser.
* Metadata the server learns (listed in DESIGN.md section 9).
