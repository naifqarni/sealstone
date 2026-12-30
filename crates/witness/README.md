# sealstone-witness

A small, standalone **transparency log witness**. It lets someone other than
the Sealstone server operator (a customer, an auditor, a university, another
company) vouch that the server shows everyone the same history.

It implements the open [C2SP tlog-witness] protocol, so it can witness any
C2SP log, and any C2SP witness (for example [litewitness]) can witness a
Sealstone server.

[C2SP tlog-witness]: https://c2sp.org/tlog-witness
[litewitness]: https://github.com/FiloSottile/torchwood/tree/main/cmd/litewitness

## What it promises

For each log it follows, the witness remembers the last checkpoint (tree
size and root hash) it cosigned. It cosigns a new checkpoint only if the log
proves, with an RFC 9162 consistency proof, that the new tree contains the
old one unchanged. So an honest witness **never cosigns two different
histories of the same log**.

Devices accept a history only with cosignatures from a quorum of witnesses
(for example 3 of 5). To show two people different histories, the server
would need a quorum for each, so at least one witness would have to cosign
both. That's what this program refuses to do.

How sure that is:

* The decision rule (`crates/witness-rules`) is **machine-checked with
  Verus**: for every possible stored state and request, it follows the
  tlog-witness rules, timestamps never go back, and the cosigned trees always
  form one chain of prefixes. Run `scripts/verify-witness-proofs.sh`
  (18 verified; 8 planted bugs must each be caught).
* It assumes the consistency proof check is sound, which holds unless
  someone breaks SHA-256 (the same assumption Certificate Transparency
  makes). That check is tested against RFC vectors and Go's reference code.
* It is tested against Go's reference implementations in both directions
  (`interop/run.sh`), fuzzed, and covered by one test per protocol rule.
* Cosignatures are Ed25519 and, if you configure it (recommended), also
  **ML-DSA-44** (post-quantum, FIPS 204).

## Auditing mode (Sealstone logs)

A plain witness proves "no fork". Sealstone devices also need someone to
check the log's *content*: one identity per username, every space's entries
in order with none hidden or forked, and every checkpoint ending on the
correct map root. Devices only accept checkpoints cosigned by enough
**auditing** witnesses, so run Sealstone witnesses in auditing mode: give
each Sealstone log an `audit_url` (`https://<server>/api/v1/log/leaves`)
and the `audit_token` the server operator gives you (one of the server's
`SEALSTONE_AUDITOR_TOKENS`; the leaves list every username, so they are not
public). A config file holding a token must be mode 0600. Plain `http://`
is accepted only for loopback, private addresses and single-label hosts, but
it sends the token unencrypted on that network: use it only on the same host
or a container network (the bundled witness next to the server), and
`https://` everywhere else.

The witness then downloads every new leaf (keeping them in `state.db`),
checks they hash to the root the log signed, replays them with
`sealstone_core::map::Auditor`, and only then cosigns. The Verus-checked
rule includes this: an audited log is cosigned only when the audit passed.

* Leaves that can't be fetched or don't match the signed root answer 503
  ("try later"). That is the server's network or bug, not evidence.
* Authentic leaves that break a rule answer 422. The signed checkpoint is
  kept as evidence and **the log is refused for good**; that is proof the
  server misbehaved, so tell its customers.
* The first sync downloads the whole log (about 100 bytes a leaf); after
  that only new leaves. Turning auditing on for a log you already witness
  works: the old leaves must match what you cosigned before.

What it does *not* do: it can't stop the server from refusing or delaying
service, and it can't help if a quorum of witnesses collude with the server.
Choose witnesses that are unlikely to cheat together.

## Running one

Build (Linux):

```sh
cargo build --release -p sealstone-witness
# or: docker build -f crates/witness/deploy/Dockerfile -t sealstone-witness .
```

1. **Make keys.** Pick a name you control, like
   `witness.example.org/sealstone`.

   ```sh
   sealstone-witness keygen --name witness.example.org/sealstone \
     --key /var/lib/sealstone-witness/ed25519.key \
     --mldsa-key /var/lib/sealstone-witness/mldsa44.key
   ```

   It prints two verifier keys (vkeys). Send both, and your HTTPS URL, to the
   log operator. They are public. The key files are secret (mode 0600) and
   belong with this machine's state database: if either is lost, start over
   with new keys (see below).

2. **Configure.** Copy `deploy/witness.example.toml` to
   `/etc/sealstone-witness/witness.toml`. Add one `[[log]]` block per log,
   with the origin and log key **you got from the operator over a channel you
   trust**.

3. **Create the state database, once:**

   ```sh
   sealstone-witness init --config /etc/sealstone-witness/witness.toml
   ```

   **Add a log before it has history if you can.** The first checkpoint a
   witness sees for a log is taken on trust (that's how the protocol
   works). If the log already has history, check the first checkpoint your
   witness cosigned (`sealstone-witness history`) against one the operator
   published or that other witnesses cosigned (their monitoring endpoint).

4. **Run it** with `deploy/sealstone-witness.service` (systemd, sandboxed)
   or the container, and put a TLS reverse proxy (Caddy, nginx) in front of
   `127.0.0.1:7380`.

`GET /` shows the witness's keys and logs.

## The one rule: never roll the state back

The database `state.db` is what makes the witness honest. If it went back
in time (a restored backup or VM snapshot), the witness could cosign a fork
without knowing it. So:

* Don't restore `state.db` from a backup, and don't snapshot-and-revert the
  machine.
* The program refuses to start if the database is missing, and refuses
  `init` over an existing one. Database triggers block shrinking or
  deleting state.
* If you lose `state.db`: **generate new keys**, start a fresh database,
  and tell the log operators to replace your old keys. Never reuse the old
  keys with a new database.

Removing a log from the config doesn't forget it: if you add it back, the
witness continues from where it was.

## For auditors and monitors

* `GET <prefix>/<hex SHA-256 of the origin>/checkpoint` serves the latest
  checkpoint this witness cosigned, with the log's signature and ours
  (c2sp.org/tlog-witness monitoring endpoint). Comparing these across
  witnesses catches a split view.
* `sealstone-witness history --config ... --origin ...` lists every
  cosignature ever made for a log (it's append-only).
* In auditing mode, a log caught breaking Sealstone's rules is listed in
  the `misbehaved` table, with the checkpoint in `evidence`.
* Validly signed but inconsistent checkpoints are kept in the `evidence`
  table of `state.db` (up to 10,000). One of those is proof that the log
  misbehaved: keep it and tell the operator and its customers.

## For the log operator

Put each witness in the devices' trust policy with all of its keys (one
Ed25519 key, plus an ML-DSA-44 key if it has one; devices then need both).
A quorum q of n witnesses stops a split view only while fewer than 2q - n
of them collude with you (two quorums overlap in 2q - n witnesses), and
devices refuse q at or below n/2. Suggested starting point: 4 witnesses,
quorum 3 (survives one colluding or one offline witness), or 5 with quorum 4
for two colluders; most of them run by parties independent of you (the
customer, an auditor, a public witness).
Name the auditing ones in the policy (`TrustPolicy::with_auditors`) and
require at least one; the bundled witness runs in auditing mode.
If you run all of the witnesses yourself, they prove little.
