# Running a Sealstone server

Sealstone runs as four containers on one Linux host with Docker: Postgres,
the server, one local auditing witness, and (optionally) Caddy for HTTPS.
The server stores and orders encrypted data it can't read. Devices check
everything it says against the transparency log and its witnesses.

- [Install](#install)
- [Behind an existing proxy](#behind-an-existing-proxy)
- [Invitations](#invitations)
- [Keys and backups](#keys-and-backups)
- [Updating](#updating)
- [Settings](#settings)
- [Troubleshooting](#troubleshooting)

## Install

```sh
git clone https://github.com/naifqarni/sealstone && cd sealstone
deploy/install.sh drive.example.com                         # bundled Caddy does HTTPS
# or, when another proxy on this host already does TLS:
SEALSTONE_BEHIND_PROXY=8088 deploy/install.sh drive.example.com
# or, when that proxy is itself a Docker container:
SEALSTONE_BEHIND_PROXY=container deploy/install.sh drive.example.com
```

`install.sh` runs once. It refuses to run again if `deploy/.env` exists. It:

1. builds the image `sealstone:latest`, containing the server and the witness;
2. makes the server keys in `deploy/data/keys` and the witness keys
   (Ed25519 and ML-DSA-44) in `deploy/data/witness`;
3. writes `deploy/.env`, which holds the database password, the witness
   list, the auditor token and the sign-up mode;
4. writes `deploy/trust.txt`, the trust policy the web app is built with.

Then:

1. Build the web app with `deploy/trust.txt` (see `crates/web/README.md`) and
   copy its output into `deploy/web/`.
2. Point DNS (or your proxy) at the host, then `cd deploy && docker compose up -d`.
3. Check: `curl https://drive.example.com/readyz` prints `ok`, and
   `curl https://drive.example.com/api/v1/log/checkpoint` returns a signed
   checkpoint with a witness cosignature. Right after the first start it
   answers 503 until the first account exists and is witnessed.
4. Make the first invitation (below) and sign up in the browser.

The domain is part of the log's identity (`<domain>/sealstone-log`) and
is written into `trust.txt`. Changing the domain later means a new log and a
new web build, so pick the final name before installing.

## Behind an existing proxy

Use this when the host already runs nginx, Caddy, Traefik or similar for
TLS, for example `sealstone.ranlab.dev` behind an existing front proxy.

```sh
SEALSTONE_BEHIND_PROXY=8088 deploy/install.sh sealstone.ranlab.dev
```

This writes three settings into `deploy/.env`:

```sh
COMPOSE_FILE=compose.yaml:compose.no-caddy.yaml:compose.loopback.yaml
SEALSTONE_HTTP_PORT=8088                    # server on 127.0.0.1:8088 only
SEALSTONE_TRUSTED_PROXIES=172.31.250.1/32   # see below
```

If the proxy runs in a Docker container, use
`SEALSTONE_BEHIND_PROXY=container` instead (see the table below). Either way,
the proxy needs:

| Setting | Why |
|---|---|
| WebSocket upgrade on `/api/v1/events` | Live updates. The server sends a ping every 25 s. |
| Request body up to 16 MB | Encrypted file pieces are at most about 4.2 MB each, entries at most 4 MB. |
| Read timeout of at least 120 s | A change is answered only once a witness has confirmed it, which can take up to 30 s. |
| `X-Forwarded-For` replaced, not appended, at the outermost proxy | Rate limits and sign-in throttling go by the client address. |
| `Host` passed through | Use the public name. |
| Response headers left unchanged | The server sets CSP, HSTS, COOP, COEP and CORP itself. Don't add or strip them. |
| No response caching | Every API answer is `no-store`. |
| A short timeout for reading request headers (10 to 15 s) | The Sealstone server has none of its own, so slow clients that never finish their headers are cut off only here. |

nginx example (adjust if another proxy sits between nginx and Sealstone):

```nginx
location / {
    proxy_pass http://127.0.0.1:8088;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;   # replace, don't append
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade; # map $http_upgrade, see nginx docs
    client_max_body_size 16m;
    client_body_buffer_size 2m;  # uploads: see below
    proxy_read_timeout 120s;
    proxy_buffering off;
}
# In the same server block (not valid inside location):
http2_body_preread_size 1m;
```

Keep `client_body_buffer_size 2m` and `http2_body_preread_size 1m` when nginx serves HTTP/2. Files go up in 4 MiB pieces, and over HTTP/2 nginx lets the browser send only as much of each piece as these buffers hold before waiting a round trip for more. With nginx's defaults (16 KB and 64 KB) a single upload stream crawls at about 64 KB per round trip, under 1 MB/s at 70 ms. With these values a 180 MB file goes at the line's speed. Caddy's defaults are fine.

nginx takes `client_header_timeout` from the default server of the address and port, before it knows which site is asked for. So set it at `http` level or in that default server (`client_header_timeout 15s;`); inside the Sealstone `server` block it has no effect. Caddy's `servers { timeouts { read_header 15s } }` in the global options does the same.

Caddy example: `reverse_proxy 127.0.0.1:8088 { header_up X-Forwarded-For {remote_host} }`
and `request_body { max_size 16MB }`.

**Trusted proxies.** The server reads `X-Forwarded-For` only from a TCP
peer in `SEALSTONE_TRUSTED_PROXIES`. It then walks the header from the right
and takes the first address that isn't trusted. Rate limits, sign-in
throttling and the audit log all use that address. So:

- The **outermost** proxy, the one clients connect to, must replace the
  header with the client's address (`$remote_addr`), not append to it.
- Every proxy between it and Sealstone must either pass the header on
  unchanged or append its own peer, and each of those addresses must be
  trusted. Caddy, for one, drops an incoming `X-Forwarded-For` unless its
  `trusted_proxies` names the proxy in front of it. Without that, Sealstone
  sees only nginx's address, and all clients share one rate limit.
- Each entry in the header must be a bare IP address (no `:port`, no
  `[brackets]`). If the server can't read an entry it stops at the last
  trusted hop, and then every client shares one rate limit.
- Never trust an address or range that outside clients can connect from.
  Otherwise they could pick their own address and get around the sign-in
  limits.

There are two ways to connect, depending on where the proxy runs:

| The proxy runs | Connect it to | `SEALSTONE_TRUSTED_PROXIES` |
|---|---|---|
| On the host itself (a package nginx or Caddy) | `http://127.0.0.1:8088`, with `SEALSTONE_BEHIND_PROXY=8088` | `172.31.250.1/32` (written by `install.sh`): loopback connections arrive from the Docker network's gateway |
| In a Docker container | Install with `SEALSTONE_BEHIND_PROXY=container`. Attach that container to the `sealstone_edge` network (`networks: { sealstone_edge: { external: true } }` in its compose file) and proxy to `http://server:8080`. | the default `172.31.250.0/24`. Only the server and the proxies you attach are on that network. |

The loopback mode needs Docker 28 or later. Older Docker could let another
machine on the same network reach ports published on `127.0.0.1`. Those
connections would arrive from the trusted gateway and could set their own
address.

A container cannot reach the host's `127.0.0.1`, so the first way doesn't
work for a containerised proxy. Don't publish the port on `0.0.0.0` to get
around it. Outside clients could then skip the proxy, and with Docker's
userland proxy they would appear to come from the trusted gateway.

To check, sign in once, then:

```sh
docker compose exec db psql -U sealstone -c "SELECT at, kind, ip FROM audit_events ORDER BY id DESC LIMIT 3"
```

The `ip` must be your own public address. If it is `172.31.250.1`, a
`172.31.250.x` address or your proxy's address, fix the chain before going
live.

## Invitations

Sign-up is invite-only by default (`SEALSTONE_SIGNUP=invite`; the other
values are `open` and `closed`).

```sh
cd deploy
docker compose exec server sealstone-server invite --days 7 --note "for Sara"
```

This prints a single-use code such as `1a2b3c4d-...`, which the person enters
when signing up. The server stores only a hash of each code. A code expires
after `--days` (1 to 365) and works once.

## Keys and backups

Everything worth keeping is in `deploy/.env` and `deploy/data/`:

| Path | What | If lost or replaced |
|---|---|---|
| `data/keys/opaque.setup` | OPAQUE server key | **No one can sign in again**, and accounts need their recovery code. Never replace it. |
| `data/keys/log.key` | Transparency log signing key | Devices and witnesses refuse the new log: everyone sees an alarm. Never replace it. |
| `data/keys/server.secret`, `data/keys/created.at` | Known-device cookies, recovery decoys | Every browser counts as new for sign-in throttling, and decoys change. Keep them. |
| `data/witness/*.key`, `witness.toml`, `witness.db` | Local witness keys and state | The keys are in the web build's `trust.txt`, so replacing them needs a new web build. If `witness.db` is lost, the witness re-audits from scratch. |
| `data/postgres` | Accounts, entries, the log | See below. |
| `data/blobs` (or the S3 bucket) | Encrypted file pieces | Files whose pieces are missing can't be opened. |
| `.env` | Database password, auditor token, settings | Can be recreated by hand, but keep it. |

Back up `.env`, `data/keys` and `data/witness` once after install and again
after any change, to somewhere off the host. They are small, and holding them
doesn't open anyone's files.

**The log must never go backwards.** Witnesses remember the largest log they
cosigned. If the database is restored to an older copy, the log is shorter
than what they saw, so they refuse to cosign. The server then stops
publishing and logs `ALARM`: devices see the problem instead of trusting a
rolled-back server, as designed. So:

- Back up Postgres with continuous archiving (WAL, for example pgBackRest or
  `pg_basebackup` with archiving) and restore to the latest point. A nightly
  dump is only for disasters, and restoring it means a new log: new keys,
  new witnesses, a new web build, and every account re-created.
- Back up blobs after the database snapshot, or keep the bucket versioned.
  Pieces are content-addressed and written before the entry that uses them,
  so a blob copy that is newer than the database copy is safe.

## Updating

```sh
cd sealstone && git pull
cd deploy
docker image tag sealstone:latest sealstone:previous     # rollback image
docker compose build server
docker compose up -d                                     # runs any database migration on start
docker compose logs --tail 50 server witness
```

- Never use `docker compose down -v` or delete `data/`. Updating only replaces
  containers.
- Database migrations run by themselves when the server starts. Going back to
  an image from before a migration isn't supported. If an update fails, roll
  back the image (`docker image tag sealstone:previous sealstone:latest &&
  docker compose up -d`) only if no migration ran.
- If the update changes `trust.txt` (new witnesses or quorum), rebuild and
  redeploy the web app with it before the new settings go live.
- Back up `data/keys` and `data/witness` before any update that mentions keys.

## What the server keeps

The server can't read files, names or folders. What it does see is kept as
small as the features allow:

- **Sizes:** each file is padded as a whole (Padmé, at least 4 KiB) before it
  is split into blobs, so the server sees only the padded size: at most
  6.25% more than the real size, 3.13% from 64 KiB. Change records are padded
  too, so their length doesn't show how long a name is. Quotas count what is
  stored (padded). Files stored before this keep their old layout.
- **Times:** stored times are whole UTC days (accounts, invitations, devices,
  spaces, members, blobs). The exact time of a change is only inside the
  encrypted record. Kept exact on purpose: expiry times, sign-in sessions
  (the idle sign-out needs them; they are deleted when they end), the
  latest checkpoint (its signatures carry the time) and the security events.
  The witness's history keeps the day of each tree it cosigned.
- **Not hidden:** account names, who shares with whom, how many files a
  batch holds (roughly), and, to anyone watching the server live, when
  people connect.

After the update that brought day-only times (migration 0003), old exact
values can still sit in dead rows and backups. Run once:
`docker compose exec db psql -U sealstone -c 'VACUUM FULL'` (it locks
tables for a moment), and let older backups expire. A witness's older
history rows keep their exact times; they are append-only by design.

## Settings

Set these in `deploy/.env`, then run `docker compose up -d`:

| Variable | Default | Meaning |
|---|---|---|
| `SEALSTONE_SIGNUP` | `invite` | `invite`, `open` or `closed` |
| `SEALSTONE_WITNESSES` | local witness | Comma separated `vkey [vkey]=URL`. Each witness's Ed25519 and ML-DSA-44 keys are separated by a space. |
| `SEALSTONE_WITNESS_QUORUM` | `1` | Cosignatures a checkpoint needs before devices are served it |
| `SEALSTONE_AUDITORS`, `SEALSTONE_AUDIT_QUORUM` | local witness, `1` | Witnesses that replay the whole log before cosigning. With one auditor, that witness working with the server could hide changes; the server warns about this at start and the app says so. For real use, run at least 3 auditing witnesses, run by different people, with an audit quorum of 2 or more. With two or more auditors, a quorum of 1 is refused. |
| `SEALSTONE_AUDITOR_TOKENS` | generated | Bearer tokens that let auditing witnesses read the log's leaves. At least 32 characters each. |
| `SEALSTONE_TRUSTED_PROXIES` | `172.31.250.0/24` | See [Behind an existing proxy](#behind-an-existing-proxy) |
| `SEALSTONE_STORAGE` | `/data/blobs` | Or `s3://bucket/prefix`, with `AWS_*` |

`SEALSTONE_DEFAULT_QUOTA_MIB` (10240), `SEALSTONE_SESSION_IDLE_MIN` (30),
`SEALSTONE_SESSION_MAX_HOURS` (12) and `SEALSTONE_AUTH_RATE_PER_MIN` (120)
also work. Add them to the server's `environment:` in `compose.yaml`.

The quota counts every encrypted chunk and log entry stored in a space
against the space owner's account, whoever uploads it. So anyone you let
edit a shared space can fill your quota. There is no per-space limit yet.

When you add independent witnesses, as you should for the full guarantee,
run `sealstone-server trust-policy` with the new values, rebuild the web app
with its output, and deploy both together.

## Troubleshooting

- **`/api/v1/log/checkpoint` returns 503 for long.** No checkpoint has a
  witness quorum yet. Look for `witness did not cosign` in
  `docker compose logs server`. An `HTTP 503` from an auditing witness means
  it is still downloading leaves, so wait. `401` means its `audit_token`
  doesn't match `SEALSTONE_AUDITOR_TOKENS`.
- **`ALARM` in the server log.** Publishing stopped because a witness has
  proof that the log forked or went backwards, usually after a database
  restore. Don't delete witness state to silence it. Find out which copy of
  the database is the real one first.
- **Everyone is rate-limited from one address.** `SEALSTONE_TRUSTED_PROXIES`
  doesn't include the proxy in front, so all clients look like the proxy.
- **Blank page in the browser.** The web build's `trust.txt` doesn't match
  the server, or a proxy changed the security headers.
