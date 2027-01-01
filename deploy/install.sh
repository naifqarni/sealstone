#!/usr/bin/env bash
# One-time setup of a Sealstone server on this host (Linux, Docker).
#   deploy/install.sh drive.example.com
#   SEALSTONE_BEHIND_PROXY=8088 deploy/install.sh drive.example.com
#     (a proxy on the host does TLS; the server listens on 127.0.0.1:8088)
#   SEALSTONE_BEHIND_PROXY=container deploy/install.sh drive.example.com
#     (a proxy container joins the sealstone_edge network; no published port)
# Makes the server and witness keys, the database password, the witness
# configuration and the trust policy the web app is built with. Keys never
# leave deploy/data. Back up deploy/data/keys and deploy/data/witness.
set -euo pipefail
cd "$(dirname "$0")"

DOMAIN="${1:?usage: install.sh <domain, e.g. drive.example.com>}"
BEHIND="${SEALSTONE_BEHIND_PROXY:-}"
if [ -n "$BEHIND" ] && [ "$BEHIND" != container ] && ! [[ "$BEHIND" =~ ^[0-9]{2,5}$ ]]; then
  echo "install.sh: SEALSTONE_BEHIND_PROXY must be a port number or 'container'" >&2
  exit 1
fi
case "$BEHIND" in
  "") PROXY_ENV="" ;;
  container) PROXY_ENV="# Behind a proxy container on the sealstone_edge network (docs/SERVER.md).
COMPOSE_FILE=compose.yaml:compose.no-caddy.yaml" ;;
  *) PROXY_ENV="# Behind a proxy on this host (docs/SERVER.md): no bundled Caddy.
COMPOSE_FILE=compose.yaml:compose.no-caddy.yaml:compose.loopback.yaml
SEALSTONE_HTTP_PORT=$BEHIND
# Loopback connections arrive from the edge network's gateway. Add any other
# proxy hop that appears in X-Forwarded-For.
SEALSTONE_TRUSTED_PROXIES=172.31.250.1/32" ;;
esac
if ! [[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
  echo "install.sh: '$DOMAIN' is not a plain lower-case domain name" >&2
  exit 1
fi
if [ -e .env ]; then
  echo "install.sh: deploy/.env already exists; this server is installed." >&2
  exit 1
fi
umask 077
LOG_ORIGIN="$DOMAIN/sealstone-log"
WITNESS_NAME="$DOMAIN/witness"
UID_NONROOT=65532

mkdir -p data/postgres data/keys data/blobs data/witness data/caddy data/geoip web
chown -R "$UID_NONROOT:$UID_NONROOT" data/keys data/blobs data/witness

if [ -z "${SEALSTONE_SKIP_BUILD:-}" ]; then
  echo "Building the image (first time takes a few minutes)..."
  docker compose build server
fi

run() {
  docker run --rm -u "$UID_NONROOT:$UID_NONROOT" --network none \
    -v "$PWD/data/keys:/data/keys" -v "$PWD/data/witness:/witness" \
    --entrypoint "$1" sealstone:latest "${@:2}"
}

LOG_VKEY="$(run /usr/local/bin/sealstone-server log-key --key-dir /data/keys --log-origin "$LOG_ORIGIN")"
# Ed25519 and ML-DSA-44 (post-quantum) cosigning keys; one vkey per line.
WITNESS_VKEY="$(run /usr/local/bin/sealstone-witness keygen --name "$WITNESS_NAME" --key /witness/witness.key --mldsa-key /witness/witness-mldsa.key | tr '\n' ' ' | sed 's/ *$//')"

# Lets the bundled witness read the log's leaves to audit them (SEAL-30).
AUDITOR_TOKEN="$(openssl rand -hex 32)"

cat > data/witness/witness.toml <<EOF
name = "$WITNESS_NAME"
key_file = "/witness/witness.key"
mldsa_key_file = "/witness/witness-mldsa.key"
database = "/witness/witness.db"
listen = "0.0.0.0:7380"

[[log]]
origin = "$LOG_ORIGIN"
keys = ["$LOG_VKEY"]
audit_url = "http://server:8080/api/v1/log/leaves"
audit_token = "$AUDITOR_TOKEN"
EOF
chmod 600 data/witness/witness.toml
chown "$UID_NONROOT:$UID_NONROOT" data/witness/witness.toml
run /usr/local/bin/sealstone-witness init --config /witness/witness.toml >/dev/null

WITNESSES="$WITNESS_VKEY=http://witness:7380"
cat > .env <<EOF
SEALSTONE_DOMAIN=$DOMAIN
POSTGRES_PASSWORD=$(openssl rand -hex 24)
# Add independent witnesses here (comma separated vkey=URL) and raise the quorum.
SEALSTONE_WITNESSES=$WITNESSES
SEALSTONE_WITNESS_QUORUM=1
# Witnesses that replay the whole log under the map rules before cosigning.
SEALSTONE_AUDITORS=$WITNESS_NAME
SEALSTONE_AUDIT_QUORUM=1
# Lets the auditing witness read the log's leaves (they name users).
SEALSTONE_AUDITOR_TOKENS=$AUDITOR_TOKEN
SEALSTONE_SIGNUP=invite
$PROXY_ENV
# For S3-compatible storage instead of local disk:
# SEALSTONE_STORAGE=s3://bucket/prefix
# AWS_ACCESS_KEY_ID= AWS_SECRET_ACCESS_KEY= AWS_REGION= AWS_ENDPOINT=
EOF

run /usr/local/bin/sealstone-server trust-policy --key-dir /data/keys --log-origin "$LOG_ORIGIN" \
  --witnesses "$WITNESSES" --witness-quorum 1 --auditors "$WITNESS_NAME" --audit-quorum 1 > trust.txt

if [ "$BEHIND" = container ]; then
  STEP2="docker compose up -d, attach your proxy container to the sealstone_edge network
     and point https://$DOMAIN at http://server:8080 (WebSockets on, 16 MB bodies,
     120 s timeouts; docs/SERVER.md)"
elif [ -n "$BEHIND" ]; then
  STEP2="Point your proxy's https://$DOMAIN at http://127.0.0.1:$BEHIND
     (WebSockets on, 16 MB bodies, 120 s timeouts; docs/SERVER.md), then:  docker compose up -d"
else
  STEP2="Point DNS for $DOMAIN at this host, then:  docker compose up -d"
fi

cat <<EOF

Installed for https://$DOMAIN

Next:
  1. Build the web app with this trust policy and put the output in deploy/web/:
       SEALSTONE_TRUST=deploy/trust.txt  (see crates/web/README.md)
  2. $STEP2
  3. Make the first invite:
       docker compose exec server sealstone-server invite --days 7

Back up deploy/.env, deploy/data/keys and deploy/data/witness now, somewhere
off this host (docs/SERVER.md, "Backups"). Losing data/keys locks every
account out for good.

Transparency log key (publish it; witnesses need it):
  $LOG_VKEY
Local witness key:
  $WITNESS_VKEY

A single local witness only protects against database rollback. For the
full guarantee, ask independent parties to witness $LOG_ORIGIN, add them to
SEALSTONE_WITNESSES, raise SEALSTONE_WITNESS_QUORUM, and rebuild the web app
with the new trust.txt.
EOF
