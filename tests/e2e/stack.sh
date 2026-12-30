#!/bin/sh
# Starts a full local Sealstone stack for browser tests: the server (with
# DATABASE_URL pointing at a running Postgres), one auditing witness, and
# the web build made with this stack's trust policy.
# Usage: tests/e2e/stack.sh <server-bin> <witness-bin> <web-crate-dir> <workdir>
# Everything listens on 127.0.0.1 (server 8080, witness 7380).
set -eu
SRV=$1 WIT=$2 WEB=$3 E=$4
: "${DATABASE_URL:?set DATABASE_URL}"
ORIGIN=localhost/sealstone-log
WNAME=w1.localhost
mkdir -p "$E/keys" "$E/blobs" "$E/wit"; chmod 700 "$E/keys" "$E/wit"
LOGV=$("$SRV" log-key --key-dir "$E/keys" --log-origin $ORIGIN 2>/dev/null)
[ -f "$E/wit/key" ] || "$WIT" keygen --name $WNAME --key "$E/wit/key" > "$E/wv"
[ -f "$E/token" ] || openssl rand -hex 32 > "$E/token"
WV=$(cat "$E/wv") TOKEN=$(cat "$E/token")
umask 077
cat > "$E/wit/config.toml" <<CFG
name = "$WNAME"
key_file = "$E/wit/key"
database = "$E/wit/state.db"
listen = "127.0.0.1:7380"
[[log]]
origin = "$ORIGIN"
keys = ["$LOGV"]
audit_url = "http://127.0.0.1:8080/api/v1/log/leaves"
audit_token = "$TOKEN"
CFG
[ -f "$E/wit/state.db" ] || "$WIT" init --config "$E/wit/config.toml"
export SEALSTONE_KEY_DIR="$E/keys" SEALSTONE_LOG_ORIGIN=$ORIGIN SEALSTONE_WITNESSES="$WV=http://127.0.0.1:7380" \
  SEALSTONE_WITNESS_QUORUM=1 SEALSTONE_AUDITORS=$WNAME SEALSTONE_AUDIT_QUORUM=1
"$SRV" trust-policy > "$E/trust.conf"
(cd "$WEB" && SEALSTONE_TRUST="$E/trust.conf" trunk build --release)
"$WIT" serve --config "$E/wit/config.toml" > "$E/wit.log" 2>&1 &
SEALSTONE_PUBLIC_ORIGIN=http://127.0.0.1:8080 SEALSTONE_STORAGE="$E/blobs" SEALSTONE_AUDITOR_TOKENS="$TOKEN" \
SEALSTONE_SIGNUP=${SIGNUP:-open} SEALSTONE_WEB_DIR="$WEB/dist" SEALSTONE_INSECURE_DEV=true \
  "$SRV" serve > "$E/srv.log" 2>&1 &
echo "stack up: http://127.0.0.1:8080 (logs in $E)"
