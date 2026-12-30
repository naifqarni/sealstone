#!/bin/sh
# Starts a full local Sealstone stack for browser tests: Postgres (already
# running, DATABASE_URL), one witness, the server serving the web build.
# Usage: tests/e2e/stack.sh <server-bin> <witness-bin> <web-crate-dir> <workdir>
# Builds the web app with the stack's trust policy, so run it from a tree
# where `trunk` works. Everything stays on 127.0.0.1.
set -eu
SRV=$1 WIT=$2 WEB=$3 E=$4
: "${DATABASE_URL:?set DATABASE_URL}"
ORIGIN=localhost/sealstone-log
mkdir -p "$E/keys" "$E/blobs" "$E/wit"; chmod 700 "$E/keys"
LOGV=$("$SRV" log-key --key-dir "$E/keys" --log-origin $ORIGIN 2>/dev/null)
[ -f "$E/wit/key" ] || "$WIT" keygen --name w1.localhost --key "$E/wit/key" > "$E/wv"
WV=$(cat "$E/wv")
cat > "$E/wit/config.toml" <<CFG
name = "w1.localhost"
key_file = "$E/wit/key"
database = "$E/wit/state.db"
listen = "127.0.0.1:7380"
[[log]]
origin = "$ORIGIN"
keys = ["$LOGV"]
CFG
[ -f "$E/wit/state.db" ] || "$WIT" init --config "$E/wit/config.toml"
"$SRV" trust-policy --key-dir "$E/keys" --log-origin $ORIGIN --witnesses "$WV=http://127.0.0.1:7380" --witness-quorum 1 > "$E/trust.conf"
(cd "$WEB" && SEALSTONE_TRUST="$E/trust.conf" trunk build --release)
"$WIT" serve --config "$E/wit/config.toml" > "$E/wit.log" 2>&1 &
SEALSTONE_PUBLIC_ORIGIN=http://127.0.0.1:8080 SEALSTONE_KEY_DIR="$E/keys" SEALSTONE_STORAGE="$E/blobs" \
SEALSTONE_LOG_ORIGIN=$ORIGIN SEALSTONE_WITNESSES="$WV=http://127.0.0.1:7380" SEALSTONE_WITNESS_QUORUM=1 \
SEALSTONE_SIGNUP=open SEALSTONE_WEB_DIR="$WEB/dist" SEALSTONE_INSECURE_DEV=true \
  "$SRV" serve > "$E/srv.log" 2>&1 &
echo "stack up: http://127.0.0.1:8080 (logs in $E)"
