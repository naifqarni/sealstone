#!/usr/bin/env bash
# Interop check against Go's reference C2SP tools, in both directions:
#  1. an independent Go log (golang.org/x/mod/sumdb/tlog + filippo.io/torchwood)
#     plays every tlog-witness rule against sealstone-witness;
#  2. sealstone-tlog's Publisher talks to litewitness (filippo.io/torchwood).
# Needs Go and network access to proxy.golang.org. Uses ports 7390/7391.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT

cargo build -q -p sealstone-witness
cargo build -q -p sealstone-tlog --example interop
W=target/debug/sealstone-witness
(cd interop/go && go build -o "$work/logsim" .)
GOBIN="$work" go install filippo.io/torchwood/cmd/litewitness@v0.11.0 filippo.io/torchwood/cmd/witnessctl@v0.11.0 filippo.io/torchwood/cmd/liteagent@v0.11.0

echo "== 1. Go log -> sealstone-witness"
seed=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
logvkey=$("$work/logsim" -print-vkey -seed "$seed")
keys=$("$W" keygen --name witness.test/w1 --key "$work/key" --mldsa-key "$work/mldsa.key")
wvkey=$(echo "$keys" | sed -n 1p)
wpq=$(echo "$keys" | sed -n 2p)
cat > "$work/w.toml" <<TOML
name = "witness.test/w1"
key_file = "$work/key"
mldsa_key_file = "$work/mldsa.key"
database = "$work/state.db"
listen = "127.0.0.1:7390"
[[log]]
origin = "interop.sealstone.test/go-log"
keys = ["$logvkey"]
TOML
"$W" init --config "$work/w.toml" >/dev/null
"$W" serve --config "$work/w.toml" 2>"$work/w.log" & pids+=($!)
sleep 1
"$work/logsim" -witness http://127.0.0.1:7390 -witness-vkey "$wvkey" -witness-pq-vkey "$wpq" -seed "$seed"

echo "== 2. sealstone-tlog -> litewitness"
origin=interop.sealstone.test/log
openssl genpkey -algorithm ed25519 -out "$work/lw.pem" 2>/dev/null
"$work/witnessctl" gen-witness-key -name lw.test/w -key-file "$work/lw-pq.pem" >/dev/null 2>&1
"$work/liteagent" -listen "$work/lw.sock" -key-file "$work/lw.pem" -key-file "$work/lw-pq.pem" 2>"$work/agent.log" & pids+=($!)
sleep 1
fps=$(grep -o 'fingerprint=SHA256:[^ ]*' "$work/agent.log" | cut -d= -f2 | sed 's/^/-key /' | tr '\n' ' ')
"$work/witnessctl" add-log -db "$work/lw.db" -origin "$origin" 2>/dev/null
"$work/witnessctl" add-key -db "$work/lw.db" -origin "$origin" -key "$(cargo run -q -p sealstone-tlog --example interop -- vkey "$origin")" 2>/dev/null
"$work/litewitness" -db "$work/lw.db" -name lw.test/w $fps -ssh-agent "$work/lw.sock" -listen 127.0.0.1:7391 2>"$work/lw.log" & pids+=($!)
sleep 1
# litewitness logs its vkeys as one space-separated, quoted list.
lwvkeys=$(grep 'verifier keys' "$work/lw.log" | head -1 | sed -e 's/.*vkeys=//' -e 's/"//g' -e 's/\[//' -e 's/\]//')
echo "litewitness keys: $(echo $lwvkeys | wc -w) (Ed25519 + ML-DSA-44)"
# shellcheck disable=SC2086
cargo run -q -p sealstone-tlog --example interop -- run "$origin" http://127.0.0.1:7391 $lwvkeys
echo "interop: PASS"
