#!/bin/sh
# Builds the Sealstone browser extension for one server (docs/EXTENSION.md).
#
#   extension/build.sh <server origin> <trust policy file> <output dir>
#
# e.g. extension/build.sh https://sealstone.example.com trust.txt ../../out
# Run from crates/web. Writes <output dir>/sealstone-extension (the
# unpacked extension), <output dir>/sealstone-extension-<version>.zip (the
# store upload, without the manifest's key) and
# <output dir>/sealstone-extension-<version>.files.txt (each file's SHA-256;
# the listing's own hash goes in docs/extension-releases.txt).
#
# EXTENSION_KEY: the public key (base64 DER) that fixes the extension id;
# the store's key for store uploads. Default: extension/dev-key.pub, whose
# id is palfikpceckihnhkgdnoefncklgbclgm.
set -eu
ORIGIN=${1:?server origin, e.g. https://sealstone.example.com}
TRUST=${2:?trust policy file from sealstone-server trust-policy}
OUT=${3:?output directory}
HERE=$(cd "$(dirname "$0")" && pwd)
WEB=$(cd "$HERE/.." && pwd)
TRUST=$(cd "$(dirname "$TRUST")" && pwd)/$(basename "$TRUST")
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
KEY=${EXTENSION_KEY:-$(cat "$HERE/dev-key.pub")}
case "$KEY" in *[!A-Za-z0-9+/=]* | "") echo "EXTENSION_KEY must be base64" >&2; exit 1 ;; esac

case "$ORIGIN" in
  https://*) WS="wss://${ORIGIN#https://}" ;;
  http://127.0.0.1:* | http://localhost:*) WS="ws://${ORIGIN#http://}" ;;
  *) echo "server origin must be https:// (http only for 127.0.0.1 or localhost)" >&2; exit 1 ;;
esac
# As browsers write an origin: lower-case host, numeric port, no default
# port. build.rs checks the same again.
case "${ORIGIN#*://}" in *[!a-z0-9.:-]* | "" | *:*:* | *: | :* | *:*[!0-9]* | *:0* | *:443 | *:80) echo "server origin must be scheme://host[:port], lower case, without a default port" >&2; exit 1 ;; esac
HOST=${ORIGIN#*://}; HOST=${HOST%%:*}

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$WEB/Cargo.toml" | head -1)
EXT="$OUT/sealstone-extension"
DIST="$OUT/.dist"
rm -rf "$EXT" "$DIST"

# The same build as the website's, pointed at the one server.
# Paths on the build machine would end up in the WASM: panic locations, and
# a hash of a dependency's manifest path (Leptos's split marker). So the
# Cargo home is reached through one fixed path, and the checkout and
# toolchain paths are mapped to fixed names. The result doesn't depend on
# where the checkout or the Cargo home are. One build at a time per machine.
REPO=$(cd "$WEB/../.." && pwd)
CARGO_HOME_DIR=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
FIXED_HOME=/tmp/sealstone-cargo-home
# Build releases on a machine or container no one else uses: the link's name
# is fixed, so it must be ours and point where we said, or the build stops.
case "$REPO$CARGO_HOME_DIR" in *" "*) echo "the checkout and Cargo home paths must not contain spaces" >&2; exit 1 ;; esac
if [ -L "$FIXED_HOME" ] && [ -O "$FIXED_HOME" ] && [ "$(readlink "$FIXED_HOME")" = "$CARGO_HOME_DIR" ]; then rm -f "$FIXED_HOME"; fi
ln -sn "$CARGO_HOME_DIR" "$FIXED_HOME" || { echo "$FIXED_HOME exists and isn't ours: remove it" >&2; exit 1; }
[ -L "$FIXED_HOME" ] && [ -O "$FIXED_HOME" ] && [ "$(readlink "$FIXED_HOME")" = "$CARGO_HOME_DIR" ] || { echo "$FIXED_HOME was changed under us" >&2; exit 1; }
trap 'rm -f "$FIXED_HOME"' EXIT
export CARGO_HOME="$FIXED_HOME"
SYSROOT=$(rustc --print sysroot)
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$REPO=/sealstone --remap-path-prefix=$FIXED_HOME=/cargo --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$SYSROOT=/rustc"
(cd "$WEB" && SEALSTONE_EXTENSION_BUILD=1 SEALSTONE_API_ORIGIN="$ORIGIN" SEALSTONE_TRUST="$TRUST" trunk build --release --dist "$DIST")
rm -f "$FIXED_HOME"

mkdir -p "$EXT"
# Precompressed copies are for web servers only.
(cd "$DIST" && find . -type f ! -name '*.gz' ! -name '*.br' | while read -r f; do
  mkdir -p "$EXT/$(dirname "$f")"; cp "$f" "$EXT/$f"; done)
rm -rf "$DIST"
# The background worker: the download service worker, then bg.js.
cat "$EXT/dl/sw.js" "$HERE/bg.js" > "$EXT/bg.js"
rm -r "$EXT/dl"
mkdir -p "$EXT/icons"; cp "$HERE"/icons/icon-*.png "$EXT/icons/"

# The page CSP is the website's (crates/server/src/app.rs WEB_CSP), with
# connect-src naming the one server.
CSP="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src $ORIGIN $WS; img-src 'self' blob:; style-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types sealstone default"
sed -e "s|@VERSION@|$VERSION|" -e "s|@ORIGIN@|$ORIGIN|g" -e "s|@WS@|$WS|g" -e "s|@HOST@|$HOST|g" -e "s|@CSP@|$CSP|" -e "s|@KEY@|$KEY|" \
  "$HERE/manifest.json.in" > "$EXT/manifest.json"

# The listing of every file's SHA-256 is what a release publishes
# (docs/extension-releases.txt) and what verify.py checks an install against.
find "$EXT" -type f -exec chmod 644 {} +
find "$EXT" -type d -exec chmod 755 {} +
LIST="$OUT/sealstone-extension-$VERSION.files.txt"
(cd "$EXT" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' "$(openssl dgst -sha256 -r "$f" | cut -d' ' -f1)" "${f#./}"; done) > "$LIST"

# The store upload: the same files, with the manifest's "key" left out (the
# store keeps the key itself and refuses it in an upload). A zip whose bytes
# depend only on the files: fixed times and modes, sorted names, no extra
# attributes.
STORE="$OUT/.store"
rm -rf "$STORE"; cp -R "$EXT" "$STORE"
grep -v '^  "key": ' "$EXT/manifest.json" > "$STORE/manifest.json"
if grep -q '"key"' "$STORE/manifest.json"; then echo "store manifest still has a key" >&2; exit 1; fi
find "$STORE" -type f -exec chmod 644 {} +
find "$STORE" -type d -exec chmod 755 {} +
find "$STORE" -exec touch -h -d '2000-01-01 00:00:00 UTC' {} +
ZIP="$OUT/sealstone-extension-$VERSION.zip"
rm -f "$ZIP"
(cd "$STORE" && find . -type f | LC_ALL=C sort | sed 's|^\./||' | TZ=UTC zip -q -X -D -9 "$ZIP" -@)
rm -rf "$STORE"

echo "extension: $EXT"
echo "store zip: $ZIP"
echo "id:        $(printf %s "$KEY" | openssl base64 -d -A | openssl dgst -sha256 -r | cut -c1-32 | tr 0-9a-f a-p)"
echo "files:     $LIST"
echo "listing:   $(openssl dgst -sha256 -r "$LIST" | cut -d' ' -f1)  (the hash a release publishes)"
echo "zip:       $(openssl dgst -sha256 -r "$ZIP" | cut -d' ' -f1)"
