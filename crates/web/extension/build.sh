#!/bin/sh
# Builds the Sealstone browser extension for one server (docs/EXTENSION.md).
#
#   extension/build.sh <server origin> <trust policy file> <output dir>
#
# e.g. extension/build.sh https://sealstone.example.com trust.txt ../../out
# Run from crates/web. Writes <output dir>/sealstone-extension (the
# unpacked extension), <output dir>/sealstone-extension-<version>.zip (for
# the store) and prints the zip's SHA-256 and each file's, for the public
# release log (docs/extension-releases.txt).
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
case "${ORIGIN#*://}" in *[!A-Za-z0-9.:-]* | "") echo "server origin must be scheme://host[:port]" >&2; exit 1 ;; esac
HOST=${ORIGIN#*://}; HOST=${HOST%%:*}

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$WEB/Cargo.toml" | head -1)
EXT="$OUT/sealstone-extension"
DIST="$OUT/.dist"
rm -rf "$EXT" "$DIST"

# The same build as the website's, pointed at the one server.
(cd "$WEB" && SEALSTONE_API_ORIGIN="$ORIGIN" SEALSTONE_TRUST="$TRUST" trunk build --release --dist "$DIST")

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

# A zip whose bytes depend only on the files: fixed times, sorted names, no
# extra attributes, fixed modes. The same commit, toolchain and inputs give the same zip.
find "$EXT" -type f -exec chmod 644 {} +
find "$EXT" -type d -exec chmod 755 {} +
find "$EXT" -exec touch -h -d '2000-01-01 00:00:00 UTC' {} +
ZIP="$OUT/sealstone-extension-$VERSION.zip"
rm -f "$ZIP"
(cd "$EXT" && find . -type f | LC_ALL=C sort | sed 's|^\./||' | TZ=UTC zip -q -X -D -9 "$ZIP" -@)

echo "extension: $EXT"
echo "zip:       $ZIP"
echo "id:        $(printf %s "$KEY" | base64 -d | openssl dgst -sha256 -r | cut -c1-32 | tr 0-9a-f a-p)"
echo "sha256:    $(openssl dgst -sha256 -r "$ZIP" | cut -d' ' -f1)"
(cd "$EXT" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' "$(openssl dgst -sha256 -r "$f" | cut -d' ' -f1)" "${f#./}"; done) > "$OUT/sealstone-extension-$VERSION.files.txt"
echo "files:     $OUT/sealstone-extension-$VERSION.files.txt"
