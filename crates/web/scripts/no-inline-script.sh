#!/bin/sh
# Trunk post-build hook: moves Trunk's inline start-up script into a file
# with a content hash and an SRI hash, so the page works under a CSP with
# no 'unsafe-inline' (script-src 'self' 'wasm-unsafe-eval').
set -eu
dir="${TRUNK_STAGING_DIR:?}"
html="$dir/index.html"
tmp="$dir/.boot.js"
awk '/<script type="module">/{f=1;next} f&&/<\/script>/{f=0;next} f{print}' "$html" > "$tmp"
[ -s "$tmp" ] || { echo "no inline script found" >&2; rm -f "$tmp"; exit 0; }
hash=$(openssl dgst -sha256 -r "$tmp" | cut -c1-16)
sri=$(openssl dgst -sha384 -binary "$tmp" | openssl base64 -A)
mv "$tmp" "$dir/boot-$hash.js"
awk -v tag="<script type=\"module\" src=\"/boot-$hash.js\" integrity=\"sha384-$sri\" crossorigin=\"anonymous\"></script>" '
  /<script type="module">/{f=1;print tag;next} f&&/<\/script>/{f=0;next} !f{print}' "$html" > "$html.new"
mv "$html.new" "$html"
