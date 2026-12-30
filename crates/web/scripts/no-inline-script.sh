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

# The worker loader under Trusted Types (SEAL-33): importScripts needs a
# TrustedScriptURL, so the loader makes the one "sealstone" policy, which
# accepts only the worker's own glue script next to it.
loader="$dir/sealstone-worker_loader.js"
if [ -f "$loader" ]; then
  glue=$(sed -n 's/.*importScripts("\([^"]*\)").*/\1/p' "$loader")
  wasm=$(sed -n 's/.*module_or_path: "\([^"]*\)".*/\1/p' "$loader")
  [ -n "$glue" ] && [ -n "$wasm" ] || { echo "unexpected worker loader" >&2; exit 1; }
  cat > "$loader" <<JS
"use strict";
(() => {
  const glue = new URL("$glue", self.location.href).href;
  let url = glue;
  if (self.trustedTypes) {
    const policy = self.trustedTypes.createPolicy("sealstone", {
      createScriptURL: (u) => {
        if (new URL(u, self.location.href).href !== glue) throw new TypeError("script URL not allowed");
        return glue;
      },
    });
    url = policy.createScriptURL(glue);
  }
  importScripts(url);
  wasm_bindgen({ module_or_path: "$wasm" });
})();
JS
fi

# Precompressed copies for the server's ServeDir (precompressed_br/gzip):
# the two WASM files are about 7 MB raw and 2.4 MB gzipped, and a proxy in
# front (nginx's defaults, for one) often doesn't compress application/wasm.
# Static build files only, never API responses, so no BREACH-style mixing
# of secrets and attacker input.
for f in "$dir"/*.wasm "$dir"/*.js "$dir"/*.css; do
  [ -f "$f" ] || continue
  gzip -9 -n -k -f "$f"
  if command -v brotli >/dev/null 2>&1; then brotli -q 11 -k -f "$f"; fi
done
