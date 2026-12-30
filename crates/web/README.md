# Sealstone web app

The browser client, in Rust: Leptos screens on the page, and the Sealstone
core in a dedicated Web Worker. All keys, encryption and checking stay in the
worker; the page only sees names, sizes, roles and check results.

## Build

```sh
cargo install trunk --version 0.22.3 --locked   # tested with 0.21.14 to 0.22.3
rustup target add wasm32-unknown-unknown
# The trust policy is compiled in. Write it on the server:
sealstone-server trust-policy > trust.txt
SEALSTONE_TRUST=trust.txt trunk build --release   # output in dist/
```

The server serves `dist/` (`SEALSTONE_WEB_DIR`). A release build fails
without `SEALSTONE_TRUST`, and fails unless the policy names at least one
auditing witness (`auditor …` and `audit-quorum n`, n ≥ 1). Development
builds use `trust.dev.conf`.

`SEALSTONE_FAKE=1 trunk serve` runs the screens against an in-memory
stand-in with no cryptography, for design work only.

## Security notes

* CSP with no inline script or style. A post-build hook moves Trunk's
  start-up script into a hashed file and rewrites the worker loader.
* Trusted Types: the server sends `require-trusted-types-for 'script';
  trusted-types sealstone default`. `sealstone` turns only the worker loader
  into a script URL. `default` lets Leptos build its static templates and
  refuses markup with script-capable elements, handlers or script URLs, and
  every script or script URL.
* Keys in the browser: the device's sealed key state sits in IndexedDB,
  encrypted with a non-extractable AES-GCM key. "Sign out and forget this
  browser" deletes it, so the browser must be approved again.
* Nothing the server writes is shown as text: errors are mapped from codes
  to Sealstone's own words.
* After sign-in, resume and approval the worker checks the log and the
  account's own identity before any file is shown. A server that shows a
  rolled-back history or other keys for you stops the app with a warning.
