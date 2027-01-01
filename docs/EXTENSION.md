# The Sealstone browser extension

The website version of Sealstone has one weakness nothing inside the page can
fix (SEAL-10 in [security/findings.md](security/findings.md)): the server that
stores your encrypted files also sends the app's code. A server that was
broken into could send one person a changed app that leaks their keys.

The extension removes that. **All of the app's code is inside the
extension.** The server only ever sends encrypted data and signed log
entries, the same as to the website, and has no code to swap. MEGA's
browser extension works the same way.

The website stays. The extension is an option for people and companies who
want this guarantee, in the same way as MEGA's.

## What it is

* The same web app, built once more with `SEALSTONE_API_ORIGIN` set to the
  one server it belongs to. Nothing in the screens or the core changes.
* One extension per server. Its address is fixed in the build, and the
  extension can talk to nothing else: the only host permission is that
  server, and its page CSP allows connections to that server only.
* No `permissions` at all, no content scripts, no web-accessible files and
  no message listener: no website can load, detect, inject into or talk to
  it.
* The website's CSP and Trusted Types rules apply inside the extension as
  well.
* A background service worker that holds no keys: it turns checked file
  bytes into normal downloads (the website's download worker, unchanged),
  answers reloads of app screens with the extension's own index.html, and
  opens the app from the toolbar button.

The extension is a separate browser "device": its keys live in the
extension's own storage. The first sign-in asks to approve it from another
device, or with the recovery code, as a new browser would.

Supported: Chrome, Edge, Brave and other Chromium browsers (version 120 or
later). Firefox is not supported yet: it gives each install its own random
origin, which the server can't list.

## What the server needs

List the extension's origin, so its requests pass the server's cross-site
checks:

```sh
SEALSTONE_EXTENSION_ORIGINS=chrome-extension://<extension id>
```

Comma separate several (for example a store build and a test build). This
is not a password: it only lets requests from that origin through the same
checks the website's requests pass. Sessions, device keys and everything
else work as for the website.

Browsers send no SameSite cookie on a WebSocket that an extension opens, so
the extension asks for a 30-second ticket (`POST /api/v1/events/ticket`, an
ordinary request with the session cookie and CSRF header) and offers it in
`Sec-WebSocket-Protocol` when it opens the live updates stream. The ticket is
bound to the session, keyed with the server's secret, used once, and dies
with the session.

## Build

From `crates/web`, with the trust policy from the server (as for the
website):

```sh
sealstone-server trust-policy > trust.txt
extension/build.sh https://sealstone.example.com trust.txt ../../out
```

It writes:

* `out/sealstone-extension/`: the unpacked extension.
* `out/sealstone-extension-<version>.zip`: the same files for the store.
* `out/sealstone-extension-<version>.files.txt`: the SHA-256 of every file.

It also prints the extension id and the zip's SHA-256.

The id comes from the `key` in the manifest. The default is
`extension/dev-key.pub`, id `palfikpceckihnhkgdnoefncklgbclgm`, for
unpacked test installs. For the store, set `EXTENSION_KEY` to the public key
the Chrome Web Store shows for the item (Developer Dashboard, Package, "View
public key"), so the unpacked build and the store build have the same id.

## Install for testing (unpacked)

1. Build as above, and add `chrome-extension://palfikpceckihnhkgdnoefncklgbclgm`
   to `SEALSTONE_EXTENSION_ORIGINS` on the server.
2. Open `chrome://extensions`, turn on Developer mode, click "Load
   unpacked" and pick `out/sealstone-extension`.
3. The app opens in a new tab. Later, use the Sealstone button in the
   toolbar.

## Releases: how people can check what they run

The risk with any extension is its update channel: in September 2018
someone took over MEGA's Chrome Web Store account and published a changed
version of MEGA's extension, which was live for about four hours. Three
measures close that here:

1. **Updates need a key that the store account doesn't hold.** The Chrome
   Web Store's *verified uploads* (Developer Dashboard, Package, "Opt in")
   makes the store refuse any upload not signed with the owner's own private
   key. Keep that key offline, not on the machine that is signed in to the
   store. Then taking over the store account isn't enough to publish an
   update. Sign the zip's folder into a CRX with
   `chrome --pack-extension=out/sealstone-extension --pack-extension-key=upload-key.pem`
   and upload the `.crx`.
2. **Reproducible builds.** The same commit, trust policy, server address,
   key and toolchain give the same files and the same zip, byte for byte,
   in any folder (checked by building in two folders with different
   umasks). Anyone can rebuild a release and compare.
3. **A public list of releases.** Every release adds a line to
   [extension-releases.txt](extension-releases.txt) with its version, the
   commit, the server it is for, and the zip's SHA-256, in a commit on main.
   The list is in the public repository's history, so a release that isn't
   on it, or a changed line, can be seen by anyone.

To check an installed extension against a release, rebuild that commit and
run:

```sh
python3 -I extension/verify.py "<browser profile>/Extensions/<id>/<version>_0" out/sealstone-extension-<version>.files.txt
```

It compares every file, except what the store adds on its own (the
`_metadata/` folder, `update_url`, and the `key` it drops from the manifest).

Still open: nothing in the browser checks a store update against the list
before it runs. Chrome installs store updates on its own. An
organization can pin a checked version with Chrome's
`ExtensionInstallForcelist` and self-hosted updates, and turn automatic
updates off for it.

## Tests

`tests/e2e/extension.js` loads the built extension in headless Chromium
against a local stack (see the file's header) and checks sign-up, upload,
small and streamed downloads, reload of a screen, live updates with the
ticket, Trusted Types, the manifest's permissions, that nothing but API calls
leaves the extension, and that the server refused nothing as cross-site. The
server side is in `crates/server/tests/attacks.rs`
(`extension_origin_and_event_ticket`).
