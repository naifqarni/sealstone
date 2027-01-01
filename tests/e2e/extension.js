// The browser extension against a local stack: the app runs from the
// extension's own files and talks only to the one server it was built for.
// Sign-up, upload, reload of a screen, small and streamed downloads, live
// updates over the ticketed event stream, and the server's view (no refused
// requests, the extension's origin on the event stream).
// Run: start tests/e2e/stack.sh with
//   SEALSTONE_EXTENSION_ORIGINS=chrome-extension://palfikpceckihnhkgdnoefncklgbclgm
// build the extension (crates/web: extension/build.sh http://127.0.0.1:8080 <stack>/trust.conf <out>), then
//   SEALSTONE_EXTENSION=<out>/sealstone-extension SEALSTONE_STACK=<stack> NO_PROXY=127.0.0.1 node tests/e2e/extension.js
const L = require('./lib');
const { chromium } = require('playwright');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const EXT = process.env.SEALSTONE_EXTENSION;
const STACK = process.env.SEALSTONE_STACK;
const ID = 'palfikpceckihnhkgdnoefncklgbclgm';
const R = Date.now().toString(36).slice(-5);
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sealstone-ext-'));
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

async function upload(p, file) {
  const before = await p.locator('.transfer.done').count();
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', file);
  await p.waitForFunction(n => document.querySelectorAll('.transfer.done').length > n, before, { timeout: 120000 });
  await p.waitForTimeout(1000);
}
async function download(p, name) {
  await p.locator(`button[aria-label="More · ${name}"]`).evaluate(e => e.scrollIntoView({ block: 'center' }));
  await p.click(`button[aria-label="More · ${name}"]`);
  const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 120000 }), p.click('[role=menuitem]:has-text("Download")')]);
  return fs.readFileSync(await dl.path());
}
const track = p => {
  p.errors = [];
  p.on('console', m => { if (m.type() === 'error') p.errors.push(m.text()); });
  p.on('pageerror', e => p.errors.push('pageerror: ' + e.message));
  return p;
};

(async () => {
  if (!EXT) throw new Error('set SEALSTONE_EXTENSION');
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), 'sealstone-prof-')), {
    channel: 'chromium', headless: true, acceptDownloads: true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 30000 });
  const id = sw.url().split('/')[2];
  ok(id === ID, 'the extension id comes from its key: ' + id);
  const APP = `chrome-extension://${id}`;

  // Everything the app loads comes from the extension; only API calls go out.
  const outside = [];
  let tickets = 0;
  ctx.on('response', r => { if (r.url().endsWith('/api/v1/events/ticket') && r.status() === 200) tickets++; });
  ctx.on('request', r => {
    const u = new URL(r.url());
    if (u.protocol !== 'chrome-extension:' && !u.pathname.startsWith('/api/v1/')) outside.push(r.url());
  });

  // The install opens the app once; use our own tab.
  const p = track(await ctx.newPage());
  await p.goto(APP + '/index.html');
  await p.waitForSelector('h1', { timeout: 30000 });
  ok(new URL(p.url()).pathname !== '/index.html', 'the app moves from /index.html to its own screens: ' + new URL(p.url()).pathname);
  const name = 'ext' + R;
  await L.signupFull(p, name, APP);
  ok(true, 'signed up from inside the extension and confirmed the recovery code');
  await p.waitForSelector('[data-act="new-folder"]', { timeout: 30000 });

  const small = path.join(dir, 'note.txt');
  fs.writeFileSync(small, 'sealed in the extension ' + R);
  await upload(p, small);
  ok((await p.locator('button[aria-label="More · note.txt"]').count()) === 1, 'upload shows the file');
  ok((await download(p, 'note.txt')).toString() === 'sealed in the extension ' + R, 'a small download has the same bytes');

  // A reload of a screen is answered from the extension's own files.
  await p.goto(APP + '/settings');
  await p.waitForSelector('h1', { timeout: 30000 });
  ok(new URL(p.url()).pathname === '/settings', 'reloading /settings opens the app, not an error page');
  await p.goto(APP + '/');
  await p.waitForSelector('button[aria-label="More · note.txt"]', { timeout: 60000 });
  ok(true, 'after a reload the device opens its files again');

  // A file of 16 MiB or more is streamed to disk by the background worker.
  const big = path.join(dir, 'big.bin');
  const bytes = crypto.randomBytes(20 * 1024 * 1024);
  fs.writeFileSync(big, bytes);
  await upload(p, big);
  const got = await download(p, 'big.bin');
  ok(got.length === bytes.length && sha(got) === sha(bytes), 'a 20 MiB download streams through the background worker with the same bytes');

  // Live updates: a second tab of the same device makes a folder; the first
  // shows it without a reload, over the ticketed event stream.
  const q = track(await ctx.newPage());
  await q.goto(APP + '/');
  await q.waitForSelector('[data-act="new-folder"]', { timeout: 60000 });
  await q.click('[data-act="new-folder"]');
  await q.fill('#item-name', 'Live' + R);
  await q.click('.modal button[type=submit]');
  await q.waitForSelector(`button[aria-label="More · Live${R}"]`, { timeout: 30000 });
  const live = await p.waitForSelector(`button[aria-label="More · Live${R}"]`, { timeout: 20000 }).then(() => true, () => false);
  ok(live, 'the other tab shows the new folder without a reload (live updates work)');
  ok(tickets >= 2, `each tab's event stream got its ticket first (${tickets})`);

  // The toolbar button's page, the manifest and the Trusted Types rule.
  const tt = await p.evaluate(() => { try { document.createElement('div').innerHTML = '<img src=x onerror=alert(1)>'; return 'allowed'; } catch (e) { return 'refused'; } });
  ok(tt === 'refused', 'Trusted Types refuse markup with handlers inside the extension');
  const man = await p.evaluate(() => chrome.runtime.getManifest());
  ok(JSON.stringify(man.permissions) === '[]' && man.host_permissions.length === 1 && man.host_permissions[0] === 'http://127.0.0.1:8080/*', 'the extension asks for no permissions beyond its one server');
  const ec = man.externally_connectable || {};
  ok(!man.web_accessible_resources && !man.content_scripts && JSON.stringify(ec.ids) === '[]' && JSON.stringify(ec.matches) === '[]', 'no web page or other extension can load, inject into or message the extension');

  ok(outside.length === 0, 'nothing but API calls leaves the extension' + (outside.length ? ': ' + outside.slice(0, 3).join(', ') : ''));
  const errs = [...p.errors, ...q.errors].filter(e => !/Failed to load resource/.test(e));
  ok(errs.length === 0, 'no errors in the console' + (errs.length ? ': ' + errs.slice(0, 3).join(' | ') : ''));
  if (STACK) {
    const log = fs.readFileSync(path.join(STACK, 'srv.log'), 'utf8');
    ok(!log.includes('refused a state-changing request as cross-site'), 'the server refused no request from the extension as cross-site');
  }
  await ctx.close();
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
