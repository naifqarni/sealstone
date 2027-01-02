// The website and the extension in one browser profile, the way people
// install it: signed in on the website, the extension is approved from the
// website, and afterwards both stay signed in and keep working.
// Run as extension.js (see its header).
const L = require('./lib');
const { chromium } = require('playwright');
const fs = require('fs');
const os = require('os');
const path = require('path');
const EXT = process.env.SEALSTONE_EXTENSION;
const R = Date.now().toString(36).slice(-5);
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };

(async () => {
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), 'sealstone-prof-')), {
    channel: 'chromium', headless: true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 30000 });
  const APP = `chrome-extension://${sw.url().split('/')[2]}`;
  const name = 'both' + R;

  const web = await ctx.newPage();
  await L.signupFull(web, name);
  await web.waitForSelector('[data-act="new-folder"]', { timeout: 30000 });
  await web.click('[data-act="new-folder"]');
  await web.fill('#item-name', 'Both' + R);
  await web.click('.modal button[type=submit]');
  await web.waitForSelector(`button[aria-label="More · Both${R}"]`, { timeout: 30000 });
  ok(true, 'signed up on the website');

  // The extension: password, then it asks to be approved.
  const ext = await ctx.newPage();
  await ext.goto(APP + '/signin');
  await ext.fill('#username', name);
  await ext.fill('#password', L.PW);
  await ext.click('button[type=submit]');
  await ext.waitForSelector('.bigcode span', { timeout: 60000 });
  const code = (await ext.locator('.bigcode span').allInnerTexts()).join('');
  ok(code.length === 26, 'the extension shows an approval code');

  // Approve from the website tab, in the same browser.
  await web.goto(L.BASE + '/approve');
  const reqs = await web.waitForSelector('.requests .pick', { timeout: 30000 }).then(() => true, () => false);
  ok(reqs, 'the website, still signed in, lists the extension\'s request' + (reqs ? '' : ': ' + (await web.innerText('body')).slice(0, 200).replace(/\n/g, ' / ')));
  if (reqs) {
    await web.click('.requests .pick');
    await web.fill('#approve-code', code);
    await web.click('button[type=submit]:has-text("Approve")');
    await web.click('.modal .confirm-dialog button.primary');
    const opened = await ext.waitForSelector(`button[aria-label="More · Both${R}"]`, { timeout: 60000 }).then(() => true, () => false);
    ok(opened, 'the approved extension opens the files' + (opened ? '' : ': ' + (await ext.innerText('body')).slice(0, 200).replace(/\n/g, ' / ')));
  }
  // Both keep working, in either order.
  await web.goto(L.BASE + '/');
  const w = await web.waitForSelector(`button[aria-label="More · Both${R}"]`, { timeout: 60000 }).then(() => true, () => false);
  ok(w, 'the website is still signed in' + (w ? '' : ': ' + (await web.innerText('body')).slice(0, 200).replace(/\n/g, ' / ')));
  await ext.goto(APP + '/');
  const e = await ext.waitForSelector(`button[aria-label="More · Both${R}"]`, { timeout: 60000 }).then(() => true, () => false);
  ok(e, 'the extension is still signed in' + (e ? '' : ': ' + (await ext.innerText('body')).slice(0, 200).replace(/\n/g, ' / ')));
  await web.goto(L.BASE + '/');
  const w2 = await web.waitForSelector(`button[aria-label="More · Both${R}"]`, { timeout: 60000 }).then(() => true, () => false);
  ok(w2, 'and the website again');
  // The two devices are told apart in the list.
  await web.goto(L.BASE + '/settings');
  const named = await web.waitForSelector('text=/extension · /', { timeout: 30000 }).then(() => true, () => false);
  ok(named, 'the extension\'s device is listed as a browser extension');
  // Script on the website can't borrow the extension's sign-in by sending
  // the extension's header: the browser marks its requests same-origin.
  const sid = h => web.evaluate(async h => {
    const r = await fetch('/api/v1/session', { headers: h, cache: 'no-store' });
    return r.status + ':' + Array.from(new Uint8Array(await r.arrayBuffer())).join(',');
  }, h);
  const plain = await sid({});
  const posing = await sid({ 'X-Sealstone-Client': 'extension' });
  ok(plain.startsWith('200') && posing === plain, `the website's script gets its own session even with the extension's header (${plain.slice(0, 3)})`);
  await ctx.close();
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
