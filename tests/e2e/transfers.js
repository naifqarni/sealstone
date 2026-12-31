// The transfers panel against a local stack (tests/e2e/stack.sh): several
// uploads at once, the rest of the app working while a big file moves,
// cancel and try again, a download that is checked and saved with the same
// bytes, a failed download offline that works on Try again, and the
// browser's "leave this page?" while a transfer runs.
// Run: start tests/e2e/stack.sh, then NO_PROXY=127.0.0.1 node tests/e2e/transfers.js
const L = require('./lib');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const R = Date.now().toString(36).slice(-5);
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sealstone-tr-'));
function file(name, size) {
  const f = path.join(dir, name);
  fs.writeFileSync(f, crypto.randomBytes(size));
  return f;
}
const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const rowsText = p => p.locator('.transfers').innerText();
const doneCount = p => p.locator('.transfer.done').count();
const waitDone = (p, n, timeout = 120000) => p.waitForFunction(n => document.querySelectorAll('.transfer.done').length >= n, n, { timeout });
// Opens a row's menu and picks Download, scrolling it clear of the panel
// first, as a person would.
async function pickDownload(p, name) {
  await p.locator(`button[aria-label="More · ${name}"]`).evaluate(e => e.scrollIntoView({ block: 'center' }));
  await p.click(`button[aria-label="More · ${name}"]`);
  return p.click('[role=menuitem]:has-text("Download")');
}
const walk2 = (d, out) => fs.readdirSync(d, { withFileTypes: true }).forEach(e => e.isDirectory() ? walk2(path.join(d, e.name), out) : out.push(path.join(d, e.name)));
const listed = async (p, name) => (await p.locator(`button[aria-label="More · ${name}"]`).count()) > 0;

async function throttle(p, kbps) {
  const cdp = await p.context().newCDPSession(p);
  await cdp.send('Network.enable');
  await cdp.send('Network.emulateNetworkConditions', {
    offline: false, latency: 20,
    downloadThroughput: kbps * 1024 / 8, uploadThroughput: kbps * 1024 / 8,
  });
  return cdp;
}
async function unthrottle(cdp) {
  await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
}

(async () => {
  const b = await L.browser();
  const p = await L.page(b);
  await L.signupFull(p, 'tr' + R);
  await p.waitForSelector('input[type=file]', { state: 'attached', timeout: 30000 });

  // 1. Several files at once: one row each, all finish.
  const small = [file('a.txt', 2000), file('b.txt', 3000), file('c.bin', 6 * 1024 * 1024), file('d.bin', 9 * 1024 * 1024)];
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', small);
  await p.waitForSelector('.transfers', { timeout: 10000 });
  ok((await p.locator('.transfer').count()) === 4, 'four files make four rows in the panel');
  ok(/Uploading \d of 4/.test(await rowsText(p)), 'the panel says "Uploading n of 4"');
  await waitDone(p, 4);
  ok(/All transfers finished/.test(await rowsText(p)), 'the panel says all transfers finished');
  ok((await p.locator('.transfer.done').first().innerText()).includes('Encrypted and uploaded'), 'a finished upload says "Encrypted and uploaded"');
  await p.waitForTimeout(1500);
  ok(await listed(p, 'd.bin') && await listed(p, 'a.txt'), 'the uploaded files are listed');

  // 2. The app keeps working while a big file uploads (slow line).
  const big = file('big.bin', 24 * 1024 * 1024);
  let cdp = await throttle(p, 16 * 1024); // 16 Mbit/s: about 12 s for 24 MiB
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', big);
  await p.waitForFunction(() => /MB of/.test(document.querySelector('.transfers')?.innerText || ''), null, { timeout: 30000 });
  ok(/\/s · .* left/.test(await rowsText(p)), 'a running upload shows speed and time left');
  const t0 = Date.now();
  await p.click('button:has-text("New folder")');
  await p.fill('#item-name', 'made-while-uploading');
  await p.keyboard.press('Enter');
  await p.waitForSelector('button[aria-label="More · made-while-uploading"]', { timeout: 30000 });
  const stillRunning = (await p.locator('.transfer:not(.done)').count()) > 0;
  ok(stillRunning, `a folder was made in ${Date.now() - t0} ms while the upload kept running`);

  // 3. Cancel, then Try again.
  await p.click('button[aria-label="Cancel · big.bin"]');
  await p.waitForSelector('.transfer.cancelled', { timeout: 15000 });
  ok(true, 'Cancel stops the upload and the row says Cancelled');
  await unthrottle(cdp);
  await p.waitForTimeout(1500);
  ok(!(await listed(p, 'big.bin')), 'a cancelled upload is not listed');
  const before = await doneCount(p);
  await p.click('button[aria-label="Try again · big.bin"]');
  await waitDone(p, before + 1);
  await p.waitForTimeout(1500);
  ok(await listed(p, 'big.bin'), 'Try again uploads it after all');

  // 4. Download: checked, saved with the same bytes, row says so.
  const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), pickDownload(p, 'big.bin')]);
  const saved = await dl.path();
  ok(sha(saved) === sha(big), 'the downloaded file has the same bytes (24 MiB)');
  ok(/\/dl\/[0-9a-f]{32}$/.test(dl.url()), 'a large file is streamed to disk as it arrives (' + dl.url().slice(0, 40) + ')');
  await p.waitForSelector('.transfer.done:has-text("Checked and downloaded")', { timeout: 10000 });
  ok(true, 'a finished download says "Checked and downloaded"');

  // 5. Offline: the download fails with a clear reason; Try again works.
  await p.context().setOffline(true);
  await pickDownload(p, 'c.bin');
  await p.waitForSelector('.transfer.failed', { timeout: 30000 });
  ok((await p.locator('.transfer.failed').innerText()).includes("Can't reach the server"), 'offline, the row says it can\'t reach the server');
  await p.context().setOffline(false);
  const [dl2] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), p.click('button[aria-label="Try again · c.bin"]')]);
  ok(sha(await dl2.path()) === sha(small[2]), 'Try again downloads it with the same bytes');
  ok(dl2.url().startsWith('blob:'), 'a small file is saved after the whole-file check, from a Blob');

  // 5b. Cancelling a streamed download in the panel fails the browser's download.
  cdp = await throttle(p, 16 * 1024);
  await p.click('.transfers-head button[aria-label="Hide transfers"]'); // fold it out of the way
  const [dl3] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), pickDownload(p, 'big.bin')]);
  await p.waitForFunction(() => /MB of/.test(document.querySelector('.transfers')?.innerText || ''), null, { timeout: 30000 });
  await p.click('button[aria-label="Cancel · big.bin"]');
  const why = await dl3.failure();
  ok(why !== null, 'cancelling a streamed download fails it in the browser too (' + why + ')');
  await p.waitForSelector('.transfer.cancelled:has-text("big.bin")', { timeout: 15000 });
  await unthrottle(cdp);

  // 5c. A chunk the server changed: the streamed download fails in the
  // browser (the partial file is dropped) and the row says why. Needs the
  // stack's blob folder (SEALSTONE_BLOBS, e.g. <workdir>/blobs); skipped
  // without it.
  if (process.env.SEALSTONE_BLOBS) {
    const t = file('changed.bin', 20 * 1024 * 1024);
    const n0 = await doneCount(p);
    await p.setInputFiles('input[type=file]:not([webkitdirectory])', t);
    await waitDone(p, n0 + 1);
    await p.waitForTimeout(1500);
    // The newest stored chunk belongs to this file; flip one byte in it.
    const all = [];
    const walk = d => fs.readdirSync(d, { withFileTypes: true }).forEach(e => e.isDirectory() ? walk(path.join(d, e.name)) : all.push(path.join(d, e.name)));
    walk(process.env.SEALSTONE_BLOBS);
    const newest = all.map(f => [fs.statSync(f).mtimeMs, f]).sort((a, b) => b[0] - a[0])[0][1];
    const buf = fs.readFileSync(newest); buf[Math.floor(buf.length / 2)] ^= 1; fs.writeFileSync(newest, buf);
    await p.click('.transfers-head button[aria-label="Hide transfers"]');
    const [dl4] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), pickDownload(p, 'changed.bin')]);
    const why4 = await dl4.failure();
    ok(why4 !== null, 'a changed chunk fails the streamed download in the browser (' + why4 + ')');
    await p.waitForSelector('.transfer.failed:has-text("changed.bin")', { timeout: 30000 });
    const said = await p.locator('.transfer.failed:has-text("changed.bin") .transfer-meta').innerText();
    ok(said.includes("didn't pass its checks"), 'and the row says the file failed its checks: ' + said);

    // The server cuts a chunk short, or leaves the last one out: the
    // browser must end up with no finished file either way.
    for (const [label, harm] of [
      ['cut short', f => { const b = fs.readFileSync(f); fs.writeFileSync(f, b.subarray(0, b.length - 1000)); }],
      ['left out', f => fs.unlinkSync(f)],
    ]) {
      const name = 'harm-' + label.replace(' ', '-') + '.bin';
      const src = file(name, 20 * 1024 * 1024);
      const n1 = await doneCount(p);
      await p.setInputFiles('input[type=file]:not([webkitdirectory])', src);
      await waitDone(p, n1 + 1);
      await p.waitForTimeout(1500);
      const blobs = []; walk2(process.env.SEALSTONE_BLOBS, blobs);
      // The newest stored chunk of this file: written last, so the last or
      // one of the last chunks.
      harm(blobs.map(f => [fs.statSync(f).mtimeMs, f]).sort((a, b) => b[0] - a[0])[0][1]);
      await p.click('.transfers-head button[aria-label="Hide transfers"]');
      const [d] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), pickDownload(p, name)]);
      const why = await d.failure();
      ok(why !== null, `a chunk ${label} by the server fails the streamed download (${why})`);
      const left = await d.path().catch(() => null);
      ok(!left || !fs.existsSync(left), `and no finished file is left (${label})`);
      await p.waitForSelector(`.transfer.failed:has-text("${name}")`, { timeout: 30000 });
    }
  } else console.log('skip changed-chunk check (set SEALSTONE_BLOBS)');

  // 6. Clear finished rows; the panel goes away.
  await p.click('.transfers-head button[aria-label="Close"]');
  ok((await p.locator('.transfers').count()) === 0, 'closing the panel clears finished transfers');

  // 7. Leaving while a transfer runs asks first; Cancel all stops it.
  cdp = await throttle(p, 4 * 1024);
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', big);
  await p.waitForSelector('.transfers', { timeout: 10000 });
  await p.waitForTimeout(500);
  await p.click('.transfers-summary'); // a fresh user gesture, as before a real close
  let asked = false;
  p.once('dialog', async d => { asked = d.type() === 'beforeunload'; await d.dismiss(); });
  await p.close({ runBeforeUnload: true });
  await p.waitForTimeout(1000);
  ok(asked, 'closing the tab during a transfer asks first');
  await p.click('.transfers-head button[aria-label="Cancel all"]');
  await p.click('.transfers-ask button:has-text("Cancel all")');
  await p.waitForSelector('.transfer.cancelled', { timeout: 15000 });
  ok(true, 'Cancel all stops the running upload');
  await unthrottle(cdp);

  // 8. A folder, and several ticked items, download as one zip whose files
  // have the same bytes (checked with Python's zipfile).
  const tree = path.join(dir, 'Reports');
  fs.mkdirSync(path.join(tree, 'q4'), { recursive: true });
  const parts = { 'Reports/summary.txt': 3000, 'Reports/q4/sheet.bin': 5 * 1024 * 1024, 'Reports/q4/big part.bin': 14 * 1024 * 1024 };
  for (const [rel, n] of Object.entries(parts)) fs.writeFileSync(path.join(dir, rel), crypto.randomBytes(n));
  const n8 = await doneCount(p);
  await p.setInputFiles('input[type=file][webkitdirectory]', tree);
  await waitDone(p, n8 + 3);
  await p.waitForTimeout(1500);
  const unzip = (zipPath, prefix) => JSON.parse(require('child_process').execFileSync('python3', ['-I', '-c', `
import sys, zipfile, hashlib, json
z = zipfile.ZipFile(sys.argv[1]); bad = z.testzip()
print(json.dumps({'bad': bad, 'files': {i.filename: hashlib.sha256(z.read(i)).hexdigest() for i in z.infolist() if not i.is_dir()}, 'dirs': [i.filename for i in z.infolist() if i.is_dir()]}))
`, zipPath]).toString());
  await p.click('.transfers-head button[aria-label="Hide transfers"]');
  const [z1] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), pickDownload(p, 'Reports')]);
  const zp = await z1.path();
  ok(z1.suggestedFilename() === 'Reports.zip', 'a folder downloads as Reports.zip (' + z1.suggestedFilename() + ')');
  const got = unzip(zp);
  ok(got.bad === null, 'the zip reads back with every CRC right');
  ok(Object.keys(parts).every(k => got.files[k] === sha(path.join(dir, k))), 'every file in the zip has the same bytes, in its folder: ' + Object.keys(got.files).join(', '));
  ok(z1.url().includes('/dl/'), 'a zip over 16 MiB streams to disk as it arrives');
  await p.waitForSelector('.transfer.done:has-text("Reports.zip")', { timeout: 30000 });
  // Several ticked items: one zip.
  for (const n of ['a.txt', 'b.txt', 'Reports']) await p.click(`input[type=checkbox][aria-label="Select ${n}"]`);
  const [z2] = await Promise.all([p.waitForEvent('download', { timeout: 60000 }), p.click('.bulk button:has-text("Download")')]);
  const got2 = unzip(await z2.path());
  ok(got2.bad === null && got2.files['a.txt'] === sha(small[0]) && got2.files['b.txt'] === sha(small[1]) && got2.files['Reports/q4/sheet.bin'] === sha(path.join(dir, 'Reports/q4/sheet.bin')),
    'three ticked items come as one zip with the same bytes (' + z2.suggestedFilename() + ')');

  // 9. On a phone, the panel folds to its header once all finished well.
  await p.setViewportSize({ width: 390, height: 844 });
  await p.click('.transfers-head button[aria-label="Hide transfers"]').catch(() => {});
  const n9 = await doneCount(p);
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', [file('p1.txt', 1000), file('p2.txt', 1000)]);
  await waitDone(p, n9 + 2);
  await p.waitForSelector('.transfers.folded', { timeout: 5000 }).catch(() => {});
  ok(await p.locator('.transfers.folded').count() === 1, 'on a phone the panel folds to its header once every transfer finished');
  await p.setViewportSize({ width: 1280, height: 800 });

  ok(p.errors.filter(e => !/net::ERR|Failed to fetch|NetworkError|aborted/i.test(e)).length === 0, 'no page errors: ' + p.errors.join(' | ').slice(0, 300));
  await b.close();
  fs.rmSync(dir, { recursive: true, force: true });
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
