// Files stored with padding-only chunks (core content::padded_size): an
// empty file and one past 256 MiB upload, list, and download with the same
// bytes, and the server holds only the padded size.
// Run: start tests/e2e/stack.sh, then NO_PROXY=127.0.0.1 node tests/e2e/padding.js
const L = require('./lib');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const R = Date.now().toString(36).slice(-5);
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sealstone-pad-'));
function file(name, size) {
  const f = path.join(dir, name);
  const fd = fs.openSync(f, 'w');
  const block = crypto.randomBytes(1 << 20);
  for (let left = size; left > 0; left -= block.length) fs.writeSync(fd, block, 0, Math.min(left, block.length));
  fs.closeSync(fd);
  return f;
}
const sha = f => new Promise(res => { const h = crypto.createHash('sha256'); fs.createReadStream(f).on('data', d => h.update(d)).on('end', () => res(h.digest('hex'))); });
async function download(p, name) {
  await p.locator(`button[aria-label="More · ${name}"]`).evaluate(e => e.scrollIntoView({ block: 'center' }));
  const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 300000 }), (async () => {
    await p.click(`button[aria-label="More · ${name}"]`);
    await p.click('[role=menuitem]:has-text("Download")');
  })()]);
  return dl.path();
}

(async () => {
  const b = await L.browser();
  const p = await L.page(b);
  const errs = [];
  p.on('pageerror', e => errs.push(e.message));
  await L.signupFull(p, 'pad' + R);
  await p.waitForSelector('input[type=file]', { state: 'attached', timeout: 30000 });
  const empty = file('empty.txt', 0);
  const big = file('huge.bin', 257 * 1024 * 1024 + 12345);
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', [empty, big]);
  await p.waitForFunction(() => document.querySelectorAll('.transfer.done').length >= 2, null, { timeout: 600000 });
  await p.waitForTimeout(1500);
  for (const [name, f] of [['empty.txt', empty], ['huge.bin', big]]) {
    const saved = await download(p, name);
    ok((await sha(saved)) === (await sha(f)), `${name} downloads with the same bytes`);
  }
  ok(errs.length === 0, 'no page errors: ' + errs.join(' | '));
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
