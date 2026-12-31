// An account made on an older release keeps working after an update.
// Run in two phases against tests/e2e/stack.sh, with the same browser
// profile and data in between:
//   node tests/e2e/upgrade.js before <workdir>   (on the old release)
//   (stop the stack, end all sessions, start the new release on the same data)
//   node tests/e2e/upgrade.js after <workdir>    (on the new release)
// "after" checks that the old browser signs in again without approval and
// still opens the file, then that a new browser recovers the account with
// its recovery code and opens the same file.
const { chromium } = require('playwright');
const fs = require('fs');
const BASE = process.env.SEALSTONE_URL || 'http://127.0.0.1:8080';
const PW = 'copper lantern quietly orbits 77';
const TEXT = 'made before the update 7';
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const [phase, dir] = process.argv.slice(2);
const state = dir + '/upgrade-state.json';

async function confirmCode(p) {
  await p.waitForSelector('.codebox', { timeout: 90000 });
  const groups = await p.$$eval('.codebox span', s => s.map(x => x.textContent));
  await p.check('.check input');
  await p.click('.recovery button.primary.block');
  await p.waitForSelector('#group');
  const n = parseInt((await p.textContent('.recovery p.muted')).match(/\d+/)[0]);
  await p.fill('#group', groups[n - 1]);
  await p.click('.recovery form button[type=submit]');
  await p.waitForSelector('.drive', { timeout: 60000 });
  return groups.join('');
}
async function opens(p, name) {
  await p.waitForSelector(`.row:has-text("${name}")`, { timeout: 60000 });
  await p.click(`.row-main:has-text("${name}")`);
  await p.waitForSelector('.preview pre', { timeout: 30000 });
  return (await p.textContent('.preview pre')).includes(TEXT);
}
function watch(p, errs, who) {
  p.on('console', m => { if (m.type() === 'error') errs.push(who + ': ' + m.text()); });
  p.on('pageerror', e => errs.push(who + ': ' + e.message));
}

(async () => {
  const errs = [];
  const ctx = await chromium.launchPersistentContext(dir + '/profile', {});
  const p = ctx.pages()[0] || await ctx.newPage();
  watch(p, errs, 'old browser');
  if (phase === 'before') {
    const user = 'naif' + Date.now().toString(36).slice(-4);
    await p.goto(BASE + '/signup');
    await p.fill('#username', user);
    await p.fill('#password', PW);
    await p.fill('#repeat', PW);
    await p.click('button[type=submit]');
    const code = await confirmCode(p);
    await p.waitForSelector('.empty, .items', { timeout: 30000 });
    await p.setInputFiles('input[type=file]', [{ name: 'kept.txt', mimeType: 'text/plain', buffer: Buffer.from(TEXT) }]);
    ok(await opens(p, 'kept.txt'), 'old release: signed up, uploaded and opened a file');
    fs.writeFileSync(state, JSON.stringify({ user, code }));
  } else {
    const { user, code } = JSON.parse(fs.readFileSync(state));
    // The same browser, signed out by the update: password only, no approval.
    await p.goto(BASE + '/');
    await p.waitForSelector('#password', { timeout: 60000 });
    if (await p.locator('#username').isEditable()) await p.fill('#username', user);
    await p.fill('#password', PW);
    await p.click('button[type=submit]');
    const got = await Promise.race([
      p.waitForSelector('.drive', { timeout: 60000 }).then(() => 'drive'),
      p.waitForSelector('.bigcode', { timeout: 60000 }).then(() => 'approval'),
    ]).catch(() => 'nothing');
    ok(got === 'drive', 'the old browser signs in again without approval (' + got + ')');
    if (got === 'drive') ok(await opens(p, 'kept.txt'), 'the old browser opens the file');
    await ctx.close();

    // A new browser recovers the account with the code made on the old release.
    const b = await chromium.launch();
    const q = await (await b.newContext()).newPage();
    watch(q, errs, 'new browser');
    await q.goto(BASE + '/recover?u=' + user);
    await q.waitForSelector('#code');
    await q.fill('#code', code);
    await q.fill('#password', PW + ' two');
    await q.fill('#repeat', PW + ' two');
    await q.click('button[type=submit]');
    await confirmCode(q);
    ok(true, 'recovered with the recovery code from the old release');
    ok(await opens(q, 'kept.txt'), 'after recovery the file still opens');
    await b.close();
  }
  if (phase === 'before') await ctx.close();
  ok(errs.length === 0, 'no console errors (' + errs.slice(0, 4).join(' | ') + ')');
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FAIL', e.message.split('\n')[0]); process.exit(1); });
