// Key rotation in the browser: approve a second browser, remove it with
// the password (new keys), the contact sees the change and still reads;
// new keys on purpose survive a reload; a member who used their recovery
// code is held out of a shared space until an owner lets them back in.
// Run against tests/e2e/stack.sh: NO_PROXY=127.0.0.1 node tests/e2e/rotation.js
// (adapted from the web thread's key-rotation-flow.js, with assertions).
const { chromium } = require('playwright');
const BASE = process.env.SEALSTONE_URL || 'http://127.0.0.1:8080';
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const PW = 'quiet lantern orbit seventy';
(async () => {
  const lang = process.argv[2] || 'en', theme = process.argv[3] || 'light';
  const tag = `${lang}-${theme}`; const sfx = Date.now().toString(36).slice(-4);
  const b = await chromium.launch();
  const mk = async () => { const ctx = await b.newContext({ viewport: { width: 1360, height: 860 }, deviceScaleFactor: 1 });
    await ctx.addInitScript(([l, t]) => { localStorage.setItem('sealstone.lang', l); localStorage.setItem('sealstone.theme', t); }, [lang, theme]); return ctx; };
  const errs = []; const watch = (pg, who) => { pg.on('console', m => { if (m.type() === 'error') errs.push(who + ': ' + m.text()); }); pg.on('pageerror', e => errs.push(who + ': ' + String(e))); };
  const shot = async (pg, n) => { await pg.waitForTimeout(400); };
  const T = (en, ar) => lang === 'ar' ? ar : en;
  const signup = async (pg, user) => {
    await pg.goto(BASE+'/signup'); await pg.waitForSelector('#username');
    await pg.fill('#username', user); await pg.fill('#password', PW); await pg.fill('#repeat', PW);
    await pg.click('button[type=submit]'); await pg.waitForSelector('.codebox', {timeout: 90000});
    const groups = await pg.$$eval('.codebox span', s => s.map(x => x.textContent));
    await pg.check('.check input'); await pg.click('.recovery button.primary.block'); await pg.waitForSelector('#group');
    const body = (await pg.textContent('.recovery p.muted')).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
    const n = parseInt(body.match(/\d+/)[0]);
    await pg.fill('#group', groups[n-1]); await pg.click('.recovery form button[type=submit]');
    await pg.waitForSelector('.drive', {timeout: 30000}); await pg.waitForSelector('.empty, .items', {timeout: 30000});
    return groups.join('-');
  };
  const t0 = Date.now(); const step = s => console.log(`${((Date.now()-t0)/1000).toFixed(1)}s ${s}`);
  global.dump = async () => { for (const [n, pg] of [['p', p], ['q', q]]) { try { console.log(n, pg.url(), (await pg.textContent('body')).slice(0, 300).replace(/\s+/g, ' ')); } catch (e) {} } console.log(errs.slice(0,6).join(' | ')); };
  const A = 'naif' + sfx, B = 'salma' + sfx;
  var p = await (await mk()).newPage(); watch(p, 'A');
  await signup(p, A); step('signed up ' + A);
  var q = await (await mk()).newPage(); watch(q, 'B');
  const codeB = await signup(q, B); step('signed up ' + B);
  // A shares a space with B
  await p.click('.nav-empty'); await p.fill('#space-name', T('Finance','المالية')); await p.click('.modal button[type=submit]');
  await p.waitForSelector('.toolbar-actions'); await p.waitForTimeout(800);
  await p.setInputFiles('input[type=file]', [{ name: 'q4-report.txt', mimeType: 'text/plain', buffer: Buffer.from('Q4 numbers') }]);
  await p.waitForSelector('.row:has-text("q4-report")', {timeout: 60000});
  await p.click('.toolbar-actions button.secondary >> nth=0'); await p.waitForSelector('.people');
  await p.fill('#add-who', B); await p.click('.add-person button[type=submit]'); await p.waitForSelector('.found', {timeout: 30000});
  await p.click('.found .actions .primary'); await p.waitForTimeout(2500); await p.keyboard.press('Escape'); step('shared with ' + B);
  // A's second browser
  const r = await (await mk()).newPage(); watch(r, 'A2');
  await r.goto(BASE+'/signin'); await r.waitForSelector('#username');
  await r.fill('#username', A); await r.fill('#password', PW); await r.click('button[type=submit]');
  await r.waitForSelector('.device-card .bigcode', {timeout: 30000});
  const dcode = (await r.textContent('.bigcode')).trim();
  await p.goto(BASE+'/approve'); await p.waitForSelector('.requests .pick', {timeout: 30000}); await p.click('.requests .pick');
  await p.fill('form.narrow input', dcode); await p.click('form.narrow button[type=submit]'); await p.click('.modal .confirm-dialog button.primary');
  await r.waitForSelector('.drive', {timeout: 60000}); step('second browser approved');
  // Remove it from the first, with the password
  await p.goto(BASE+'/settings'); await p.waitForSelector('.session-list li', {timeout: 30000});
  await p.click('.session-list >> nth=0 >> li:not(:has(.tag)) button'); await p.waitForSelector('.modal #rd-pw'); await shot(p, '01-remove-device');
  await p.fill('#rd-pw', 'wrong password here'); await p.click('.modal button[type=submit]');
  await p.waitForSelector('.modal .error-text, .modal [role=alert]', {timeout: 30000}).then(() => ok(true, 'a wrong password is refused')).catch(() => ok(false, 'a wrong password is refused'));
  await p.fill('#rd-pw', PW); await p.click('.modal button[type=submit]');
  await p.waitForSelector('.modal', {state: 'detached', timeout: 90000}); step('device removed'); await shot(p, '02-removed');
  // The removed browser is told to sign in again
  await r.reload(); await r.waitForSelector('.device-card h1, #username', {timeout: 60000}); await shot(r, '03-removed-browser');
  step('removed browser shows: ' + (await r.textContent('main h1, h1')).trim());
  // B sees A's key change
  await q.goto(BASE+'/'); await q.waitForSelector('.drive', {timeout: 30000});
  await q.waitForSelector('.banner.warn', {timeout: 30000}).then(() => ok(true, 'the contact is told about the key change')).catch(() => ok(false, 'the contact is told about the key change'));
  await shot(q, '04-b-banner');
  // B can still read the space after the move to new keys
  await q.click(`.nav-item:has-text("${T('Finance','المالية')}")`);
  await q.waitForSelector('.row:has-text("q4-report")', {timeout: 30000}); await q.click('.row-main:has-text("q4-report")'); await q.waitForSelector('.preview pre', {timeout: 30000});
  ok((await q.textContent('.preview pre')).includes('Q4'), 'the contact still reads the shared file after the move to new keys'); await q.click('.preview header button');
  if (await q.$('.banner.warn')) { await q.click('.banner.warn'); await q.waitForSelector('#key-changes', {timeout: 30000}); await shot(q, '05-b-key-changes');
  await q.click('#key-changes button.secondary'); await q.waitForSelector('#key-changes', {state: 'detached', timeout: 30000});
  await q.waitForTimeout(500); step('B cleared: banner ' + ((await q.$('.banner.warn')) ? 'STILL THERE' : 'gone')); }
  // A makes new keys on purpose
  await p.goto(BASE+'/settings'); await p.waitForSelector('.settings', {timeout: 30000});
  await p.click(`button:has-text("${T('Make new keys','إنشاء مفاتيح جديدة')}")`); await p.waitForSelector('#nk-pw'); await shot(p, '06-new-keys');
  await p.fill('#nk-pw', PW); await p.click('.modal button[type=submit]');
  await p.waitForSelector('.modal', {state: 'detached', timeout: 90000}); step('new keys made');
  await p.reload(); await p.waitForSelector('.settings, .drive, #username', {timeout: 60000});
  ok(!(await p.$('#username')), 'a page reload after new keys keeps the person signed in');
  await q.goto(BASE+'/'); await q.waitForSelector('.banner.warn', {timeout: 15000}).then(() => ok(true, 'the contact is told about new keys made on purpose')).catch(() => ok(false, 'the contact is told about new keys made on purpose'));
  // B loses everything and recovers: held out of A's space until A checks
  await q.goto(BASE+'/settings'); await q.waitForSelector('.settings');
  await q.click('.menu-wrap.up > button'); await q.waitForTimeout(300); await q.click('.menu-wrap.up .menu button.danger');
  await q.waitForSelector('#username', {timeout: 30000});
  await q.goto(BASE+'/recover?u=' + B); await q.waitForSelector('#code');
  await q.fill('#code', codeB); await q.fill('#password', PW + ' two'); await q.fill('#repeat', PW + ' two'); await shot(q, '07-recover');
  await q.click('button[type=submit]'); await q.waitForSelector('.codebox', {timeout: 90000}); step('B recovered');
  const groups = await q.$$eval('.codebox span', s => s.map(x => x.textContent));
  await q.check('.check input'); await q.click('.recovery button.primary.block'); await q.waitForSelector('#group');
  const body = (await q.textContent('.recovery p.muted')).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  await q.fill('#group', groups[parseInt(body.match(/\d+/)[0])-1]); await q.click('.recovery form button[type=submit]');
  await q.waitForSelector('.drive', {timeout: 30000});
  await p.goto(BASE+'/'); await p.waitForSelector('.drive', {timeout: 30000});
  await p.click(`.nav-item:has-text("${T('Finance','المالية')}")`); await p.waitForSelector('.row:has-text("q4-report")', {timeout: 30000});
  await p.setInputFiles('input[type=file]', [{ name: 'after.txt', mimeType: 'text/plain', buffer: Buffer.from('after recovery') }]);
  await p.waitForSelector('.row:has-text("after.txt")', {timeout: 60000}); step('A uploaded after B recovered');
  // Before the owner lets her back in, the recovered member can't read what's new.
  await q.goto(BASE+'/'); await q.waitForSelector('.drive', {timeout: 30000}); await q.waitForTimeout(3000);
  const fin = await q.$(`.nav-item:has-text("${T('Finance','المالية')}")`);
  let sees = false;
  if (fin) { await fin.click(); await q.waitForTimeout(4000); sees = !!(await q.$('.row:has-text("after.txt")')); }
  ok(!sees, 'a recovered member is held out of the shared space until an owner lets her back in');
  await p.waitForSelector('.banner.warn', {timeout: 30000}).then(() => ok(true, 'the owner is asked to let the recovered member back in')).catch(() => ok(false, 'the owner is asked to let the recovered member back in'));
  await shot(p, '08-a-held-banner');
  await p.goto(BASE+'/settings#held'); await p.waitForSelector('#held', {timeout: 30000}); await shot(p, '09-held-card');
  await p.click('#held button.secondary'); await p.waitForSelector('#held', {state: 'detached', timeout: 90000}); step('A let B back in');
  await q.goto(BASE+'/'); await q.waitForSelector('.drive', {timeout: 30000});
  await q.click(`.nav-item:has-text("${T('Finance','المالية')}")`); await q.waitForSelector('.row:has-text("after.txt")', {timeout: 30000});
  await q.click('.row-main:has-text("after.txt")'); await q.waitForSelector('.preview pre', {timeout: 30000});
  ok((await q.textContent('.preview pre')).includes('after recovery'), 'after being let back in, the member reads the new file');
  ok(errs.length === 0, 'no console errors (' + errs.slice(0, 4).join(' | ') + ')');
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})().catch(async e => { console.error('FAIL', e.message.split('\n')[0]); if (global.dump) await global.dump(); process.exit(1); });
