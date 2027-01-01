// Sign-in history against a local stack (tests/e2e/stack.sh): the list
// opens in the browser's worker with the account key, shows sign-up and
// sign-ins, a wrong password from another browser once the server sweeps
// it, and signs out a session that is still on.
// Run: start tests/e2e/stack.sh, then NO_PROXY=127.0.0.1 node tests/e2e/history.js
// The unfinished sign-in shows after its 2-minute attempt expires and the
// next sweep (up to 1 minute later), so this takes about 3 minutes.
const L = require('./lib');
const R = Date.now().toString(36).slice(-5);
const S = 'hist' + R;
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const history = async p => {
  // A fresh load each time (going to the same URL again only moves the hash).
  await p.goto(L.BASE + '/');
  await p.goto(L.BASE + '/settings');
  await p.waitForSelector('#signin-history li', { timeout: 30000 });
  await p.waitForTimeout(500);
  return p.locator('#signin-history li').allInnerTexts();
};
(async () => {
  const b = await L.browser();
  const me = await L.page(b);
  await L.signupFull(me, S);
  let rows = await history(me);
  ok(rows.some(r => r.includes('Account created') && r.includes('127.0.0.1')), 'sign-up listed with its address');

  // Another browser: right password, no device. Then a wrong password.
  const other = await L.page(b);
  await other.goto(L.BASE + '/signin');
  await other.fill('#username', S); await other.fill('#password', L.PW);
  await other.click('button[type=submit]');
  await other.waitForURL(u => !u.pathname.startsWith('/signin'), { timeout: 60000 });
  const stranger = await L.page(b);
  await stranger.goto(L.BASE + '/signin');
  await stranger.fill('#username', S); await stranger.fill('#password', 'not the right password 42');
  await stranger.click('button[type=submit]');
  await stranger.waitForSelector('.error-text, [role=alert]', { timeout: 60000 });

  rows = await history(me);
  ok(rows.some(r => r.includes('Right password from a new browser')), 'password from a new browser listed');
  const so = me.locator('#signin-history li:has-text("new browser") button:has-text("Sign out")');
  ok(await so.count() === 1, 'offers to sign that browser out');
  await so.click();
  await me.waitForTimeout(1500);
  ok(await so.count() === 0, 'signed out from the history');

  let seen = false;
  for (let i = 0; i < 24 && !seen; i++) {
    await me.waitForTimeout(10000);
    rows = await history(me);
    seen = rows.some(r => r.includes('Sign-in not finished'));
  }
  ok(seen, 'wrong password listed as a sign-in not finished');
  ok(rows.every(r => !r.includes('Older entry')), 'every entry opens');
  for (const p of [me, other, stranger]) ok(p.errors.length === 0, 'no page errors ' + JSON.stringify(p.errors));
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'all ok');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
