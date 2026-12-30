// Sign-up on an invite-only server through the real form: no invite in
// the address, then a wrong one, then a good one; a used one is refused.
// Needs the stack started with SIGNUP=invite and two codes in INVITES.
const L = require('./lib');
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const [GOOD] = (process.env.INVITES || '').split(',');
const R = Date.now().toString(36).slice(-5);
async function submit(p, name) {
  await p.fill('#username', name);
  await p.fill('#password', L.PW);
  await p.fill('#repeat', L.PW);
  await p.click('button[type=submit]');
}
(async () => {
  const b = await L.browser();
  const p = await L.page(b);
  await p.goto(L.BASE + '/signup');
  ok(await p.locator('#invite').count() === 0, 'no invite box before asking');
  await submit(p, 'sara' + R);
  await p.waitForSelector('#invite', { timeout: 30000 });
  let body = await p.innerText('body');
  ok(body.includes('Enter a valid invite code'), 'missing invite: asks for one');
  ok(!body.includes("permission"), 'missing invite: no permission message');
  await p.fill('#invite', 'not-a-real-code');
  await p.click('button[type=submit]');
  await p.waitForTimeout(1500);
  body = await p.innerText('body');
  ok(body.includes('Enter a valid invite code') && !body.includes('permission'), 'wrong invite: asks again');
  await p.fill('#invite', '  ' + GOOD + '  ');
  await p.click('button[type=submit]');
  await p.waitForURL('**/recovery-code', { timeout: 60000 });
  ok(true, 'good invite pasted with spaces: account made');
  // The same invite again, from another browser.
  const q = await L.page(b);
  await q.goto(L.BASE + '/signup?invite=' + encodeURIComponent(GOOD));
  await submit(q, 'ali' + R);
  await q.waitForSelector('text=Enter a valid invite code', { timeout: 30000 });
  ok(!(await q.innerText('body')).includes('permission'), 'used invite: asks for another');
  ok(p.errors.length === 0, 'no page errors: ' + p.errors.join(' | '));
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'all ok');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
