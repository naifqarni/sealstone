// Full browser flows against a local stack (tests/e2e/stack.sh):
// sign-up with recovery code, upload/download, shared space, sharing,
// the member reads the file, removal locks the member out, reload keeps
// the session, a new browser needs approval by an existing device.
// Run: start tests/e2e/stack.sh, then NO_PROXY=127.0.0.1 node tests/e2e/flows.js
// (needs the playwright package and a Chromium it can launch).
const L = require('./lib');
const fs = require('fs');
const FILE = require('path').join(__dirname, 'report.txt');
const R = Date.now().toString(36).slice(-5);
const S = 'sara' + R, A = 'ali' + R;
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const rows = async p => (await p.locator('button:has-text(" B")').allInnerTexts()).map(s => s.split('\n')[0]).filter(s => !s.includes(' · Can '));
const h1 = async (p, t) => p.waitForSelector(`h1:has-text("${t}")`, { timeout: 30000 });
async function upload(p, file) {
  // Each upload is a row in the transfers panel; wait for one more to finish.
  const before = await p.locator('.transfer.done').count();
  await p.setInputFiles('input[type=file]:not([webkitdirectory])', file);
  await p.waitForFunction(n => document.querySelectorAll('.transfer.done').length > n, before, { timeout: 60000 });
  await p.waitForTimeout(1500);
}
async function download(p, name) {
  await p.click(`button[aria-label="More · ${name}"]`);
  const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 30000 }), p.click('[role=menuitem]:has-text("Download")')]);
  return fs.readFileSync(await dl.path(), 'utf8');
}
(async () => {
  const b = await L.browser();
  const sara = await L.page(b), ali = await L.page(b);
  await L.signupFull(ali, A);
  await L.signupFull(sara, S);
  ok(true, 'two people signed up and confirmed their recovery codes');

  await upload(sara, FILE);
  ok((await rows(sara)).includes('report.txt'), 'upload to My files is listed');
  ok((await download(sara, 'report.txt')) === 'quarterly numbers 42', 'download returns the same bytes');

  // Sharing a folder of My files: it stays where it is.
  await sara.goto(L.BASE + '/');
  await sara.waitForSelector('[data-act="new-folder"]', { timeout: 30000 });
  await L.shareFolder(sara, 'Finance', A);
  ok(true, "ali's identity was proven in the log before sharing");
  await upload(sara, FILE);
  ok((await rows(sara)).includes('report.txt'), 'upload to the shared folder is listed');
  const finance = sara.url();
  ok((await sara.innerText('.crumbs')).includes('My files'), 'the shared folder still sits in My files');
  await sara.click('button:has-text("2 people")');
  ok((await sara.innerText('.member-list')).includes(A), 'ali is listed as a member');
  await sara.keyboard.press('Escape');
  await sara.goto(L.BASE + '/');
  await sara.waitForSelector('.row:has-text("Finance") .shared-tag', { timeout: 30000 });
  ok(true, 'My files marks the folder as shared');

  await ali.reload();
  await L.openShared(ali, 'Finance');
  await ali.waitForTimeout(1500);
  ok((await rows(ali)).includes('report.txt'), 'ali sees the shared file');
  ok((await download(ali, 'report.txt')) === 'quarterly numbers 42', 'ali decrypts the shared file');
  ok((await ali.innerText('.crumbs')).includes('Shared with me'), "ali's path starts at Shared with me");

  // Sharing a single file: it stays in My files too, and opens for ali.
  await sara.goto(L.BASE + '/');
  await sara.waitForSelector('button[aria-label="More · report.txt"]', { timeout: 30000 });
  await sara.click('button[aria-label="More · report.txt"]');
  await sara.click('[data-act="share"]');
  await sara.fill('#add-who', A);
  await sara.click('.add-person button[type=submit]');
  await sara.waitForSelector('.found', { timeout: 30000 });
  await sara.selectOption('.add-person select', 'viewer');
  await sara.click('.found .actions .primary');
  await sara.waitForSelector(`.member-list li:has-text("${A}")`, { timeout: 120000 });
  await sara.keyboard.press('Escape');
  await sara.waitForSelector('.row:has-text("report.txt") .shared-tag', { timeout: 30000 });
  ok((await rows(sara)).includes('report.txt'), 'a shared file stays where it was');
  ok((await download(sara, 'report.txt')) === 'quarterly numbers 42', 'the owner still downloads the shared file from My files');
  await ali.goto(L.BASE + '/shared');
  await ali.waitForSelector('a.row-main:has-text("report.txt")', { timeout: 30000 });
  await ali.click('a.row-main:has-text("report.txt")');
  await ali.waitForSelector('.preview pre', { timeout: 30000 });
  ok((await ali.textContent('.preview pre')).includes('quarterly numbers 42'), 'ali opens the shared file from Shared with me');
  await ali.goto(L.BASE + '/');

  // Reload keeps sara signed in (device key + reload key).
  await sara.reload();
  await sara.waitForSelector('.row-main:has-text("Finance")', { timeout: 30000 });
  ok(true, 'reload keeps the session');

  // A new browser with the password alone needs approval.
  const phone = await L.page(b);
  await phone.goto(L.BASE + '/signin');
  await phone.fill('#username', S);
  await phone.fill('#password', L.PW);
  await phone.click('button[type=submit]');
  await phone.waitForTimeout(5000);
  const ptext = await phone.innerText('body');
  ok(!ptext.includes('report.txt') && !(await phone.locator('.row-main:has-text("Finance")').count()), 'a new browser sees no files before approval');
  console.log('     new browser shows:', ptext.split('\n').filter(Boolean).slice(-6).join(' / '));

  // Sara approves the new browser from her signed-in one with the code it shows.
  const code = (await phone.locator('.bigcode span').allInnerTexts()).join('');
  ok(code.length === 26, 'the new browser shows a 26-character approval code');
  // Opened from an approval link: the code is filled, but the request is not picked for her.
  await sara.goto(L.BASE + '/approve#' + code);
  await sara.waitForSelector('.requests .pick', { timeout: 30000 });
  await sara.waitForTimeout(800);
  ok(await sara.locator('.requests li.on').count() === 0, 'an approval link never picks the request by itself');
  await sara.click('.requests .pick');
  ok((await sara.inputValue('#approve-code')) === code, 'the approval link fills in the code');
  await sara.click('button[type=submit]:has-text("Approve")');
  await sara.waitForSelector('.modal .confirm-dialog', { timeout: 10000 });
  await sara.keyboard.press('Enter');
  await sara.waitForTimeout(500);
  ok(!(await sara.locator('h2:has-text("is approved")').count()), 'Enter alone does not approve');
  if (!(await sara.locator('.modal .confirm-dialog').count())) await sara.click('button[type=submit]:has-text("Approve")');
  await sara.click('.modal .confirm-dialog button.primary');
  await phone.waitForSelector('.row-main:has-text("Finance")', { timeout: 60000 });
  await L.openIn(phone, 'Finance');
  await phone.waitForTimeout(1500);
  ok((await download(phone, 'report.txt')) === 'quarterly numbers 42', 'the approved browser decrypts the shared file');

  // A wrong code approves nothing.
  const tablet = await L.page(b);
  await tablet.goto(L.BASE + '/signin');
  await tablet.fill('#username', S);
  await tablet.fill('#password', L.PW);
  await tablet.click('button[type=submit]');
  await tablet.waitForSelector('.bigcode', { timeout: 30000 });
  await sara.goto(L.BASE + '/approve');
  await sara.fill('#approve-code', 'AAAAAAAAAAAAAAAAAAAAAAAAAA');
  await sara.click('button[type=submit]:has-text("Approve")');
  await sara.waitForTimeout(4000);
  ok(!(await tablet.locator('.row-main:has-text("Finance")').count()), 'a wrong approval code hands over no keys');

  // Removal: Ali loses the space; files added after he left are not his.
  await sara.goto(finance);
  await h1(sara, 'Finance');
  await sara.click('button:has-text("2 people")');
  await sara.click(`button[aria-label="Remove ${A}"]`);
  await sara.click('.confirm button.danger-solid');
  await sara.waitForTimeout(4000);
  await sara.keyboard.press('Escape');
  await upload(sara, FILE.replace('report.txt', 'after.txt'));
  await ali.goto(L.BASE + '/shared');
  await ali.waitForTimeout(6000);
  ok(!(await ali.locator('.row-main:has-text("Finance")').count()), 'the removed member no longer sees the shared folder');
  ok(!(await ali.innerText('body')).includes('after.txt'), 'the removed member never sees files added after removal');

  for (const p of [sara, ali, phone, tablet]) ok(p.errors.length === 0, 'no console errors (' + p.errors.slice(0, 2).join('; ') + ')');
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
