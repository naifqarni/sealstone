// Live updates and trash, two people in one shared space.
// Run like flows.js (needs a running tests/e2e/stack.sh).
const L = require('./lib');
const path = require('path');
const R = Date.now().toString(36).slice(-5);
const S = 'nora' + R, A = 'omar' + R;
const FILE = path.join(__dirname, 'report.txt');
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const seen = async (p, name, ms) => { try { await p.waitForSelector(`button[aria-label="More · ${name}"]`, { timeout: ms }); return true; } catch { return false; } };
const gone = async (p, name, ms) => { try { await p.waitForSelector(`button[aria-label="More · ${name}"]`, { state: 'detached', timeout: ms }); return true; } catch { return false; } };
(async () => {
  const b = await L.browser();
  const nora = await L.page(b), omar = await L.page(b);
  await L.signupFull(omar, A);
  await L.signupFull(nora, S);
  await nora.click('button[aria-label="New shared space"]');
  await nora.fill('#space-name', 'Team');
  await nora.click('button:has-text("Create")');
  await nora.waitForSelector('h1:has-text("Team")', { timeout: 30000 });
  await nora.click('button:has-text("Share")');
  await nora.fill('#add-who', A);
  await nora.click('button:has-text("Add")');
  await nora.click('button:has-text("Add · Can edit")', { timeout: 30000 });
  await nora.waitForTimeout(2000);
  await nora.keyboard.press('Escape');

  await omar.reload();
  await omar.click('a:has-text("Team")', { timeout: 30000 });
  await omar.waitForSelector('h1:has-text("Team")', { timeout: 30000 });

  // Nora uploads; Omar's open page shows it without a reload.
  await nora.setInputFiles('input[type=file]', FILE);
  await nora.waitForSelector('text=Encrypted and uploaded', { timeout: 60000 });
  ok(await seen(omar, 'report.txt', 20000), 'a new file appears for the other member without a reload');

  // Omar deletes it; it leaves Nora's view and sits in the trash.
  await omar.click('button[aria-label="More · report.txt"]');
  await omar.click('text=Delete');
  const confirm = omar.locator('.confirm button.danger-solid, [role=alertdialog] button.danger-solid');
  if (await confirm.count()) await confirm.first().click();
  ok(await gone(nora, 'report.txt', 20000), 'a deletion reaches the other member live');
  const space = new URL(nora.url()).pathname.split('/')[2];
  await nora.goto(L.BASE + '/trash/' + space);
  ok(await nora.waitForSelector('button:has-text("Restore")', { timeout: 20000 }).then(() => nora.innerText('body')).then(t => t.includes('report.txt')).catch(() => false), 'the deleted file is in the trash');
  await nora.click('button:has-text("Restore")');
  await nora.waitForTimeout(3000);
  ok(await seen(omar, 'report.txt', 20000), 'a restore reaches the other member live');

  for (const p of [nora, omar]) ok(p.errors.length === 0, 'no console errors (' + p.errors.slice(0, 2).join('; ') + ')');
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
