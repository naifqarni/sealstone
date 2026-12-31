// Sharing in place: a folder shared from My files keeps its place, follows
// renames and moves, goes to the trash and back for everyone, and is part
// of a zip of the folder around it. Run like flows.js.
const L = require('./lib');
const fs = require('fs');
const R = Date.now().toString(36).slice(-5);
const S = 'rana' + R, A = 'adel' + R;
let failed = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) failed++; };
const has = async (p, name, ms = 20000) => p.waitForSelector(`.row-main:has-text("${name}")`, { timeout: ms }).then(() => true).catch(() => false);
const none = async (p, name, ms = 20000) => p.waitForSelector(`.row-main:has-text("${name}")`, { state: 'detached', timeout: ms }).then(() => true).catch(() => false);
const menu = async (p, name, act) => { await p.click(`button[aria-label="More · ${name}"]`); await p.click(`[role=menuitem]:has-text("${act}")`); };
(async () => {
  const b = await L.browser();
  const rana = await L.page(b), adel = await L.page(b);
  await L.signupFull(adel, A);
  await L.signupFull(rana, S);

  await L.shareFolder(rana, 'Plans', A);
  await L.openShared(adel, 'Plans');
  await adel.setInputFiles('input[type=file]:not([webkitdirectory])', { name: 'idea.txt', mimeType: 'text/plain', buffer: Buffer.from('a shared idea') });
  await adel.waitForSelector('text=Encrypted and uploaded', { timeout: 60000 });
  await rana.reload();
  ok(await has(rana, 'idea.txt', 30000), "the owner sees the editor's upload in the shared folder");

  // Rename from My files: the people it's shared with see the new name.
  await rana.goto(L.BASE + '/');
  await rana.waitForSelector('[data-act="new-folder"]');
  await menu(rana, 'Plans', 'Rename');
  await rana.fill('#item-name', 'Plans 2026');
  await rana.click('.modal button[type=submit]');
  ok(await has(rana, 'Plans 2026'), 'a shared folder renames in place');
  await adel.goto(L.BASE + '/shared');
  ok(await has(adel, 'Plans 2026', 30000), 'the new name reaches the people it is shared with');

  // Move it into another folder of My files.
  await rana.click('[data-act="new-folder"]');
  await rana.fill('#item-name', 'Work');
  await rana.click('.modal button[type=submit]');
  await has(rana, 'Work');
  await menu(rana, 'Plans 2026', 'Move');
  await rana.click('.picker-list button:has-text("Work")');
  await rana.click('.modal button.primary');
  ok(await none(rana, 'Plans 2026'), 'the moved folder leaves the top of My files');
  await L.openIn(rana, 'Work');
  ok(await has(rana, 'Plans 2026'), 'and shows inside Work');
  await L.openIn(rana, 'Plans 2026');
  const crumbs = await rana.innerText('.crumbs');
  ok(crumbs.includes('My files') && crumbs.includes('Work'), 'its path goes through My files and Work: ' + crumbs.replace(/\n/g, ' '));

  // A zip of Work holds the shared folder's files too.
  await rana.click('.crumbs a:has-text("My files")');
  await has(rana, 'Work');
  await rana.click('button[aria-label="More · Work"]');
  const [dl] = await Promise.all([rana.waitForEvent('download', { timeout: 60000 }), rana.click('[role=menuitem]:has-text("Download")')]);
  const names = require('child_process').execFileSync('python3', ['-I', '-c', 'import sys,zipfile; print("\\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))', await dl.path()]).toString();
  ok(names.includes('Work/Plans 2026/idea.txt'), 'a zip of the folder around it includes the shared files');

  // Deleting it takes it away for everyone; restoring brings it back.
  await L.openIn(rana, 'Work');
  await menu(rana, 'Plans 2026', 'Delete');
  ok(await none(rana, 'Plans 2026'), 'a deleted shared folder leaves My files');
  await adel.goto(L.BASE + '/shared');
  ok(await none(adel, 'Plans 2026', 30000), 'and leaves Shared with me');
  const mine = (await rana.evaluate(() => location.pathname)).split('/')[2];
  await rana.goto(L.BASE + '/trash/' + mine);
  await rana.waitForSelector('text=Plans 2026', { timeout: 30000 });
  ok(true, "it is in the owner's trash");
  await rana.click('li:has-text("Plans 2026") button:has-text("Restore")');
  await rana.waitForTimeout(3000);
  await adel.reload();
  ok(await has(adel, 'Plans 2026', 30000), 'restoring it brings it back for the people it is shared with');

  for (const p of [rana, adel]) ok(p.errors.length === 0, 'no console errors (' + p.errors.slice(0, 2).join('; ') + ')');
  await b.close();
  console.log(failed ? `${failed} FAILED` : 'ALL PASSED');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
