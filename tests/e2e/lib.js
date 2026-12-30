const { chromium } = require('playwright');
const BASE = process.env.SEALSTONE_URL || 'http://127.0.0.1:8080';
const PW = 'copper lantern quietly orbits 77';
async function browser() { return chromium.launch(); }
async function page(b) {
  const ctx = await b.newContext({ acceptDownloads: true });
  const p = await ctx.newPage();
  p.errors = [];
  p.on('console', m => { if (m.type() === 'error') p.errors.push(m.text()); });
  p.on('pageerror', e => p.errors.push('pageerror: ' + e.message));
  return p;
}
async function signup(p, name) {
  await p.goto(BASE + '/signup');
  await p.fill('#username', name);
  await p.fill('#password', PW);
  await p.fill('#repeat', PW);
  await p.click('button[type=submit]');
  await p.waitForURL('**/recovery-code', { timeout: 60000 });
}
async function signupFull(p, name) {
  await signup(p, name);
  const groups = (await p.innerText('body')).split('\n').map(s => s.trim()).filter(s => /^[0-9A-Z]{4}$/.test(s));
  if (groups.length !== 8) throw new Error('recovery code not shown as 8 groups: ' + groups);
  await p.check('input[type=checkbox]');
  await p.click('text=Continue');
  const n = parseInt((await p.innerText('body')).match(/Type group (\d+)/)[1]);
  await p.fill('#group', groups[n - 1]);
  await p.click('button:has-text("Continue")');
  await p.waitForURL(u => !u.pathname.startsWith('/recovery'), { timeout: 60000 });
  return groups.join('');
}
const dump = async p => console.log('---', p.url(), '\n', (await p.innerText('body')).slice(0, 700), '\n', await p.evaluate(() => [...document.querySelectorAll('input,button,a')].map(e => e.tagName + '#' + (e.id||'') + ' [' + (e.getAttribute('aria-label')||'') + '] ' + e.textContent.trim().slice(0,30)).join(' | ')));
module.exports = { signupFull, dump, browser, page, signup, BASE, PW };
