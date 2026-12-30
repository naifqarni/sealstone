// Boot check: the app must render a sign-in or sign-up screen under the
// real CSP with no console errors. Run: NO_PROXY=127.0.0.1 node tests/e2e/boot.js
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  const logs = [];
  p.on('console', m => logs.push(m.type()+': '+m.text()));
  p.on('pageerror', e => logs.push('pageerror: '+e.message));
  await p.goto('http://127.0.0.1:8080/', {waitUntil:'networkidle'});
  await p.waitForTimeout(3000);
  await p.screenshot({path:'boot.png'});
  console.log('URL', p.url());
  console.log((await p.innerText('body')).slice(0,500));
  console.log(logs.join('\n'));
  const errors = logs.filter(l => l.startsWith('error') || l.startsWith('pageerror'));
  const shown = (await p.locator('input#username').count()) > 0;
  await b.close();
  if (errors.length || !shown) { console.error('BOOT FAILED'); process.exit(1); }
  console.log('BOOT OK');
})();
