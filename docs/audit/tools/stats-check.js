// GEN-6 re-check: count /api/v1/stats/* requests per page load, with the post-login page fully settled first.
const { chromium } = require('playwright');
const BASE = process.argv[2] || 'http://localhost:18080';
(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext()).newPage();
  await page.goto(BASE + '/login');
  await page.fill('#username', process.env.HARNESS_USER);
  await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), page.click('button[type=submit]')]);
  await page.waitForTimeout(1500);
  const out = {};
  for (const path of ['/users', '/servers', '/users', '/projects', '/users']) {
    const api = [];
    const on = r => { if (r.url().includes('/api/')) api.push(r.url().replace(BASE, '').replace(/&?_=\d+/, '')); };
    page.on('request', on);
    await page.goto(BASE + path, { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);
    page.off('request', on);
    (out[path] = out[path] || []).push(api);
  }
  console.log(JSON.stringify(out, null, 1));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
