const { chromium } = require('playwright');
const fs = require('fs');
const BASE = process.argv[2];
(async () => {
  const browser = await chromium.launch(); const ctx = await browser.newContext(); const page = await ctx.newPage();
  await page.goto(BASE + '/login'); await page.fill('#username', process.env.HARNESS_USER); await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), page.click('button[type=submit]')]);
  const caps = [];
  page.on('request', r => { if (r.url().includes('/api/v1/datatables') || r.url().includes('/api/v1/certificates')) caps.push({ method: r.method(), url: r.url().replace(BASE, ''), headers: r.headers(), body: r.postData() }); });
  for (const p of ['/users', '/servers', '/certificates', '/pqc']) await page.goto(BASE + p, { waitUntil: 'networkidle' });
  const cookies = await ctx.cookies();
  fs.writeFileSync('captured.json', JSON.stringify({ cookies, caps }, null, 1));
  await browser.close();
})();
