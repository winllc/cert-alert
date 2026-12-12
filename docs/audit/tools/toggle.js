// Listener / node growth per expand-collapse of a row's certificate detail.
const { chromium } = require('playwright');
const BASE = process.argv[2] || 'http://localhost:18080';
async function m(cdp) {
  await cdp.send('HeapProfiler.collectGarbage');
  const { metrics } = await cdp.send('Performance.getMetrics');
  const x = Object.fromEntries(metrics.map(v => [v.name, v.value]));
  return { heapKB: Math.round(x.JSHeapUsedSize / 1024), nodes: x.Nodes, listeners: x.JSEventListeners };
}
(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('Performance.enable');
  await page.goto(BASE + '/login');
  await page.fill('#username', process.env.HARNESS_USER); await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), page.click('button[type=submit]')]);
  for (const path of ['/users', '/servers']) {
    await page.goto(BASE + path, { waitUntil: 'networkidle' });
    const out = [{ toggles: 0, ...(await m(cdp)) }];
    let n = 0;
    for (const target of [10, 20, 40, 80]) {
      while (n < target) {
        const cell = await page.$('table tbody tr:first-child td.expand');
        if (!cell) { console.log('no td.expand on', path); break; }
        await cell.click();
        await page.waitForResponse(r => r.url().includes('/api/'), { timeout: 5000 }).catch(() => {});
        await page.waitForTimeout(80);
        await (await page.$('table tbody tr:first-child td.expand')).click();
        await page.waitForTimeout(40);
        n++;
      }
      const shown = await page.evaluate(() => document.querySelectorAll('.cert-detail').length);
      out.push({ toggles: n, detailNodesInDom: shown, ...(await m(cdp)) });
    }
    console.log(path, JSON.stringify(out));
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
