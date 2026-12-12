// Transfer sizes (cold vs warm cache) and per-redraw growth of listeners/nodes/heap.
const { chromium } = require('playwright');
const fs = require('fs');
const BASE = process.argv[2] || 'http://localhost:18080';

async function metrics(cdp) {
  await cdp.send('HeapProfiler.collectGarbage');
  const { metrics } = await cdp.send('Performance.getMetrics');
  const m = Object.fromEntries(metrics.map(x => [x.name, x.value]));
  return { heapKB: Math.round(m.JSHeapUsedSize / 1024), nodes: m.Nodes, listeners: m.JSEventListeners };
}
async function transfer(page) {
  return page.evaluate(() => {
    const nav = performance.getEntriesByType('navigation')[0];
    const res = performance.getEntriesByType('resource');
    const sum = (a) => a.reduce((t, e) => t + (e.transferSize || 0), 0);
    return { navKB: Math.round((nav ? nav.transferSize : 0) / 1024), resourcesKB: Math.round(sum(res) / 1024),
      resources: res.length, decodedKB: Math.round(res.reduce((t, e) => t + (e.decodedBodySize || 0), 0) / 1024),
      revalidated: res.filter(e => e.transferSize > 0 && e.transferSize < 1000).length };
  });
}

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('Performance.enable');
  const out = {};
  await page.goto(BASE + '/login');
  out.loginCold = await transfer(page);
  await page.fill('#username', process.env.HARNESS_USER);
  await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), page.click('button[type=submit]')]);
  out.firstPageAfterLogin = await transfer(page);
  await page.goto(BASE + '/servers', { waitUntil: 'networkidle' });
  out.warmServers = await transfer(page);
  await page.goto(BASE + '/certificates', { waitUntil: 'networkidle' });
  out.warmCertificates = await transfer(page);

  // Redraw growth on each DataTables page
  for (const path of ['/users', '/servers', '/pqc']) {
    await page.goto(BASE + path, { waitUntil: 'networkidle' });
    const tables = await page.evaluate(() => (window.DataTable && DataTable.tables ? DataTable.tables().length : -1));
    const series = [await metrics(cdp)];
    let reqs = 0; const count = r => { if (r.url().includes('/api/')) reqs++; };
    page.on('request', count);
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < 10; i++) {
        await page.evaluate(() => new Promise(res => {
          const t = DataTable.tables({ api: true }).table(0);
          t.one('draw', () => res()); t.ajax.reload(null, false);
        }));
      }
      series.push(await metrics(cdp));
    }
    // page forward/back through the server-side pages
    for (let i = 0; i < 10; i++) {
      await page.evaluate((i) => new Promise(res => {
        const t = DataTable.tables({ api: true }).table(0);
        t.one('draw', () => res()); t.page(i % 2 === 0 ? 'next' : 'previous').draw('page');
      }), i);
    }
    series.push(await metrics(cdp));
    // open/close the first row's detail (child row) if the table supports it
    page.off('request', count);
    out['redraw' + path] = { tables, apiRequestsFor40Draws: reqs, series };
  }

  // Detail/modal open-close growth on /servers (contacts modal) if present
  await page.goto(BASE + '/users', { waitUntil: 'networkidle' });
  const before = await metrics(cdp);
  let opened = 0;
  for (let i = 0; i < 20; i++) {
    const cell = await page.$('table tbody tr td.dt-control, table tbody tr td:first-child');
    if (!cell) break;
    await cell.click(); await page.waitForTimeout(150); await cell.click(); await page.waitForTimeout(100); opened++;
  }
  out.rowToggle = { opened, before, after: await metrics(cdp) };
  fs.writeFileSync('lifecycle.json', JSON.stringify(out, null, 1));
  console.log(JSON.stringify(out, null, 1));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
