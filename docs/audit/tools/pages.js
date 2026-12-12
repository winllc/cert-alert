// Audit runtime harness: page weight, requests, console errors, timings, heap and listener
// growth under repeated interaction. Usage: node pages.js http://localhost:18080 out.json
const { chromium } = require('playwright');
const fs = require('fs');

const BASE = process.argv[2] || 'http://localhost:18080';
const OUT = process.argv[3] || 'pages.json';
const PAGES = ['/users', '/servers', '/certificates', '/projects', '/metrics', '/notifications',
  '/pqc', '/admin', '/admin/integrations', '/admin/email-templates', '/admin/audit', '/admin/license'];

async function cdpMetrics(cdp) {
  await cdp.send('HeapProfiler.collectGarbage');
  const { metrics } = await cdp.send('Performance.getMetrics');
  const m = Object.fromEntries(metrics.map(x => [x.name, x.value]));
  return { heapUsedKB: Math.round(m.JSHeapUsedSize / 1024), nodes: m.Nodes, listeners: m.JSEventListeners,
    documents: m.Documents, layoutCount: m.LayoutCount, scriptDurationMs: Math.round(m.ScriptDuration * 1000),
    taskDurationMs: Math.round(m.TaskDuration * 1000) };
}

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('Performance.enable');

  const log = { console: [], pageErrors: [], failed: [] };
  page.on('console', m => { if (['error', 'warning'].includes(m.type())) log.console.push({ url: page.url(), type: m.type(), text: m.text().slice(0, 300) }); });
  page.on('pageerror', e => log.pageErrors.push({ url: page.url(), text: String(e).slice(0, 300) }));
  page.on('requestfailed', r => log.failed.push({ url: r.url(), err: r.failure() && r.failure().errorText }));

  // Sign in (demo: binding as a seeded account).
  await page.goto(BASE + '/login');
  const user = process.env.HARNESS_USER;
  await page.fill('#username', user);
  await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation(), page.click('button[type=submit]')]);
  // Consent banner, if any
  const consent = await page.$('form[action*="consent"] button[type=submit]');
  if (consent) { await Promise.all([page.waitForNavigation(), consent.click()]); }
  const results = { signedInAt: page.url(), pages: [] };

  for (const path of PAGES) {
    const reqs = [];
    const onResp = async (resp) => {
      const req = resp.request();
      let size = Number(resp.headers()['content-length'] || 0);
      try { if (!size) size = (await resp.body()).length; } catch (e) { /* redirects */ }
      reqs.push({ url: req.url().replace(BASE, ''), type: req.resourceType(), status: resp.status(), bytes: size,
        cache: resp.headers()['cache-control'] || '', enc: resp.headers()['content-encoding'] || '' });
    };
    page.on('response', onResp);
    const t0 = Date.now();
    const nav = await page.goto(BASE + path, { waitUntil: 'networkidle' }).catch(e => null);
    const wall = Date.now() - t0;
    await page.waitForTimeout(500);
    page.off('response', onResp);
    const timing = await page.evaluate(() => {
      const n = performance.getEntriesByType('navigation')[0];
      return n ? { ttfb: Math.round(n.responseStart), dcl: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd), docBytes: n.transferSize } : null;
    });
    const lcp = await page.evaluate(() => new Promise(res => {
      let v = 0; try { new PerformanceObserver(l => { for (const e of l.getEntries()) v = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true }); } catch (e) {}
      setTimeout(() => res(Math.round(v)), 300);
    }));
    const m = await cdpMetrics(cdp);
    const ids = await page.evaluate(() => { const c = {}; document.querySelectorAll('[id]').forEach(e => c[e.id] = (c[e.id] || 0) + 1); return Object.entries(c).filter(([, n]) => n > 1); });
    results.pages.push({ path, status: nav && nav.status(), finalUrl: page.url().replace(BASE, ''), wallMs: wall, timing, lcp, metrics: m, duplicateIds: ids,
      requests: reqs.length, api: reqs.filter(r => r.url.startsWith('/api/')).map(r => r.url),
      totalKB: Math.round(reqs.reduce((a, r) => a + r.bytes, 0) / 1024),
      byType: reqs.reduce((a, r) => { a[r.type] = (a[r.type] || 0) + 1; return a; }, {}),
      biggest: reqs.sort((a, b) => b.bytes - a.bytes).slice(0, 6).map(r => `${r.url} ${Math.round(r.bytes / 1024)}KB enc=${r.enc} cc=${r.cache}`) });
  }

  // Lifecycle: repeated table interactions on /users.
  const life = {};
  await page.goto(BASE + '/users', { waitUntil: 'networkidle' });
  life.start = await cdpMetrics(cdp);
  let apiCalls = 0;
  const count = r => { if (r.url().includes('/api/')) apiCalls++; };
  page.on('request', count);
  const search = await page.$('input[type=search]');
  if (search) {
    // Typing a 6-character term at human speed: how many table requests does it cost?
    apiCalls = 0;
    await search.type('smithe', { delay: 120 });
    await page.waitForTimeout(1200);
    life.requestsForTypingSixChars = apiCalls;
    await search.fill('');
    await page.waitForTimeout(1000);
  }
  apiCalls = 0;
  for (let i = 0; i < 30; i++) {
    const next = await page.$('.dt-paging-button.next:not(.disabled), button.dt-paging-button.next:not(.disabled)');
    if (!next) break;
    await next.click();
    await page.waitForLoadState('networkidle');
  }
  life.after30Pages = await cdpMetrics(cdp);
  life.requestsFor30Pages = apiCalls;
  // Navigation loop between pages
  for (let i = 0; i < 10; i++) {
    await page.goto(BASE + '/servers', { waitUntil: 'networkidle' });
    await page.goto(BASE + '/users', { waitUntil: 'networkidle' });
  }
  life.after10RoundTrips = await cdpMetrics(cdp);
  page.off('request', count);
  results.lifecycle = life;
  results.log = log;
  fs.writeFileSync(OUT, JSON.stringify(results, null, 2));
  await browser.close();
  console.log('wrote', OUT);
})().catch(e => { console.error(e); process.exit(1); });
