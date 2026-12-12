// Runtime confirmation of FE-1 ($.trim under jQuery 4) and FE-2 (unrendered DataTables columns as HTML).
const { chromium } = require('playwright');
const BASE = process.argv[2] || 'http://localhost:18080';
(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext()).newPage();
  const errors = [], csp = [], posts = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (/Content Security Policy/i.test(m.text())) csp.push(m.text().slice(0, 160)); });
  page.on('request', r => { if (r.method() !== 'GET') posts.push(r.method() + ' ' + new URL(r.url()).pathname); });
  await page.goto(BASE + '/login');
  await page.fill('#username', process.env.HARNESS_USER); await page.fill('#password', process.env.HARNESS_PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), page.click('button[type=submit]')]);
  const out = {};
  // FE-1
  await page.goto(BASE + '/notifications', { waitUntil: 'networkidle' });
  out.jqueryVersion = await page.evaluate(() => window.jQuery && jQuery.fn.jquery);
  out.typeofTrim = await page.evaluate(() => typeof jQuery.trim);
  out.formPresent = await page.locator('#allowed-dn-form').count();
  if (out.formPresent) {
    posts.length = 0; errors.length = 0;
    await page.fill('#allowed-dn-input', 'ou=servers,dc=example,dc=test');
    await page.locator('#allowed-dn-form [type=submit]').click();
    await page.waitForTimeout(1500);
    out.fe1 = { pageErrors: errors.slice(), requestsAfterSubmit: posts.slice() };
  }
  // FE-2: rewrite one server row so atoStatus carries markup, then show that column.
  errors.length = 0;
  await page.route('**/api/v1/datatables/servers**', async route => {
    const resp = await route.fetch(); const json = await resp.json();
    if (json.data && json.data[0]) {
      json.data[0].atoStatus = '<b id="fe2-probe">markup</b><img id="fe2-img" src="x" data-x="1">';
      json.data[0].dutyOrganization = '<img src=x onerror="window.__fe2=1">';
    }
    await route.fulfill({ response: resp, json });
  });
  await page.goto(BASE + '/servers', { waitUntil: 'networkidle' });
  out.fe2 = await page.evaluate(() => {
    const api = DataTable.tables({ api: true }).table(0);
    const idx = api.columns().dataSrc().toArray();
    ['atoStatus', 'dutyOrganization'].forEach(n => { const i = idx.indexOf(n); if (i >= 0) api.column(i).visible(true); });
    return new Promise(res => setTimeout(() => res({
      boldElementCreated: !!document.getElementById('fe2-probe'),
      imgElementCreated: !!document.getElementById('fe2-img'),
      onerrorExecuted: window.__fe2 === 1,
      cellText: (document.getElementById('fe2-probe') || {}).outerHTML || null }), 800));
  });
  out.fe2.cspViolations = csp.slice(0, 3);
  console.log(JSON.stringify(out, null, 1));
  await browser.close();
})();
