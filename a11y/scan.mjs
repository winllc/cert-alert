// Scans CertAlert's pages with axe-core in Chromium and fails on serious or critical
// violations of WCAG 2.0/2.1 A and AA.
//
//   node scan.mjs <base-url> <report-dir> [username] [password]
//
// Run by AccessibilityScanTest (./gradlew a11yTest), which starts the application in its demo
// profile with a test license and passes the address. The demo publishes its accounts on the
// sign-in page; this signs in as the administrator, who sees every page. ContextPathScanTest
// runs it again with the application under a context path: <base-url> is then
// http://host:port/ca, and every path below is from there.
//
// Writes <report-dir>/axe-results.json (every violation, any impact) and axe-summary.md, and
// exits 1 if any page has a serious or critical violation, throws, or asks the application for
// something that is not there; 2 if a page could not be scanned.

import { chromium } from 'playwright';
import { AxeBuilder } from '@axe-core/playwright';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [base, out = 'build/reports/a11y', username = 'demo.admin', password = 'password'] = process.argv.slice(2);
if (!base) {
  console.error('usage: node scan.mjs <base-url> <report-dir> [username] [password]');
  process.exit(2);
}

// The application's origin, and the path it is served under: '' at the root, '/ca' under a
// context path of /ca.
const { origin, pathname } = new URL(base);
const prefix = pathname.replace(/\/+$/, '');
// A path below base, or a link as a page wrote it (which already carries the context path).
const urlOf = (path) => (/^[a-z]+:/.test(path) ? path : base + path);
const linked = (page, href) => new URL(href, page.url()).href;

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];
const BLOCKING = new Set(['serious', 'critical']);
// axe's best practices are reported too, for the self-audit, but never fail the scan: they go
// beyond what WCAG 2.1 AA requires.
const ADVISORY = 'best-practice';
const isWcag = (v) => v.tags.length > 0;
const blocks = (v) => isWcag(v) && BLOCKING.has(v.impact);

// Every page a person reaches, signed in as an administrator; detail pages are found from the
// tables. The sign-in and consent pages are scanned before signing in.
const PAGES = [
  ['People', '/users'],
  ['Servers', '/servers'],
  ['Certificates', '/certificates'],
  ['Projects', '/projects'],
  ['Metrics', '/metrics'],
  ['Post-quantum', '/pqc'],
  ['Notifications', '/notifications'],
  ['Administration', '/admin'],
  ['Audit log', '/admin/audit'],
  ['Integrations', '/admin/integrations'],
  ['Email templates', '/admin/email-templates'],
  ['License', '/admin/license'],
  ['Not found', '/no-such-page'],
];

const results = [];
let failedToScan = 0;
// An uncaught script error on any page: a broken button is not an accessibility violation,
// and axe would not see it, but a page that throws is not usable by anybody (FE-1).
const pageErrors = [];
// A request to the application's host outside the path it is served under, or one it answered
// 404: a page that did not load what it shows. A script that built its URL from the root of the
// host instead of from the application (FE-9) does both under a context path. The not-found
// page is the one 404 asked for.
const missed = [];

async function settle(page) {
  await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
  // The tables draw after their first request returns.
  await page.waitForTimeout(300);
}

async function scan(page, name, path, exclude = []) {
  try {
    if (path) {
      await page.goto(urlOf(path), { waitUntil: 'domcontentloaded' });
    }
    await settle(page);
    const builder = new AxeBuilder({ page }).withTags([...TAGS, ADVISORY]);
    for (const selector of exclude) {
      builder.exclude(selector);
    }
    const analysis = await builder.analyze();
    const violations = analysis.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      helpUrl: v.helpUrl,
      tags: v.tags.filter((t) => t.startsWith('wcag')),
      nodes: v.nodes.map((n) => ({ target: n.target.join(' '), summary: n.failureSummary })),
    }));
    results.push({ name, url: page.url(), violations, passes: analysis.passes.length });
    const blocking = violations.filter(blocks);
    const wcag = violations.filter(isWcag);
    console.log(`${blocking.length ? 'FAIL' : 'ok  '} ${name} (${page.url()}): ${wcag.length} WCAG violation(s), ${blocking.length} serious or critical; ${violations.length - wcag.length} best-practice note(s)`);
    for (const v of violations) {
      console.log(`     [${v.impact}${isWcag(v) ? '' : ', best practice'}] ${v.id}: ${v.help} - ${v.nodes.length} node(s): ${v.nodes.slice(0, 3).map((n) => n.target).join(' | ')}`);
    }
  } catch (error) {
    failedToScan++;
    console.log(`ERR  ${name} (${path}): ${error.message}`);
    results.push({ name, url: urlOf(path || ''), error: error.message, violations: [] });
  }
}

const browser = await chromium.launch();
try {
  const context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const page = await context.newPage();
  page.on('pageerror', (error) => {
    pageErrors.push({ url: page.url(), message: error.message, stack: error.stack });
    console.log(`ERR  page error on ${page.url()}: ${error.message}`);
  });
  page.on('response', (response) => {
    const url = new URL(response.url());
    if (url.origin !== origin) {
      return;
    }
    const outside = prefix !== '' && url.pathname !== prefix && !url.pathname.startsWith(prefix + '/');
    if (outside || (response.status() === 404 && url.pathname !== prefix + '/no-such-page')) {
      const request = response.request();
      missed.push({ page: page.url(), method: request.method(), url: response.url(), status: response.status() });
      console.log(`ERR  ${request.method()} ${response.url()} answered ${response.status()}${outside ? ', outside ' + prefix : ''} (on ${page.url()})`);
    }
  });

  // Before signing in: the consent banner, where it is on, and the sign-in page.
  await page.goto(base + '/login', { waitUntil: 'domcontentloaded' });
  if (page.url().includes('/consent')) {
    await scan(page, 'Notice and consent', null);
    await page.click('#consent-agree');
    await page.waitForURL((url) => !url.pathname.startsWith(prefix + '/consent'));
  }
  await scan(page, 'Sign in', '/login');

  await page.fill('#username', username);
  await page.fill('#password', password);
  await Promise.all([page.waitForLoadState('domcontentloaded'), page.click('form[action$="/login"] button[type=submit]')]);
  await settle(page);
  if (page.url().includes('/login')) {
    throw new Error(`could not sign in as ${username}`);
  }

  for (const [name, path] of PAGES) {
    await scan(page, name, path);
  }

  // A person, a server and a project: the first of each the tables link to.
  for (const [name, list, pattern] of [
    ['Person', '/users', /\/users\/\d+$/],
    ['Server', '/servers', /\/servers\/\d+$/],
    ['Project', '/projects', /\/projects\/\d+$/],
    // A server with a post-quantum TLS result on it: the Post-quantum page links them.
    ['Server, post-quantum TLS result', '/pqc', /\/servers\/\d+#pqc-endpoint$/],
  ]) {
    await page.goto(base + list, { waitUntil: 'domcontentloaded' });
    await settle(page);
    const hrefs = await page.$$eval('a[href]', (links) => links.map((a) => a.getAttribute('href')));
    const href = hrefs.find((h) => pattern.test(h));
    if (href) {
      await scan(page, name, linked(page, href));
    } else {
      console.log(`skip ${name}: no link found on ${list}`);
    }
  }

  // The Post-quantum page with what it folds away opened: the filters, the sources, the
  // policy form and - last, as another click would close it - the inventory's export menu with
  // its PDF report, which axe cannot see while they are collapsed.
  await page.goto(base + '/pqc', { waitUntil: 'domcontentloaded' });
  await settle(page);
  for (const selector of ['#pqc-filters-toggle', 'button[aria-controls="pqc-sources"]', 'button[aria-controls="pqc-policy-panel"]',
    '#pqc-export-toggle']) {
    const toggle = await page.$(selector);
    if (toggle) {
      await toggle.click();
    }
  }
  await page.waitForTimeout(400);
  await scan(page, 'Post-quantum, folded parts opened', null);

  // The email templates with a message previewed: the editor, the preview's facts, the
  // rendered message in its frame and the plain text, which are hidden until asked for.
  await page.goto(base + '/admin/email-templates', { waitUntil: 'domcontentloaded' });
  await settle(page);
  const openButton = page.locator('button.template-open').first();
  await openButton.waitFor({ timeout: 10000 }).catch(() => {});
  if (await openButton.count()) {
    await openButton.click();
    await page.waitForSelector('#template-editor:not(.d-none)', { timeout: 10000 }).catch(() => {});
    await page.click('#template-preview');
    await page.waitForSelector('#template-preview-card:not(.d-none)', { timeout: 10000 }).catch(() => {});
    await page.waitForTimeout(400);
    // The message's frame is sandboxed with nothing allowed, scripts included, so axe cannot
    // run inside it (and waits on it for ever): the page is scanned without it, and the
    // message on a page of its own.
    await scan(page, 'Email templates, a message previewed', null, ['#preview-html']);
    const message = await page.$eval('#preview-html', (frame) => frame.srcdoc).catch(() => '');
    if (message) {
      const messagePage = await context.newPage();
      await messagePage.setContent(message, { waitUntil: 'domcontentloaded' });
      await scan(messagePage, 'Email templates, the previewed message itself', null);
      await messagePage.close();
    } else {
      console.log('skip Email templates, the previewed message itself: nothing was previewed');
    }
  } else {
    console.log('skip Email templates, a message previewed: no template to open');
  }

  // Keyboard: a search table's row opens with Enter on its button, says so, and the certificate
  // detail it shows is scanned too.
  for (const [name, list] of [['People, a row opened', '/users'], ['Servers, a row opened', '/servers']]) {
    await page.goto(base + list, { waitUntil: 'domcontentloaded' });
    await settle(page);
    const toggle = page.locator('button.expand-toggle').first();
    if (await toggle.count()) {
      await toggle.focus();
      await page.keyboard.press('Enter');
      await page.waitForSelector('.cert-detail', { timeout: 10000 }).catch(() => {});
      const expanded = await toggle.getAttribute('aria-expanded');
      console.log(`${expanded === 'true' ? 'ok  ' : 'FAIL'} ${name}: Enter opens it (aria-expanded=${expanded})`);
      if (expanded !== 'true') {
        results.push({ name, url: base + list, violations: [{ id: 'keyboard-expand', impact: 'serious', tags: ['wcag2a', 'wcag211'], help: 'A row opens from the keyboard', nodes: [] }] });
      }
      await scan(page, name, null);
    }
  }

  // A form that is submitted, not only looked at: adding an allowed base DN used to throw
  // before any request was sent (FE-1), which only a page error reports. Whatever the server
  // answers - added, or refused - the page must say so in its status line.
  await page.goto(base + '/notifications', { waitUntil: 'domcontentloaded' });
  await settle(page);
  if (await page.locator('#allowed-dn-input').count()) {
    await page.fill('#allowed-dn-input', 'ou=a11y-scan,dc=example,dc=gov');
    await page.click('#allowed-dn-add');
    const said = await page
      .waitForFunction(() => document.querySelector('#allowed-dns-status').textContent.trim() !== '', null, { timeout: 10000 })
      .then(() => true, () => false);
    console.log(`${said ? 'ok  ' : 'FAIL'} adding an allowed base DN reports what happened`);
    if (!said) {
      results.push({ name: 'Notifications, add a base DN', url: base + '/notifications', violations: [{ id: 'form-submits', impact: 'serious', tags: ['wcag2a', 'wcag413'], help: 'Submitting the form reports its outcome', nodes: [] }] });
    }
  }

  // Directory values are text: a server whose ATO status is markup shows the markup as text
  // (FE-2). The response is rewritten in the browser, so the scan needs no such entry.
  await page.route('**/api/v1/datatables/servers**', async (route) => {
    const response = await route.fetch();
    // Anything but the table's JSON (a 404 page, say) goes through as it came, for the
    // request checks to report, rather than stopping the scan here.
    const json = response.ok() ? await response.json().catch(() => null) : null;
    if (!json) {
      await route.fulfill({ response });
      return;
    }
    if (json.data && json.data[0]) {
      json.data[0].atoStatus = '<b id="fe2-probe">markup</b>';
    }
    await route.fulfill({ response, json });
  });
  await page.goto(base + '/servers', { waitUntil: 'domcontentloaded' });
  await settle(page);
  const injected = await page.evaluate(() => {
    const api = window.DataTable && DataTable.tables({ api: true }).table(0);
    if (!api || !api.data().length) {
      return null;
    }
    const index = api.columns().dataSrc().toArray().indexOf('atoStatus');
    if (index >= 0) {
      api.column(index).visible(true);
    }
    return !!document.getElementById('fe2-probe');
  });
  await page.unroute('**/api/v1/datatables/servers**');
  if (injected === null) {
    console.log('skip directory values shown as text: no server rows');
  } else {
    console.log(`${injected ? 'FAIL' : 'ok  '} directory values are shown as text, not markup`);
    if (injected) {
      results.push({ name: 'Servers, directory values', url: base + '/servers', violations: [{ id: 'markup-in-cell', impact: 'critical', tags: ['wcag2a', 'wcag411'], help: 'Directory values are escaped before they are shown', nodes: [] }] });
    }
  }

  // The W3.6 behaviours, each failing the scan when it regresses.
  const check = (ok, name, path, id, help, tags = ['wcag2a', 'wcag211']) => {
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`);
    if (!ok) {
      results.push({ name, url: urlOf(path), violations: [{ id, impact: 'serious', tags, help, nodes: [] }] });
    }
  };

  // FE-4: a project's person picker from the keyboard - Tab or ArrowDown reaches the
  // suggestions, which stay open, and Escape closes them again.
  await page.goto(base + '/projects', { waitUntil: 'domcontentloaded' });
  await settle(page);
  const projectHref = (await page.$$eval('a[href]', (links) => links.map((a) => a.getAttribute('href'))))
    .find((h) => /\/projects\/\d+$/.test(h));
  if (projectHref && (await page.goto(linked(page, projectHref), { waitUntil: 'domcontentloaded' }), await page.locator('#project-user-input').count())) {
    await settle(page);
    await page.fill('#project-user-input', '');
    await page.type('#project-user-input', 'de', { delay: 50 });
    const listed = await page.waitForSelector('#project-user-suggestions .project-suggestion', { timeout: 10000 }).then(() => true, () => false);
    if (listed) {
      await page.keyboard.press('Tab');
      await page.waitForTimeout(300);
      const tabbed = await page.evaluate(() => document.activeElement && document.activeElement.classList.contains('project-suggestion')
        && document.querySelector('#project-user-suggestions').classList.contains('show'));
      check(tabbed, 'FE-4 Tab from a picker reaches its suggestions, which stay open', page.url(), 'keyboard-picker', 'A suggestion list can be reached from the keyboard');
      await page.keyboard.press('ArrowUp');
      const back = await page.evaluate(() => document.activeElement.id === 'project-user-input'
        && document.querySelector('#project-user-suggestions').classList.contains('show'));
      await page.keyboard.press('ArrowDown');
      const down = await page.evaluate(() => document.activeElement.classList.contains('project-suggestion'));
      check(back && down, 'FE-4 ArrowUp and ArrowDown move between the box and its suggestions', page.url(), 'keyboard-picker-arrows', 'A suggestion list can be used with the arrow keys');
      await page.keyboard.press('Escape');
      const closed = await page.evaluate(() => !document.querySelector('#project-user-suggestions').classList.contains('show')
        && document.activeElement.id === 'project-user-input'
        && document.activeElement.getAttribute('aria-expanded') === 'false');
      check(closed, 'FE-4 Escape closes the suggestions and returns to the box', page.url(), 'keyboard-picker-escape', 'Escape closes a suggestion list');
    } else {
      console.log('skip FE-4: no suggestions for "de"');
    }
  } else {
    console.log('skip FE-4: no project, or no picker on it');
  }

  // FE-11: an audit row opens its detail from the keyboard.
  await page.goto(base + '/admin/audit', { waitUntil: 'domcontentloaded' });
  await settle(page);
  if (await page.locator('#audit-log button.audit-open').count()) {
    await page.locator('#audit-log button.audit-open').first().focus();
    await page.keyboard.press('Enter');
    const opened = await page.waitForSelector('#audit-detail.show', { timeout: 10000 }).then(() => true, () => false);
    check(opened, 'FE-11 Enter on an audit row opens its detail', '/admin/audit', 'keyboard-audit-row', 'An audit event opens from the keyboard');
    await page.keyboard.press('Escape');
  } else {
    check(false, 'FE-11 the audit rows have a button to open them', '/admin/audit', 'keyboard-audit-row', 'An audit event opens from the keyboard');
  }

  // FE-5: an answer to an older search that arrives after a newer one is not shown.
  await page.goto(base + '/admin/audit', { waitUntil: 'domcontentloaded' });
  await settle(page);
  await page.route('**/api/v1/admin/audit/events?**', async (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    if (q === 'a') {
      await new Promise((resolve) => setTimeout(resolve, 2000));
      await route.fulfill({ json: { content: [{ seq: 999999, time: new Date().toISOString(), severity: 'info', action: 'fe5.stale-answer',
        outcome: 'success', actorType: 'system' }], totalElements: 1, last: true } }).catch(() => {});
    } else {
      await route.continue();
    }
  });
  await page.type('#f-q', 'a');
  await page.waitForTimeout(600);
  await page.type('#f-q', 'dmin');
  await page.waitForTimeout(3000);
  const stale = await page.evaluate(() => document.querySelector('#audit-log tbody').textContent.includes('fe5.stale-answer'));
  await page.unroute('**/api/v1/admin/audit/events?**');
  check(!stale, 'FE-5 an older search answering late does not replace a newer one', '/admin/audit', 'stale-response', 'Results match the search shown', ['wcag2a', 'wcag332']);

  // FE-6: the search box of a column shown after the table was built searches it.
  await page.goto(base + '/users', { waitUntil: 'domcontentloaded' });
  await settle(page);
  const uidIndex = await page.evaluate(() => {
    const api = window.DataTable && DataTable.tables({ api: true }).table(0);
    const index = api ? api.columns().dataSrc().toArray().indexOf('uid') : -1;
    if (index >= 0) {
      api.column(index).visible(true);
    }
    return index;
  });
  if (uidIndex >= 0) {
    const searched = page.waitForRequest((request) => request.url().includes('/api/v1/datatables/users')
      && (() => { try { return JSON.parse(request.postData()).columns[uidIndex].search.value === 'fe6probe'; } catch (e) { return false; } })(),
    { timeout: 5000 }).then(() => true, () => false);
    await page.locator('tfoot input[aria-label="Filter by UID"]').fill('fe6probe');
    check(await searched, 'FE-6 a column shown later is searched by its box', '/users', 'column-search', 'Each column search box filters its column', ['wcag2a', 'wcag412']);
  } else {
    console.log('skip FE-6: no UID column');
  }

  // FE-7: a double click on Create token sends one request.
  await page.goto(base + '/admin/integrations', { waitUntil: 'domcontentloaded' });
  await settle(page);
  if (await page.locator('#api-token-form').count()) {
    const toggle = page.locator('#api-token-new');
    if (await toggle.count()) {
      await toggle.click();
      await page.waitForTimeout(400);
    }
    await page.fill('#api-token-name', 'fe7-probe');
    const scope = page.locator('#api-token-scopes input[type=checkbox]').first();
    if (await scope.count()) {
      await scope.check();
    }
    let posts = 0;
    const count = (request) => {
      if (request.method() === 'POST' && /\/api\/v1\/admin\/api-tokens$|\/tokens$/.test(new URL(request.url()).pathname)) {
        posts++;
      }
    };
    page.on('request', count);
    await page.locator('#api-token-form [type=submit]').dblclick();
    await page.waitForTimeout(2000);
    page.off('request', count);
    check(posts === 1, `FE-7 a double click creates one token (${posts} request(s))`, '/admin/integrations', 'double-submit', 'A form sends once per press', ['wcag2a', 'wcag326']);
  } else {
    console.log('skip FE-7: no token form');
  }

  // FE-8: the copy button of a secret shown once says "Copied" only when it was copied. The
  // demo makes no token or webhook, so the field is filled in the page; the clipboard is made
  // to refuse, and the older way of copying with it, and then to accept.
  for (const [path, field, button] of [
    ['/admin/integrations', '#api-token-secret', '#api-token-copy'],
    ['/admin/integrations', '#webhook-secret', '#webhook-copy'],
    ['/admin/audit', '#audit-token-secret', '#audit-token-copy'],
  ]) {
    await page.goto(base + path, { waitUntil: 'domcontentloaded' });
    await settle(page);
    if (!(await page.locator(button).count())) {
      console.log(`skip FE-8 ${button}: not on the page`);
      continue;
    }
    const said = await page.evaluate(async ({ field, button }) => {
      const input = document.querySelector(field);
      const copy = document.querySelector(button);
      input.value = 'fe8-probe, not a secret';
      const press = async (accepted) => {
        navigator.clipboard.writeText = () => (accepted
          ? Promise.resolve()
          : Promise.reject(new DOMException('Write permission denied.', 'NotAllowedError')));
        document.execCommand = () => false;
        copy.textContent = 'Copy';
        copy.click();
        await new Promise((resolve) => setTimeout(resolve, 300));
        return copy.textContent.trim();
      };
      return { refused: await press(false), accepted: await press(true) };
    }, { field, button });
    check(said.refused !== 'Copied' && said.accepted === 'Copied',
      `FE-8 ${button} says it copied only when it did (refused: "${said.refused}"; accepted: "${said.accepted}")`,
      path, 'copy-outcome', 'A copy button says whether it copied', ['wcag2a', 'wcag413']);
  }

  // FE-3: a refused change keeps a signed-in person where they are and says so. The demo
  // says it is a demo instead, so the page is served without its demo marker for this.
  await page.route('**/projects', async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace(/<meta name="cert-alert-demo"[^>]*>/, '');
    await route.fulfill({ response, body });
  });
  await page.route('**/api/v1/projects/*', (route) => route.request().method() === 'DELETE'
    ? route.fulfill({ status: 403, json: { title: 'Forbidden', status: 403 } })
    : route.continue());
  await page.goto(base + '/projects', { waitUntil: 'domcontentloaded' });
  await settle(page);
  if (await page.locator('.project-delete').count()) {
    await page.locator('.project-delete').first().click();
    const said = await page.waitForFunction(() => {
      const notice = document.getElementById('demo-notice');
      return notice && notice.classList.contains('is-shown') && /not allowed/.test(notice.textContent);
    }, null, { timeout: 10000 }).then(() => true, () => false);
    check(said && !page.url().includes('/login'), 'FE-3 a refusal while signed in is said, not sent to sign in', '/projects', 'refusal-stays', 'A refused change says why and keeps the page', ['wcag2a', 'wcag331']);
  } else {
    console.log('skip FE-3: no project to delete');
  }
  await page.unroute('**/projects');
  await page.unroute('**/api/v1/projects/*');

  // Keyboard: the skip link is the first thing Tab reaches, and it moves focus to the main region.
  await page.goto(base + '/users', { waitUntil: 'domcontentloaded' });
  await page.keyboard.press('Tab');
  const first = await page.evaluate(() => ({
    text: document.activeElement && document.activeElement.textContent.trim(),
    href: document.activeElement && document.activeElement.getAttribute('href'),
  }));
  const skip = first.href === '#main-content';
  console.log(`${skip ? 'ok  ' : 'FAIL'} skip link first in tab order (${JSON.stringify(first)})`);
  if (skip) {
    await page.keyboard.press('Enter');
    const focused = await page.evaluate(() => document.activeElement && document.activeElement.id);
    console.log(`${focused === 'main-content' ? 'ok  ' : 'FAIL'} skip link moves focus to the main region (${focused})`);
    if (focused !== 'main-content') {
      results.push({ name: 'Skip link', url: base + '/users', violations: [{ id: 'skip-link-target', impact: 'serious', tags: ['wcag2a', 'wcag241'], help: 'The skip link moves focus to the main region', nodes: [] }] });
    }
  } else {
    results.push({ name: 'Skip link', url: base + '/users', violations: [{ id: 'skip-link', impact: 'serious', tags: ['wcag2a', 'wcag241'], help: 'A skip link is the first focusable element', nodes: [] }] });
  }
} finally {
  await browser.close();
}

mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'axe-results.json'), JSON.stringify({ base, tags: TAGS, results }, null, 2));
const blocking = results.flatMap((r) => r.violations.filter((v) => v.tags && blocks(v)).map((v) => ({ page: r.name, ...v })));
const lines = [
  '# axe-core scan',
  '',
  `Rules: ${TAGS.join(', ')}. Fails on: ${[...BLOCKING].join(', ')}.`,
  '',
  '| Page | WCAG violations | Serious or critical | Best-practice notes |',
  '| --- | --- | --- | --- |',
  ...results.map((r) => `| ${r.name} | ${r.error ? 'not scanned: ' + r.error : r.violations.filter((v) => !v.tags || isWcag(v)).length} | ${r.violations.filter((v) => !v.tags || blocks(v)).length} | ${r.violations.filter((v) => v.tags && !isWcag(v)).length} |`),
  '',
  ...results.flatMap((r) => r.violations.map((v) => `- **${r.name}** [${v.impact}${v.tags && !isWcag(v) ? ', best practice' : ''}] \`${v.id}\`: ${v.help} (${v.nodes.length} node(s))`)),
];
writeFileSync(join(out, 'axe-summary.md'), lines.join('\n') + '\n');

if (pageErrors.length) {
  writeFileSync(join(out, 'page-errors.json'), JSON.stringify(pageErrors, null, 2));
  console.log(`${pageErrors.length} uncaught page error(s); see ${join(out, 'page-errors.json')}`);
  process.exit(1);
}
if (missed.length) {
  writeFileSync(join(out, 'missed-requests.json'), JSON.stringify(missed, null, 2));
  console.log(`${missed.length} request(s) for something the application does not have; see ${join(out, 'missed-requests.json')}`);
  process.exit(1);
}
if (failedToScan) {
  console.log(`${failedToScan} page(s) could not be scanned`);
  process.exit(2);
}
if (blocking.length) {
  console.log(`${blocking.length} serious or critical violation(s); see ${join(out, 'axe-summary.md')}`);
  process.exit(1);
}
console.log('No serious or critical violations.');
