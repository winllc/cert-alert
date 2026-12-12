# Frontend and plugin audit

cert-alert at HEAD 6c83737 (tag v0.0.8). Audit date: 2026-12-12.

This document covers the browser side of the application:
- the third-party libraries ("plugins") the pages load;
- their load order and dependencies;
- which scripts and API endpoints each page uses;
- lifecycle and memory behaviour measured in a real browser;
- finding FE-10 (asset delivery), which is written in full here.

The other FE findings are summarised in section 7 and written in full in their home documents in this folder: SECURITY_REPORT.md, BUG_REPORT.md and PERFORMANCE_REPORT.md. ARCHITECTURE_REVIEW.md covers the GEN-1, GEN-2 and GEN-5 dependency and build items.

Severity scale: Critical, High, Medium, Low, Informational. Confidence: Confirmed, High confidence, Potential. Where the lead auditor's register changed a reviewer's severity or confidence, the register value is used.

---

## 1. Scope and method

### 1.1 Static review (frontend reviewer)

| Area | What was reviewed |
|---|---|
| JavaScript | All 28 files in `src/main/resources/static/js` (5,946 lines): admin, audit-log, audit-table, audit-trail, certificates, column-chooser, demo-accounts, directory-table, email-templates, filter-panel, integrations, license, metrics, notifications, pqc-section, pqc, project-detail, project-filter, projects, server-attributes, server-contacts, server-detail, server-probe, servers-table, session-timeout, sync, user-addresses, users-table |
| CSS | `static/css/app.css`, `static/css/pqc.css` |
| Templates | Every page template (21: admin, audit, certificates, consent, email-templates, error, integrations, license, license-required, login, metrics, not-found, notifications, pqc, project-detail, projects, server-detail, servers, unlicensed, user-detail, users), every `fragments/*.html`, and `templates/email/*` (escaping only) |
| Build | `build.gradle.kts:104-110` (webjars) |
| Java | `security/SecurityHeaders.java`, `security/StaticAssetsConfig.java`, `web/DataTablesRequests.java`, `web/DirectoryDataTablesController.java`, `web/CurrentUserAdvice.java`. Read for context: `SecurityConfig`, `AuditingAccessDeniedHandler`, `ReadOnlyRoleFilter`, `ViewController` (/login), `ServerAttributeService`, `web/dto/PageResponse` |
| Configuration | `application.yml`: resource cache (66-74), `include-message: never` (121), `contact-editors: ADMIN` (440) |
| Accessibility | `a11y/scan.mjs`, `package.json`, `docs/accessibility/wcag-2.1-aa-self-audit.md` |
| Tests | `StaticAssetsTest`, `SecurityHeadersTest`, `LayoutTest`, `AccessibilityScanTest`, `AllowedBaseDnApiTest` |

The reviewer could not find the webjars locally: they were not in the Gradle cache. So the reviewer could not measure library sizes, look inside the webjars, or run jQuery 4. The lead auditor later measured these at runtime. Every size in this document is the lead's measurement. Where nobody measured a value, it says "not measured".

### 1.2 Runtime checks (lead auditor)

**Environment** (RUNTIME.md):
- 4 vCPU / 15 GiB container, OpenJDK 21.0.13, PostgreSQL 16.15 (local, throwaway), Chromium driven by Playwright.
- The application at HEAD 6c83737 ran in a scratch worktree as an isolated `@SpringBootTest` harness on fixed port 18080 (management port 18081).
- Profiles `test` and `demo`, with a test licence.
- A generated directory of 4,007 entries: 3,000 people, 1,000 servers and the demo accounts.
- Hikari pool of 10, LDAP page size 500, batch size 200.
- All browser checks were signed in with the demo administrator account.

**What was measured:**

| Check | Method |
|---|---|
| Page survey, 12 routes | TTFB, DOMContentLoaded (DCL), LCP, request count, JS heap, DOM nodes, event listeners, API calls on load. Also recorded: console errors, page errors, failed requests and duplicate element IDs (raw output: `working/pages-pg.json`) |
| Static assets | `curl`: `Content-Encoding`, raw and gzip sizes, `Cache-Control`, `ETag`, `Last-Modified`, `If-None-Match` → 304 |
| Transfer sizes, cold and warm | Resource Timing `transferSize` for: the login page (cold cache), the first page after login, a warm `/servers` and a warm `/certificates`. A resource counts as "revalidated" when 0 < `transferSize` < 1,000 bytes (`tools/lifecycle.js`) |
| Heap, nodes, listeners | Chrome DevTools Protocol `Performance.getMetrics` (`JSHeapUsedSize`, `Nodes`, `JSEventListeners`). Each sample was taken after a forced garbage collection (`HeapProfiler.collectGarbage`) |
| Table redraws | 40 draws on each of `/users`, `/servers` and `/pqc`: 30 × `ajax.reload(null, false)` in three rounds of 10, then 10 page-next/page-previous draws. Sampled at load and after each block |
| Row expand/collapse | First run: on `/users`, the first row's first cell clicked twice (expand, then collapse), 20 times. Follow-up (`tools/toggle.js`, harness restarted on the same database): samples at 10/20/40/80 cycles on `/users` and `/servers`, then 80/160/320/480 cycles on `/users`. Each cycle waits for the detail request before collapsing |
| Navigation | 10 round trips `/servers` ↔ `/users` |
| Search debounce | 6 characters typed into the users table search at 120 ms per character; requests counted |
| Targeted probes | FE-1 (jQuery 4 `$.trim`) and FE-2 (unrendered columns), in `tools/fe-probe.js` |
| Server-side load test and EXPLAIN | Reported in PERFORMANCE_REPORT.md. Used here only where a figure bears on a browser call |

**Row-toggle follow-up.** The first run recorded only 20 cycles. The lead then ran the 10–80 and 80–480 cycle series (section 5.3), which closed the question.

### 1.3 Open items after the runtime checks

The lead's runtime checks resolved five open questions:
- library sizes are now measured;
- the DataTables webjar ships `dataTables.min.js`;
- jQuery 4.0.0 has no `jQuery.trim` (FE-1 confirmed);
- DataTables 3 writes an unrendered cell value as HTML (FE-2 confirmed);
- the row expand/collapse growth is a one-time step, not a leak (section 5.3).

Still not verified:
- Whether the Tabler 1.6.1 bundle exposes `window.bootstrap` or `window.tabler`. The code accepts either (`audit-log.js:135`).
- Whether DataTables 3 detaches the footer cells of columns that are hidden at start-up. This is the premise of FE-6, and the code's own comment at `directory-table.js:579-580` asserts it.
- Sizes of `dataTables.bootstrap5.js` and `dataTables.bootstrap5.css`, and gzip sizes of everything except `tabler.min.css` and `dataTables.js`.
- Whether an ingress or proxy in front of a production deployment compresses responses.

---

## 2. Plugin and library inventory

### 2.1 Inventory

"Layout pages" are the 18 templates that include the `scripts` fragment (`fragments/layout.html:347-358`): admin, audit, certificates, email-templates, error, integrations, license, license-required, metrics, not-found, notifications, pqc, project-detail, projects, server-detail, servers, user-detail and users.

The other three templates, login, consent and unlicensed, include only the shared `head` fragment (`login.html:3`, `consent.html:3`, `unlicensed.html:7`). That fragment holds the three stylesheets (`layout.html:30-32`). These three pages therefore load the CSS but not the library scripts.

| Library | Version | Files loaded (exact URL, `layout.html` line) | Pages that load it | Initialisation (file:line) | Actually used on | Duplicates / conflicts | Size (lead-measured) | Notes |
|---|---|---|---|---|---|---|---|---|
| jQuery | 4.0.0 (`build.gradle.kts:105`). 4.0.0 confirmed at runtime (`jQuery.fn.jquery`) | `/webjars/jquery/jquery.min.js` (:348) | 18 layout pages | `$.ajaxSetup({headers})` with the CSRF header, in a ready callback, `directory-table.js:53-58` | All 18 layout pages (every app script uses it) | None. Loaded once; no jQuery Migrate | 78,748 B raw; gzip not measured | jQuery 4 removed `jQuery.trim`. Its one use breaks the allowed-DN form (FE-1, confirmed at runtime). No other removed API is used (static grep) |
| DataTables core | 3.0.4 (`build.gradle.kts:106`). Served from versioned path `/webjars/datatables/3.0.4/...` | `/webjars/datatables/js/dataTables.js` (:349), the unminified build | 18 layout pages | `directory-table.js:577` (`initTable`, called from `users-table.js:84`, `servers-table.js:173`, `audit-table.js:50`, `admin.js:97` [dead branch]); `pqc.js:84` | 5 pages: users, servers, pqc, server-detail, user-detail. Runtime: one instance per table page (`DataTable.tables()` = 1 on /users, /servers, /pqc) | None | `dataTables.js` 436,374 B raw / 109,475 B gzip. The webjar also ships `dataTables.min.js`, 121,932 B raw (not loaded; gzip not measured) | Loaded and parsed on 13 layout pages that never call it (FE-10). Columns without `render` are inserted as HTML (FE-2). DataTables 3 sends its own requests without jQuery, so `$.ajaxSetup` does not reach them; the table ajax options carry the CSRF header themselves (`directory-table.js:546`, `pqc.js:121`) |
| DataTables Bootstrap 5 integration | 3.0.4 (same webjar) | `/webjars/datatables/js/dataTables.bootstrap5.js` (:350); `/webjars/datatables/css/dataTables.bootstrap5.css` (:31) | JS: 18 layout pages. CSS: all 21 templates (shared `head`) | Automatic once core is loaded | Same 5 pages | None | Not measured (JS or CSS) | Styles DataTables with the Bootstrap 5 classes that Tabler's CSS provides |
| Tabler core (CSS plus JS; bundles Bootstrap 5 JS) | 1.6.1 (`build.gradle.kts:110`, `org.webjars.npm:tabler__core`). Served from `/webjars/tabler__core/1.6.1/...` | `/webjars/tabler__core/dist/css/tabler.min.css` (:30); `/webjars/tabler__core/dist/js/tabler.min.js` (:351) | CSS: all 21 templates. JS: 18 layout pages | Declarative `data-bs-toggle` (collapse, dropdown, modal) across templates; `Modal.getOrCreateInstance` at `audit-log.js:135`; dropdown markup generated by `column-chooser.js:93` | All pages (navbar dropdowns, collapses) | No separate Bootstrap is loaded | `tabler.min.css` 635,394 B raw / 79,895 B gzip. `tabler.min.js` 135,181 B raw; gzip not measured | Icons are an inline SVG sprite (`fragments/icons.html`); no icon font. Which global the bundle exposes (`bootstrap` or `tabler`) is not verified; the one programmatic call accepts either |
| webjars-locator-lite | Managed by Spring Boot (`build.gradle.kts:104`) | None (server-side; resolves the version-less `/webjars/...` URLs) | n/a | n/a | n/a | n/a | n/a | Rendered pages request versioned paths (`/webjars/tabler__core/1.6.1/...`, RUNTIME.md). `StaticAssetsTest` checks only the jQuery URL; nothing tests that the DataTables and Tabler URLs resolve |
| Application scripts in the layout | n/a | `/js/directory-table.js`, `/js/filter-panel.js`, `/js/column-chooser.js`, `/js/sync.js`, `/js/notifications.js`, `/js/session-timeout.js` (:352-357) | 18 layout pages | Each in `$(function () { … })` | `directory-table.js` helpers everywhere. `filter-panel` and `column-chooser` only on table and audit pages. `sync` only where `#sync-now` or `#changelog-status` renders. `notifications` (unread count) everywhere | n/a | `directory-table.js` 28,768 B raw; others not measured. `app.css` 20,046 B raw | No `defer`; all synchronous at the end of the body. `session-timeout.js` wraps `XMLHttpRequest.prototype.send` and `fetch` (152-168), so it also sees the requests DataTables makes |

`pqc.css` is loaded by `pqc.html` only. `pqc-section.js` is loaded with `defer` part-way through the body (`fragments/pqc.html:205`, only when `mayProbe`), so it runs after the end-of-body jQuery.

### 2.2 Measured asset sizes

Measured by the lead (RUNTIME.md, REGISTER.md FE-10). No asset is served compressed.

| Asset | Raw bytes | gzip bytes | Loaded by |
|---|---|---|---|
| `tabler.min.css` | 635,394 | 79,895 | All 21 templates |
| `dataTables.js` (unminified) | 436,374 | 109,475 | 18 layout pages |
| `dataTables.min.js` | 121,932 | not measured | Nothing (ships in the webjar) |
| `tabler.min.js` | 135,181 | not measured | 18 layout pages |
| `jquery.min.js` | 78,748 | not measured | 18 layout pages |
| `directory-table.js` | 28,768 | not measured | 18 layout pages |
| `app.css` | 20,046 | not measured | All 21 templates |
| `dataTables.bootstrap5.js` | not measured | not measured | 18 layout pages |
| `dataTables.bootstrap5.css` | not measured | not measured | All 21 templates |

On these two measured files, gzip cuts the bytes to about one-eighth (`tabler.min.css`) and one-quarter (`dataTables.js`). Switching to the minified DataTables build alone cuts that file from 436,374 B to 121,932 B.

**Transfer sizes** (Resource Timing):

| Scenario | Document | Resources | Resources transferred | Revalidated (304) |
|---|---|---|---|---|
| Login page, cold cache | 16 KB | 5 | 692 KB | 0 |
| First page after login | 28 KB | 22 | 765 KB | 7 |
| `/servers`, warm cache | 28 KB | 23 | 49 KB | 20 |
| `/certificates`, warm cache | 37 KB | 20 | 82 KB | 18 |

---

## 3. Dependencies, load order and duplicates

### 3.1 Load order

**Stylesheets.** These are in the shared `head` fragment, so every template loads them, in this order (`layout.html:30-32`):
1. `tabler.min.css`
2. `dataTables.bootstrap5.css`
3. `app.css`

The comment at `layout.html:27-29` records the intent: Tabler first, because it bundles the Bootstrap it is built on; the DataTables Bootstrap 5 integration layers on top of it.

**Scripts.** The `scripts` fragment (`layout.html:347-358`) is included at the end of the body by the 18 layout pages. All of these scripts are synchronous, with no `defer` or `async`:

```
jquery.min.js                       (jQuery 4.0.0)
  -> dataTables.js                  (DataTables core 3.0.4; needs jQuery)
    -> dataTables.bootstrap5.js     (needs DataTables core)
      -> tabler.min.js              (Tabler 1.6.1 with bundled Bootstrap 5 JS)
        -> directory-table.js       (CertAlert namespace: escapeHtml/text, handleUnauthorized,
                                     initTable, CSRF $.ajaxSetup)
        -> filter-panel.js, column-chooser.js, sync.js, notifications.js, session-timeout.js
          -> page scripts           (after the fragment in each template, e.g. users.html:170-172)
```

**Dependency notes:**
- Every application script depends on jQuery.
- Page scripts depend on the `CertAlert` helpers in `directory-table.js`. `column-chooser.js` attaches to DataTables through `CertAlert.ColumnChooser.forDataTable`, which `directory-table.js:655` calls.
- DataTables is used only when a page script calls `initTable` (`directory-table.js:577`) or `pqc.js:84`. Both calls happen from ready callbacks, after every synchronous script has run. No layout script touches DataTables while loading. That is why moving the DataTables tags to the table pages (FE-10) is low-risk.
- DataTables 3 makes its own requests without going through jQuery. The tables therefore pass the CSRF header themselves (`directory-table.js:38-40` comment, `:546`; `pqc.js:121`). `session-timeout.js` wraps XHR and `fetch` so that these requests still count as activity.
- Bootstrap behaviour (dropdowns, collapses, modals) comes only from `tabler.min.js`, through `data-bs-*` attributes. There is one programmatic call: `(window.bootstrap || window.tabler).Modal.getOrCreateInstance(...)` at `audit-log.js:135`.
- jQuery Migrate is not loaded, and nothing polyfills APIs that jQuery 4 removed. The static grep found only one such use, `$.trim` (FE-1).

### 3.2 Duplicate and conflicting libraries

**In the browser, nothing is duplicated:**
- There is one copy of jQuery.
- There is no standalone Bootstrap. Bootstrap JS exists only inside `tabler.min.js`, and Bootstrap CSS only inside `tabler.min.css`.
- There is one copy each of the DataTables core and its Bootstrap 5 integration.
- On load, none of the 12 measured pages logged a console error, a page error or a failed request. So no load-time conflict was seen between Tabler's Bootstrap and the DataTables integration.

**URL resolution.** Templates reference version-less webjar URLs. webjars-locator-lite resolves them, and the rendered pages request versioned paths (`/webjars/tabler__core/1.6.1/dist/css/tabler.min.css`, `/webjars/datatables/3.0.4/css/dataTables.bootstrap5.css`). A webjar upgrade therefore changes the asset URLs.

**Server side** (one line each; outside this document's scope):
- The server half of the DataTables integration, spring-data-jpa-datatables 8.0.0, brings unused QueryDSL code generation onto the runtime classpath: GEN-1, ARCHITECTURE_REVIEW.md.
- It also brings a second Jackson line: GEN-2, ARCHITECTURE_REVIEW.md.

---

## 4. Per-page inventory

### 4.1 Template → extra scripts → AJAX endpoints (static review)

Every layout page also runs the layout scripts, which call:
- GET `/api/v1/notifications/unread-count`;
- GET `/api/v1/changelog`, where `#changelog-status` renders;
- POST `/api/v1/sync` from `#sync-now` (an admin with directory sync), then polling of the returned `statusUrl`.

| Template | Extra scripts | AJAX / form endpoints |
|---|---|---|
| users.html | audit-trail, project-filter, users-table | POST `/api/v1/datatables/users?…filters`; GET `/api/v1/stats/users`; GET `/api/v1/projects`; GET `/api/v1/users/{id}/certificates` (row expand); GET `/api/v1/users/{id}/audit?page&size=10` |
| servers.html | server-contacts, audit-trail, project-filter, servers-table | POST `/api/v1/datatables/servers`; GET `/api/v1/stats/servers`; GET `/api/v1/projects`; GET `/api/v1/servers/{id}/certificates`; GET and POST `/api/v1/servers/{id}/contacts`; DELETE `/api/v1/servers/{id}/contacts/{cid}`; GET `/api/v1/users/search?q`; GET `/api/v1/servers/{id}/audit` |
| server-detail.html | server-contacts, server-attributes, audit-table, server-probe, server-detail; pqc-section (defer, `mayProbe`) | Contacts GET, POST and DELETE as above; GET `/api/v1/users/search`; GET `/api/v1/servers/{id}/attributes`; PUT `/api/v1/servers/{id}/attributes/{aid}`; POST `/api/v1/datatables/audit?subjectType=SERVER&subjectId=`; POST `/api/v1/servers/{id}/probe?port`; POST `/api/v1/servers/{id}/pqc-test?port` |
| user-detail.html | user-addresses, audit-table | GET, POST and DELETE `/api/v1/users/{id}/addresses`; POST `/api/v1/datatables/audit?subjectType=USER&subjectId=` |
| certificates.html | certificates | GET `/api/v1/certificates?page&size=50&…`; GET `/api/v1/saved-views?page=certificates`; POST `/api/v1/saved-views`; DELETE `/api/v1/saved-views/{id}`; GET and POST `/api/v1/admin/reports`; POST `/api/v1/admin/reports/{id}/send` (runJob); DELETE `/api/v1/admin/reports/{id}`; POST `/api/v1/servers/contacts/bulk`; form POST `/api/v1/certificates/export` |
| projects.html | projects | GET and POST `/api/v1/projects`; DELETE `/api/v1/projects/{id}` |
| project-detail.html | project-detail (plus the PQC projectSection fragment) | POST and DELETE `/api/v1/projects/{id}/users/{uid}`, `/servers/{sid}`, `/admins/{uid}`; GET `/api/v1/users/search`, `/api/v1/servers/search` |
| metrics.html | metrics | GET `/api/v1/metrics` |
| pqc.html | pqc (plus pqc.css) | POST `/api/v1/datatables/pqc/certificates?…`; PUT and DELETE `/api/v1/admin/pqc/policy` (then `statusUrl` poll); form POSTs `/api/v1/pqc/export/{entities,certificates,report}` |
| notifications.html | (notifications.js from the layout) | GET and PUT `/api/v1/notifications/settings`; GET and POST `/api/v1/notifications/allowed-dns`; DELETE `/api/v1/notifications/allowed-dns/{id}`; GET `/api/v1/notifications?page&size=20`; POST `/api/v1/notifications/{id}/read`; POST `/api/v1/notifications/read-all`; POST `/api/v1/notifications/digest?dryRun=true&background=true`; POST `/api/v1/notifications/digest` (runJob) |
| admin.html | admin | GET `/api/v1/audit/summary`; GET and POST `/api/v1/admin/server-attributes`; PUT and DELETE `/api/v1/admin/server-attributes/{id}`; GET `/api/v1/revocation`; POST `/api/v1/revocation/check` (runJob) |
| audit.html | audit-log | GET `/api/v1/admin/audit/events?…`; GET `/api/v1/admin/audit/events/{seq}`; GET `/api/v1/admin/audit/delivery`; POST `/api/v1/admin/audit/verify`; GET and POST `/api/v1/admin/audit/tokens`; DELETE `/api/v1/admin/audit/tokens/{id}`; navigation GET `/api/v1/admin/audit/export?format=csv\|ndjson` |
| integrations.html | integrations | GET `/api/v1/admin/api-tokens/scopes`; GET and POST `/api/v1/admin/api-tokens`; DELETE `/api/v1/admin/api-tokens/{id}`; GET `/api/v1/admin/webhooks/events`; GET and POST `/api/v1/admin/webhooks`; PUT and DELETE `/api/v1/admin/webhooks/{id}`; POST `/{id}/test`; POST `/{id}/secret`; GET `/{id}/deliveries` |
| email-templates.html | email-templates | GET `/api/v1/admin/email-templates`; GET, PUT and DELETE `/{id}`; POST `/{id}/preview`; POST `/{id}/test`; GET `/{id}/versions`; GET `/{id}/versions/{n}`; POST `/{id}/versions/{n}/revert`; GET `/api/v1/users/search`; GET `/api/v1/servers/search` |
| license.html | license (clipboard only) | Form POST `/admin/license` (multipart) |
| error.html, not-found.html, license-required.html | Layout only | Global calls only |
| login.html | demo-accounts.js (demo profile only) | None |
| consent.html, unlicensed.html | None | None (a logout form POST in unlicensed) |

### 4.2 Measured page loads (lead runtime, PostgreSQL)

| Path | TTFB ms | DCL ms | LCP ms | Requests | JS heap KB | DOM nodes | Listeners | API calls on load |
|---|---|---|---|---|---|---|---|---|
| /users | 15 | 134 | 124 | 24 | 2,560 | 2,670 | 115 | stats/users ×2 (second one a capture artifact; see 4.3), changelog, unread-count, projects, datatables/users |
| /servers | 25 | 165 | 124 | 24 | 2,576 | 2,541 | 115 | changelog, projects, unread-count, stats/servers, datatables/servers |
| /certificates | 26 | 183 | 184 | 21 | 2,237 | 2,595 | 50 | unread-count, changelog, admin/reports, saved-views, certificates?page=0&size=50 (54 KB) |
| /projects | 22 | 133 | 132 | 18 | 2,152 | 747 | 34 | unread-count, projects |
| /metrics | 18 | 144 | 156 | 18 | 2,165 | 1,664 | 32 | unread-count, metrics |
| /notifications | 20 | 123 | 124 | 19 | 2,178 | 895 | 41 | settings, unread-count, notifications, allowed-dns |
| /pqc | 216 | 424 | 336 | 20 | 2,605 | 4,203 | 115 | changelog, unread-count, datatables/pqc/certificates |
| /admin | 17 | 109 | 116 | 21 | 2,180 | 977 | 38 | changelog, unread-count, revocation, server-attributes, audit/summary |
| /admin/integrations | 18 | 113 | 124 | 22 | 2,174 | 1,117 | 38 | 6 calls (not itemised) |
| /admin/email-templates | 15 | 115 | 196 | 21 | 2,541 | 1,249 | 39 | 5 calls (not itemised) |
| /admin/audit | 24 | 125 | 144 | 21 | 2,233 | 2,289 | 44 | 5 calls (not itemised) |
| /admin/license | 28 | 132 | 136 | 17 | 2,150 | 1,115 | 33 | unread-count |

**Observations:**
- `/pqc` is the slowest server render: TTFB 216 ms, against 15-28 ms elsewhere. It also has the most DOM nodes (4,203).
- The three DataTables pages measured all settle at 115 listeners.
- The server-detail, user-detail and project-detail pages were not in the runtime survey.

### 4.3 GEN-6: layout-wide calls

GEN-6 (Informational, Confirmed) is written in full in PERFORMANCE_REPORT.md. The measured facts behind it:
- **No duplicate call.** The page survey showed `/users` requesting GET `/api/v1/stats/users` twice. The lead's
  re-check (`tools/stats-check.js`, `working/stats-check.out`) found exactly one request in each of three `/users` loads. The
  survey script waited only for the `load` event after sign-in, so the landing `/users` page's pending response was
  recorded against the next navigation, which was `/users` again.
- **Changelog.** GET `/api/v1/changelog` was seen on /users, /servers, /certificates, /pqc and /admin. It was not seen on /projects, /metrics, /notifications or /admin/license. This matches FE.md: the call is made only where `#changelog-status` renders. The register's GEN-6 title says "every layout page" calls the changelog. The itemised capture shows it only on the pages that render the status element.
- **Cost per call.** In the lead's load test at concurrency 1, `stats_users` answered at p50 2.7 ms and `unread_count` at p50 1.6 ms (PERFORMANCE_REPORT.md). The layout calls are cheap; the only waste is the changelog call on installations where the connector is off.

---

## 5. Lifecycle and memory results

All figures below are from the lead's Playwright runs. Each heap, node and listener sample was taken after a forced garbage collection (RUNTIME.md; raw series in `working/lifecycle.json`).

### 5.1 Table redraws (40 draws per page)

Each page has one DataTables instance. Each draw sent exactly one API request (40 requests for 40 draws on every page). Each cell below reads heap KB / DOM nodes / listeners.

| Page | At load | After 10 reloads | After 20 | After 30 | After 10 more paging draws (40 total) | Net change |
|---|---|---|---|---|---|---|
| /users | 2,641 / 2,673 / 115 | 2,931 / 2,673 / 115 | 3,023 / 2,673 / 115 | 3,046 / 2,673 / 115 | 3,067 / 2,673 / 115 | Heap +426 KB; nodes 0; listeners 0 |
| /servers | 2,593 / 2,544 / 115 | 2,893 / 2,544 / 115 | 2,989 / 2,544 / 115 | 3,037 / 3,344 / 148 | 3,036 / 2,544 / 115 | Heap +443 KB; nodes 0; listeners 0 |
| /pqc | 2,557 / 4,203 / 115 | 2,857 / 4,203 / 115 | 2,940 / 4,203 / 115 | 2,959 / 4,203 / 115 | 2,971 / 4,203 / 115 | Heap +414 KB; nodes 0; listeners 0 |

**Result: no per-draw leak.**
- Heap grows by about 300 KB in the first 10 draws, then flattens. The last 10 draws add 21 KB or less.
- DOM nodes and listeners end where they started.
- One intermediate `/servers` sample (after 30 reloads) read 3,344 nodes and 148 listeners. The next sample was back at 2,544 and 115. RUNTIME.md's conclusion, based on start and end values, is that listeners and nodes stay flat.

### 5.2 Search debounce

Typing 6 characters into the users table search, at 120 ms per character, produced **1 request**. `searchDelay: 400` (`directory-table.js:533`, `pqc.js:88`) works as intended.

Static review adds:
- The custom search box and the extra filters are debounced by 400 ms (`directory-table.js:600-606`, `646-652`).
- The DataTables draw counter discards stale table responses.
- The footer column-search inputs share one 350 ms debounce (`directory-table.js:585-590`). That shared debounce is part of FE-6 and was not exercised at runtime.

### 5.3 Row expand/collapse

**First run.** Twenty expand/collapse cycles on the first row of `/users`, sampled before and after:

| Metric | Before | After 20 cycles | Change |
|---|---|---|---|
| Listeners | 115 | 145 | +30 |
| DOM nodes | 2,673 | 2,802 | +129 |
| JS heap | 2,564 KB | 4,127 KB | +1,563 KB |

That run had only a start and an end sample, so it could not show whether the growth continued. The lead ran
`tools/toggle.js` again on a restarted harness with the same data. Each cycle clicks the expand cell, waits for the detail
request, then collapses. Every sample follows a forced garbage collection.

| Page | Cycles | 0 | 10 | 20 | 40 | 80 | 160 | 320 | 480 |
|---|---|---|---|---|---|---|---|---|---|
| `/users` | Listeners | 115 | 145 | 145 | 145 | 145 | 145 | 145 | 145 |
| `/users` | DOM nodes | 2,670 | 2,799 | 2,799 | 2,799 | 2,799 | 2,803¹ | 2,803 | 2,803 |
| `/users` | JS heap (KB) | 2,461 | 3,978 | 4,021 | 4,079 | 4,155 | 4,252 | 4,403 | 4,439 |
| `/servers` | Listeners | 115 | 149 | 149 | 149 | 149 | – | – | – |
| `/servers` | DOM nodes | 2,541 | 2,718 | 2,718 | 2,718 | 2,718 | – | – | – |
| `/servers` | JS heap (KB) | 2,530 | 4,057 | 4,099 | 4,179 | 4,264 | – | – | – |

¹ The 80–480 series was a separate page load (baseline 2,674 nodes; 2,803 after 80 cycles), so its node count differs by 4 from the first series.

No `.cert-detail` element remained in the DOM after any collapse.

**Result: not a leak, and no finding.**
- The first expand adds a one-time step: the child-row machinery, the detail templates and their delegated handlers (+30 to +34 listeners, +129 to +177 nodes, about +1.5 MB heap).
- After that, listeners and nodes stay constant to 480 cycles.
- Heap growth per cycle shrinks: about 1.2 KB at 80–160 cycles, 0.9 KB at 160–320 and 0.2 KB at 320–480.

This matches the static review (FE.md): the expand handler is delegated once on the table (`directory-table.js:612`). It
re-checks `row.child.isShown()` before rendering a detail that arrives late (`:616`, `:626`, `:638`).

### 5.4 Navigation

After 10 round trips `/servers` ↔ `/users`, heap and listeners were back at baseline. Each navigation is a full page load, so no client state carries over between pages.

### 5.5 Console errors and duplicate IDs

**On load.** None of the 12 measured pages had a console error, page error, failed request or duplicate element ID.

**Errors triggered by interaction** (targeted probes):
- **FE-1.** Submitting `#allowed-dn-form` on `/notifications` raised the page error `$.trim is not a function`, and no request was sent.
- **FE-2.** The probe showed `atoStatus` and `dutyOrganization` with markup in them. `<b id="fe2-probe">` became a real element. The inline `onerror` handler was blocked only by the CSP, which logged "Executing inline event handler violates … script-src 'self'".

**Static review.**
- Every `$('#id')` or `getElementById` target exists in its template, apart from IDs created at runtime and the dead `admin.js` branch.
- No rendered page has a duplicate ID. The repeats in `fragments/pqc.html` sit in mutually exclusive fragments.

### 5.6 Which lifecycle scenarios were tested at runtime

| Scenario | Runtime | Static review | Result |
|---|---|---|---|
| DataTables initialised once per table | Yes: one instance on /users, /servers, /pqc | Yes | Sound |
| Table redraw (reload and paging), 40 draws | Yes | Yes (`serverSide`, `deferRender`, draw counter) | No per-draw growth |
| Global table search debounce | Yes: 6 characters → 1 request | Yes | Sound |
| Footer column search | No | Yes | FE-6 |
| Row detail expand/collapse | Yes: up to 480 cycles on /users, 80 on /servers | Yes | One-time step on first expand, then flat; no leak (5.3) |
| Column show/hide (Columns menu, column-chooser) | Only inside the FE-2 probe; growth not measured | Yes | FE-2; no lifecycle data |
| Modal open/close (audit event detail; Tabler/Bootstrap modals) | Not measured | Yes: `Modal.getOrCreateInstance` reuses one instance (`audit-log.js:135`) | Not measured |
| Dropdowns and collapses (`data-bs-*`) | Not measured (pages load without errors) | Yes | Not measured |
| Picker suggestion lists | Not measured | Yes | FE-4, FE-5 |
| Paged lists outside DataTables (audit log, notifications, deliveries) | Not measured | Yes. The notifications pager uses `.off().on()` | FE-5 |
| Full-page navigation | Yes: 10 round trips | n/a | Returns to baseline |
| Login/logout cycles | Not measured | Partly. Each is a full page load. Only bounded localStorage keys persist: column-chooser, per user and per table; session-timeout, one key | Not measured |
| Long-open session (idle tab) | Not measured | Yes. `session-timeout.js` clears its timers when rescheduling and shares activity across tabs through localStorage. The only polling is `runJob` (backs off from 1 s to 5 s; stops on completion or after 2 hours). The `pqc.js` wait is bounded. There is no interval polling of the unread count | Not measured; no unbounded polling found in review |
| Double submit | No | Yes | FE-7 |
| Out-of-order responses | No | Yes (`certificates.js` guards correctly; others do not) | FE-5 |
| APIs removed in jQuery 4 | Yes (FE-1 probe) | Yes (grep) | FE-1 is the only case |

---

## 6. Finding FE-10 (full write-up)

### FE-10: Static asset delivery: no compression, unminified DataTables, 18-20 conditional revalidations per navigation, and DataTables loaded on pages without a table

| Field | Value |
|---|---|
| 1. ID | FE-10. Also reported as: the lead auditor's GEN asset measurements (merged into FE-10 by the register) |
| 2. Title | Static asset delivery: no compression, unminified DataTables, 18-20 conditional revalidations per navigation, and DataTables loaded on pages without a table |
| 3. Category | Performance (frontend asset delivery) |
| 4. Severity | Medium. The reviewer rated it Low; the register raised it to Medium after the lead's runtime measurements |
| 5. Confidence | Confirmed (lead runtime measurement). Not checked: whether an ingress or proxy in front of a production deployment compresses responses |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/StaticAssetsConfig.java:50-57`; `src/main/resources/application.yml:72-74` (`use-last-modified: false`, `cachecontrol.no-cache: true`), with no `server.compression` key anywhere in the file; `src/main/resources/templates/fragments/layout.html:30-32` (stylesheets in the shared `head` fragment) and `:347-358` (`scripts` fragment; library tags at 348-351); `build.gradle.kts:104-110` |
| 7. Class / method / plugin | `StaticAssetsConfig.staticAssetsEtag()` (Spring `ShallowEtagHeaderFilter`); Spring Boot static resource handling (`spring.web.resources.*`); Thymeleaf `head` and `scripts` fragments. Plugins: DataTables 3.0.4 (`dataTables.js`, `dataTables.bootstrap5.js`, `dataTables.bootstrap5.css`), Tabler 1.6.1 (`tabler.min.css`, `tabler.min.js`), jQuery 4.0.0 |
| 8. Description | Every page view pays four separate costs. (a) **No compression.** No response carries `Content-Encoding`. `tabler.min.css` ships at 635,394 B where gzip would make it 79,895 B; `dataTables.js` at 436,374 B where gzip would make it 109,475 B. (b) **Unminified DataTables.** The layout loads `dataTables.js`, although the webjar also ships `dataTables.min.js` (121,932 B). (c) **Every asset is revalidated on every navigation.** Static assets are served with `Cache-Control: no-cache` and an ETag, and without `Last-Modified`, so the browser sends a conditional request for each one: 20 on a warm `/servers`, 18 on a warm `/certificates`. `ShallowEtagHeaderFilter` answers each of these 304s only after writing the whole resource into its buffer and hashing it. (d) **DataTables on every page.** `dataTables.js` and `dataTables.bootstrap5.js` load on all 18 layout pages but are used on only 5. `dataTables.bootstrap5.css` loads on all 21 templates through the shared `head` fragment. Correction to FE.md: the reviewer estimated about 14 conditional requests per page; the lead measured 18-20 |
| 9. Root cause | There is no versioned (content-hashed) resource chain for `/js` and `/css`. Without one, the only safe cache policy is `no-cache` with revalidation, and the ETag comes from a shallow filter that needs the full body. `server.compression` is not configured. The layout references the unminified DataTables file. The DataTables tags sit in the shared layout fragments rather than in a fragment for table pages. The revalidate-every-time policy is a deliberate, documented choice (the `StaticAssetsConfig` Javadoc and the comment at `application.yml:64-68`). It avoids stale assets after an upgrade, because a reproducibly built jar gives every file the same modification time. This finding is about the cost of that choice, not its correctness |
| 10. Conditions to reproduce | Any deployment with no compressing proxy in front. (1) Request `/webjars/tabler__core/dist/css/tabler.min.css` with `Accept-Encoding: gzip`: there is no `Content-Encoding`; the headers are `Cache-Control: no-cache` and an `ETag`, with no `Last-Modified`. (2) Sign in, open any layout page, then navigate to another: the network panel shows 18-20 asset requests answered 304. (3) Open `/certificates`, which has no table: `dataTables.js` is still fetched or revalidated, then parsed |
| 11. Affected execution path | Browser → servlet filters (`ShallowEtagHeaderFilter` on `/css/*`, `/js/*`, `/img/*`, `/webjars/*`, `/favicon.ico`; the static-asset `SecurityFilterChain` at `@Order(HIGHEST_PRECEDENCE + 20)`, which never reads the session) → `ResourceHttpRequestHandler` (webjars resolved by webjars-locator-lite) → body written into the filter's buffer → MD5 ETag → 304 if it matches `If-None-Match`, otherwise 200 with the full uncompressed body. In the browser, every script is synchronous at the end of the body, and `dataTables.js` is parsed and run on every layout page before the application scripts |
| 12. User-facing / operational impact | **Cold cache:** the login page transfers 692 KB (5 resources) and the first page after login 765 KB (22 resources, 7 revalidated). **Warm cache:** only 49 KB (`/servers`) or 82 KB (`/certificates`) are transferred, but that takes 18-20 round trips. On a high-latency link each 304 costs a full round trip before the page's scripts can run. **Server:** every page view adds 18-20 asset requests, and each one reads and hashes the full asset (up to 635,394 B) just to answer 304. **Browser:** 436,374 B of unminified DataTables is parsed on 13 pages that never use it. On the local harness the effect is small: DCL is 109-183 ms on every measured page except `/pqc` (424 ms), which also has the slowest server render (TTFB 216 ms). The impact is mainly on high-latency or low-bandwidth links and on server CPU at scale |
| 13. Behaviour under increased load | Correctness does not depend on load. Server cost scales linearly with page views: each view adds 18-20 conditional asset requests, and each one reads and hashes the full resource even when nothing changed. So CPU and request-thread time grow with concurrent users. Bandwidth scales with the number of cold caches (new users, new browsers, every release) × about 0.7 MB uncompressed. The number of round trips per navigation is fixed, so the latency cost grows with network round-trip time, not with load |
| 17. Estimated effort | M |
| 18. Regression risk | Medium. **Cache-busting:** it must cover every asset URL. A script or stylesheet requested outside Thymeleaf's `@{}` link rewriting would keep serving old content for the whole max-age. **Existing test:** `StaticAssetsTest` asserts `Cache-Control: no-cache` for `/js`, `/css`, `/webjars`, `/img` and the favicon (`StaticAssetsTest.java:52-56`), so it must be updated on purpose. **Script order:** moving DataTables out of the shared fragment changes the order on table pages (Tabler then loads before DataTables), so check the five table pages. **Compression scope:** with Spring Boot's default MIME list, compression would also cover HTML pages, which carry the CSRF token in a meta tag (`layout.html:12-13`). Limiting compression to CSS and JavaScript avoids that |
| 19. Validation / regression test | (1) Extend `StaticAssetsTest`: the rendered layout references content-hashed `/js` and `/css` URLs, and those answer with a long max-age. (2) Every webjar URL in `layout.html` resolves with 200, including `dataTables.min.js`; today only the jQuery URL is checked. (3) A `RANDOM_PORT` test, because compression happens in the servlet container, not in MockMvc: with `Accept-Encoding: gzip`, CSS and JS responses carry `Content-Encoding: gzip` and HTML responses do not. (4) A `LayoutTest` assertion that a non-table page such as `/certificates` does not reference DataTables. (5) Re-run the lead's transfer measurement (`tools/lifecycle.js`). Expected: no revalidation requests for versioned assets on a warm navigation, and a smaller cold first-page transfer |
| 20. Supporting evidence | **Reviewer (FE.md):** configuration review of `StaticAssetsConfig.java:50-57`, `application.yml:72-74` and `layout.html:30-32` and `:348-357`, and the absence of `server.compression`. **Lead verification (REGISTER.md, RUNTIME.md):** no `Content-Encoding` on any asset. `tabler.min.css` 635,394 B (79,895 B gzip). `dataTables.js` 436,374 B (109,475 B gzip), while `dataTables.min.js` (121,932 B) ships in the webjar. `tabler.min.js` 135,181 B; `jquery.min.js` 78,748 B. `Cache-Control: no-cache` on every static asset, an ETag present, no `Last-Modified`, and `If-None-Match` → 304 works. Webjar URLs resolve to versioned paths (`/webjars/tabler__core/1.6.1/...`). Transfers: login cold 692 KB (5 resources); first page after login 765 KB (22 resources, 7 revalidated); warm `/servers` 49 KB with 20 revalidations; warm `/certificates` 82 KB with 18 revalidations. JavaScript is served as `text/javascript` (`working/asset-headers.txt`). The register raised severity from Low to Medium and confidence from High to Confirmed |

**14. Existing code excerpt**

```java
// src/main/java/com/winllc/certalert/security/StaticAssetsConfig.java:49-57
    /** An ETag from each asset's content, and a 304 where the browser already has it. */
    @Bean
    public org.springframework.boot.web.servlet.FilterRegistrationBean<org.springframework.web.filter.ShallowEtagHeaderFilter>
            staticAssetsEtag() {
        var registration = new org.springframework.boot.web.servlet.FilterRegistrationBean<>(
                new org.springframework.web.filter.ShallowEtagHeaderFilter());
        registration.addUrlPatterns("/css/*", "/js/*", "/img/*", "/webjars/*", "/favicon.ico");
        return registration;
    }
```

```yaml
# src/main/resources/application.yml:69-74
  web:
    resources:
      cache:
        use-last-modified: false
        cachecontrol:
          no-cache: true
```

```html
<!-- src/main/resources/templates/fragments/layout.html:30-32 (inside the shared head fragment) -->
<link rel="stylesheet" th:href="@{/webjars/tabler__core/dist/css/tabler.min.css}">
<link rel="stylesheet" th:href="@{/webjars/datatables/css/dataTables.bootstrap5.css}">
<link rel="stylesheet" th:href="@{/css/app.css}">

<!-- src/main/resources/templates/fragments/layout.html:347-351 -->
<div th:fragment="scripts">
    <script th:src="@{/webjars/jquery/jquery.min.js}"></script>
    <script th:src="@{/webjars/datatables/js/dataTables.js}"></script>
    <script th:src="@{/webjars/datatables/js/dataTables.bootstrap5.js}"></script>
    <script th:src="@{/webjars/tabler__core/dist/js/tabler.min.js}"></script>
```

**15. Recommended remediation**

1. **Version the application's own assets and cache them for a long time.**
   - Enable Spring's content version strategy for `/js/**` and `/css/**`. Thymeleaf `@{}` links are then rewritten to content-hashed URLs, which can safely carry a long max-age.
   - Webjar URLs already reach the browser with the version in the path (`/webjars/tabler__core/1.6.1/...`), so they can take the same max-age.
   - Once browsers stop revalidating versioned assets, warm navigations no longer trigger `ShallowEtagHeaderFilter`'s read-and-hash. The filter then runs only on cold fetches.
   - Caveat: the `spring.web.resources.cache.cachecontrol` properties apply to every auto-configured resource handler, so `/img/**` and `/favicon.ico` would get the same max-age. If those must stay `no-cache`, configure separate `/js/**` and `/css/**` handlers in a `WebMvcConfigurer` instead.
2. **Compress CSS and JavaScript.** Use `server.compression`, with the MIME types limited to `text/css`, `text/javascript` and `application/javascript`. First check whether the ingress already compresses; if it does, this step is unnecessary.
3. **Load the minified DataTables build:** `dataTables.min.js`.
4. **Load the DataTables scripts only on the five table pages** (users, servers, pqc, server-detail, user-detail), through a `tableScripts` fragment.
   - Leave `dataTables.bootstrap5.css` in the shared head for now. Its size was not measured, and moving it needs a parameter on the `head` fragment to keep it between `tabler.min.css` and `app.css` in the cascade.
   - This is safe because no layout script touches DataTables while loading. `initTable` runs from page ready callbacks, after every synchronous script.

**16. Proposed code change**

```yaml
# src/main/resources/application.yml - sketch; merge into the existing spring: and server: blocks
spring:
  web:
    resources:
      chain:
        strategy:
          content:
            enabled: true
            paths: /js/**,/css/**
      cache:
        use-last-modified: false
        cachecontrol:
          max-age: 365d        # replaces no-cache: true; see FE-10 field 15, step 1, for /img and the favicon

server:
  compression:
    enabled: true
    mime-types: text/css,text/javascript,application/javascript
```

```html
<!-- src/main/resources/templates/fragments/layout.html: shared scripts without DataTables -->
<div th:fragment="scripts">
    <script th:src="@{/webjars/jquery/jquery.min.js}"></script>
    <script th:src="@{/webjars/tabler__core/dist/js/tabler.min.js}"></script>
    <script th:src="@{/js/directory-table.js}"></script>
    <script th:src="@{/js/filter-panel.js}"></script>
    <script th:src="@{/js/column-chooser.js}"></script>
    <script th:src="@{/js/sync.js}"></script>
    <script th:src="@{/js/notifications.js}"></script>
    <script th:src="@{/js/session-timeout.js}"></script>
</div>

<!-- DataTables, only for the pages that draw a table:
     users, servers, pqc, server-detail, user-detail. -->
<div th:fragment="tableScripts">
    <script th:src="@{/webjars/datatables/js/dataTables.min.js}"></script>
    <script th:src="@{/webjars/datatables/js/dataTables.bootstrap5.js}"></script>
</div>
```

```html
<!-- src/main/resources/templates/users.html (same change in servers, pqc, server-detail, user-detail) -->
<div th:replace="~{fragments/layout :: scripts}"></div>
<div th:replace="~{fragments/layout :: tableScripts}"></div>
<script th:src="@{/js/audit-trail.js}"></script>
<script th:src="@{/js/project-filter.js}"></script>
<script th:src="@{/js/users-table.js}"></script>
```

```java
// src/test/java/com/winllc/certalert/security/StaticAssetsTest.java - addition
@Test
void everyLibraryTheLayoutNamesIsServed() throws Exception {
    for (String asset : List.of("/webjars/jquery/jquery.min.js",
            "/webjars/datatables/js/dataTables.min.js",
            "/webjars/datatables/js/dataTables.bootstrap5.js",
            "/webjars/datatables/css/dataTables.bootstrap5.css",
            "/webjars/tabler__core/dist/css/tabler.min.css",
            "/webjars/tabler__core/dist/js/tabler.min.js")) {
        assertThat(mockMvc.perform(get(asset)).andReturn().getResponse().getStatus())
                .as(asset).isEqualTo(200);
    }
}
```

---

## 7. Summary of FE findings

Ordered by severity, then by ID. Only FE-10 is written in full in this document.

| ID | Title | Severity | Confidence | Home document |
|---|---|---|---|---|
| FE-1 | The "Add a base DN" form throws under jQuery 4 (`$.trim` removed), so notifications cannot be turned back on from the UI | High | Confirmed | BUG_REPORT.md |
| FE-2 | DataTables columns without `render` insert raw directory attributes as HTML (stored HTML injection; only the CSP stops script) | Medium | Confirmed | SECURITY_REPORT.md |
| FE-3 | Project editing controls are shown to users who may not use them; the resulting 403 is treated as an expired session and redirects to login | Medium | High confidence | BUG_REPORT.md |
| FE-4 | The contact and project pickers cannot be used from the keyboard (the list empties 150 ms after blur) | Medium | High confidence | BUG_REPORT.md |
| FE-5 | Search and paging requests have no stale-response guard; an older response can overwrite a newer one (mainly the audit-log search) | Medium | High confidence | BUG_REPORT.md |
| FE-10 | Static asset delivery: no compression, unminified DataTables, 18-20 revalidations per navigation, DataTables on pages without a table | Medium | Confirmed | FRONTEND_PLUGIN_AUDIT.md (this document) |
| FE-6 | Column-search inputs of columns hidden at start-up are never wired; one shared debounce drops a quick edit to a second column | Low | High confidence | BUG_REPORT.md |
| FE-7 | Create forms have no double-submit protection | Low | High confidence | BUG_REPORT.md |
| FE-8 | Copying a one-time secret ignores clipboard failure and always says "Copied" | Low | High confidence | BUG_REPORT.md |
| FE-9 | Scripts ignore the context path (about 65 hard-coded root URLs, including both login redirects) | Low | High confidence | BUG_REPORT.md |
| FE-11 | Audit log rows open the event detail only with a mouse | Low | High confidence | BUG_REPORT.md |
| GEN-6 | Layout-wide unread-count and changelog calls on every navigation (the duplicate stats call was a capture artifact) | Informational | Confirmed | PERFORMANCE_REPORT.md |

**Related findings on the DataTables request path** (register cross-layer root cause 6; written up elsewhere):
- GEN-7: every users/servers/pqc draw also runs an unfiltered `count(*)` (Low, Confirmed). PERFORMANCE_REPORT.md.
- DB-6: the 8-column non-sargable `LIKE` behind the table search (Medium, Confirmed). PERFORMANCE_REPORT.md.
- WEB-2: unvalidated DataTables request parameters: 500s, and duplicated columns make one draw cost about 27 s at 20,000 columns (High, Confirmed). SECURITY_REPORT.md.
- GEN-1: the server-side DataTables library brings unused QueryDSL code generation onto the runtime classpath (Low, Confirmed). ARCHITECTURE_REVIEW.md.

---

## 8. Recommendations per plugin

### 8.1 jQuery 4.0.0: keep
- **Fix the one removed-API call.** Replace `$.trim($input.val())` with `String($input.val() || '').trim()` at `notifications.js:229` (FE-1). Fixing the call is better than loading jQuery Migrate: the static grep found no other API removed in jQuery 4 (`.bind`, `.size`, `$.isArray`, `$.parseJSON`, `$.type`, …).
- **Catch the next one.** Collect `pageerror` and console errors in `a11y/scan.mjs` and fail on any, so a future removed API breaks CI instead of a form (FE-1 test).

### 8.2 DataTables 3.0.4 (core and Bootstrap 5 integration): keep
- **Initialise once.** This already holds: one `initTable` call per table (static review), one instance per table page, and no growth across 40 draws (runtime).
  - Keep it that way.
  - Delete the dead `#audit-table` branch in `admin.js:60-145`, so each table has exactly one initialisation site (Informational, section 9).
  - Skip the changelog status request when the connector is off (GEN-6; full write-up in PERFORMANCE_REPORT.md).
- **Escape by default.** Give `initTable` (`directory-table.js:540-542`) a default display renderer for any column that has no `render`, and apply the same in `pqc.js` (FE-2). FE.md's proposal:
  ```js
  columns: config.columns.map(function (column) {
      var c = $.extend({defaultContent: ''}, column);
      if (!c.render) {
          c.render = function (v, type) { return type === 'display' ? text(v) : v; };
      }
      return c;
  }),
  ```
  `DataTable.render.text()` would also work.
- **Use the minified build, and load it only on the five table pages** (FE-10, fields 15 and 16 in section 6).
- **Fix the column search.** Use a delegated footer-search handler with one debounce per input, so that columns hidden at start-up still filter and two columns can be edited in quick succession (FE-6).
- **Keep `searchDelay: 400`.** At runtime it produced 1 request per typing burst.
- **Server side of the table path:** GEN-7, DB-6 and WEB-2, in their home documents.
- **Row expand/collapse:** settle the open item in 5.3 before acting.

### 8.3 Tabler 1.6.1 with bundled Bootstrap 5: keep
- **Delivery.** `tabler.min.css` is the largest asset (635,394 B raw, 79,895 B gzip). Long-term caching through versioned URLs, plus compression, removes most of its cost (FE-10).
- **Modals.** Keep the `Modal.getOrCreateInstance` pattern (`audit-log.js:135`). It reuses one instance instead of creating a new one on each open.
- **Bootstrap.** Do not add a separate Bootstrap.
- **Global name.** Confirm which global the bundle exposes (`bootstrap` or `tabler`; open item 1.3). The code already accepts either.

### 8.4 webjars-locator-lite: keep
Add a test that every webjar URL named in `layout.html` resolves (FE-10 field 19; test sketch in field 16). Today only the jQuery URL is checked.

### 8.5 Application scripts (`directory-table.js` helpers and page scripts)
- **Stale-response guard.** Reuse the pattern already in `certificates.js:159-212`, which aborts the previous request and ignores any response that is not the latest:
  ```js
  var loading = null;
  function load() {
      if (loading) loading.abort();
      var req = loading = $.getJSON(...);
      req.done(function (r) { if (req !== loading) return; ... });
  }
  ```
  Apply it to `audit-log.js:71-105` first, then to `notifications.js`, `audit-trail.js`, `integrations.js`, `email-templates.js` and the picker searches in `server-contacts.js` and `project-detail.js` (FE-5).
- **Double submit.** Disable the submit control while its request is in flight (FE-7).
- **Clipboard.** Handle `navigator.clipboard.writeText` rejection, as `license.js:18-28` does (FE-8).
- **Context path.** Add one URL helper based on the `cert-alert-base` meta tag, as `session-timeout.js:26-32` does, and route every hard-coded root URL through it (FE-9).
- **Role gating.** Gate the project controls in the templates. Redirect to login only on 401; tell a role refusal apart from an expired session (FE-3).
- **Keyboard access.** Make the pickers ARIA comboboxes that work from the keyboard (FE-4), and render audit rows with a focusable control (FE-11).
- **Load failures.** Add `.fail` handlers to the loaders that fail silently (section 9).

### 8.6 No plugin replacement is recommended

No library replacement is recommended. None of jQuery 4.0.0, DataTables 3.0.4, Tabler 1.6.1 or webjars-locator-lite has a measured performance, compatibility or security problem that the targeted fixes above do not solve:
- FE-1 is a single call site.
- FE-2 is the application's own column configuration, not a DataTables defect. DataTables' documented behaviour is to insert unrendered cell data as HTML.
- FE-10 is delivery configuration: build choice, compression, caching and which pages load the library.
- At runtime, the libraries showed no per-draw growth, no load-time console errors and correct debouncing.

Replacing any of them would add migration risk with no measured benefit.

---

## 9. Informational items

These come from FE.md and carry no severity.

- **Silent load failures (no `.fail` handler).** When these requests fail, an outage looks like empty data:
  - `directory-table.js:389-396` `loadStats`: the stat cards stay "–";
  - `integrations.js:50` (token scopes), `:90` (webhook events), `:133` (webhook deliveries).

  Add a visible error state to each.
- **Dead code.** `admin.js:60-145` is a `#audit-table` DataTables branch, including an `initTable` call at `:97`. It returns early because `admin.html` has no `#audit-table`, and the IDs it uses (`#audit-actor`, `#audit-kind`, …) are absent. Delete it.
- **Lost update on the webhook toggle.** `integrations.js:232-241` PUTs the whole webhook endpoint from the row's `data-endpoint` snapshot, so a concurrent edit by another admin is reverted. Low impact.
- **`pqc-section.js` with `defer`.** `fragments/pqc.html:205` loads it with `defer` part-way through the body, so it runs after the end-of-body jQuery. That order is correct; no action.
- **Test coverage gaps:**
  - There are no JavaScript unit tests: none for escaping, column mapping or debounce.
  - `a11y/scan.mjs` never listens for page or console errors, submits no forms, does not exercise the pickers or the audit-row keyboard path, and runs only as the demo administrator.
  - `StaticAssetsTest` checks only the jQuery webjar.
  - `LayoutTest` does not check role gating of the project controls.
  - Nothing tests footer filters on hidden columns, out-of-order responses, double submit or a context-path deployment.

**Checked and found sound (static review, FE.md):**
- **CSRF.** The meta tags feed `$.ajaxSetup`, and the DataTables POSTs pass the header explicitly. Every HTML POST form uses `th:action`.
- **Template output.** No page template uses `th:utext`.
- **CSP compatibility.** There is no inline script, no `on*=` attribute and no `eval`.
- **Escaping.** Hand-built HTML is escaped through `CertAlert.escapeHtml` or `CertAlert.text` across the page scripts.
- **Dangerous URLs.** "Open" is shown only for http/https server URLs. The email preview renders in `<iframe sandbox="">`.
- **Server-side table whitelists.** `DataTablesRequests` whitelists sortable and searchable columns and caps `length`. The gaps it leaves are WEB-2.
- **AJAX session expiry.** `/api/**` answers 401 rather than redirecting to HTML.
- **localStorage.** Its use is bounded.
- **Response shape.** The `PageResponse` fields match what the scripts read.
