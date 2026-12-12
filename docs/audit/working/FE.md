# FE slice report: frontend JS, templates, CSS, third-party plugins

Two problems matter most: the admin "Add a base DN" form is broken under jQuery 4 (FE-1), and nine table columns of directory data are inserted as raw HTML, where only the CSP stops script running (FE-2). The rest are Medium and Low defects.

I modified nothing in the repo. The only files I wrote are two throwaway metric files under <scratch>/FE/.

The webjars are **not in the Gradle cache** (~/.gradle/caches/modules-2/files-2.1 has no org.webjars entries, and there is no other copy on disk). So I could not measure plugin sizes, check which files the webjars contain, or run jQuery 4. Those points are listed under "Not reviewed / needs runtime validation".

### Files reviewed
- **JS (src/main/resources/static/js, 28 files, 5,946 lines):** admin, audit-log, audit-table, audit-trail, certificates, column-chooser, demo-accounts, directory-table, email-templates, filter-panel, integrations, license, metrics, notifications, pqc-section, pqc, project-detail, project-filter, projects, server-attributes, server-contacts, server-detail, server-probe, servers-table, session-timeout, sync, user-addresses, users-table.
- **CSS:** css/app.css, css/pqc.css.
- **Templates:** every templates/*.html (admin, audit, certificates, consent, email-templates, error, integrations, license, license-required, login, metrics, not-found, notifications, pqc, project-detail, projects, server-detail, servers, unlicensed, user-detail, users).
- **Fragments:** fragments/*.html (layout, icons, pqc and the others).
- **Email templates:** templates/email/*.html and *.txt, checked for escaping only.
- **build.gradle.kts:** webjars at lines 104-110.
- **Java (paths under src/main/java/com/winllc/certalert/):**
  - security/SecurityHeaders.java, security/StaticAssetsConfig.java
  - web/DataTablesRequests.java, web/DirectoryDataTablesController.java, web/CurrentUserAdvice.java
  - Read for context: security/SecurityConfig.java (authorization rules, entry point), security/AuditingAccessDeniedHandler.java, security/ReadOnlyRoleFilter.java, web/ViewController.java (/login), service/ServerAttributeService.java (validation), web/dto/PageResponse.java.
- **Config:** application.yml (resources cache 66-74, `include-message: never` at 121, `contact-editors: ADMIN` at 440).
- **Accessibility:** a11y/scan.mjs, package.json; docs/accessibility/wcag-2.1-aa-self-audit.md.
- **Tests:** src/test/java …/security/StaticAssetsTest, SecurityHeadersTest, web/LayoutTest, a11y/AccessibilityScanTest, web/AllowedBaseDnApiTest.

### Findings

#### FE-1: The "Add a base DN" form throws under jQuery 4 (`$.trim` was removed), so the documented way to turn notifications back on after an upgrade does nothing
- Category: Bug
- Severity: High | Confidence: High. jQuery 4.0.0 removed `jQuery.trim`. I could not run it because the webjar is absent; `typeof jQuery.trim` in a browser console confirms it.
- Location: static/js/notifications.js:226-235 (`addAllowedDn`), bound at :395; templates/notifications.html:166-174 (`#allowed-dn-form`, `th:if="${isAdmin}"`).
- Problem:
  - build.gradle.kts:105 ships `org.webjars:jquery:4.0.0`, which no longer has `jQuery.trim`. jQuery Migrate is not loaded and nothing polyfills `$.trim`.
  - `addAllowedDn` calls `event.preventDefault()` first and then `$.trim(...)`, which throws a TypeError.
  - The form has no action and is `novalidate`, so after the throw nothing happens: no request, no message, and the button stays enabled.
  - This is the only `$.trim` in the codebase.
- Root cause: a jQuery 3 API left behind after the jQuery 4 upgrade.
- Reproduce / conditions: sign in as an admin, open /notifications, type `ou=servers,dc=example,dc=gov` and press Add. The console shows `TypeError: $.trim is not a function`.
- Execution path: submit on #allowed-dn-form → notifications.js:395 `addAllowedDn` → :227 `preventDefault()` → :229 `$.trim(...)` throws.
- Impact:
  - README.md:2426-2431 and 4208-4215 say that "after this upgrade nobody is notified about anything … until an administrator adds at least one allowed base DN on the notifications page". The red banner on every page sends admins to this form.
  - The UI path fails silently. Notifications stay off until someone finds the workarounds: the `cert-alert.notifications.allowed-base-dns` property, or POST /api/v1/notifications/allowed-dns.
  - The API works (AllowedBaseDnApiTest); only the UI is broken.
- Evidence:
  ```
  227        event.preventDefault();
  228        var $input = $('#allowed-dn-input');
  229        var dn = $.trim($input.val());
  ```
- Remediation: `var dn = String($input.val() || '').trim();`
- Effort: S ; Regression risk: Low
- Test:
  - A Playwright step in a11y/scan.mjs (or a new UI test) that fills #allowed-dn-input, submits, and asserts that the list gains a row.
  - Add `page.on('pageerror')` collection to the scan and fail on any uncaught error. That would also catch the next removed-API case.

#### FE-2: DataTables columns with no `render` insert raw directory attributes as HTML (stored HTML injection; only the CSP keeps script from running)
- Category: Security
- Severity: Medium | Confidence: High. That DataTables writes unrendered cell data as HTML is its documented behaviour (DataTables recommends `DataTable.render.text()` for untrusted data). I did not observe it at runtime, because the library is not available offline.
- Location:
  - static/js/users-table.js:143 `title`, :144 `employeeType`, :146 `countryOfAffiliation`, :163 `dn`
  - static/js/servers-table.js:225 `serverUrl`, :226 `icServerAddress`, :242 `atoStatus`, :243 `dutyOrganization`, :259 `dn`
  - Shared column mapping: static/js/directory-table.js:540-542
  - Defence in depth only, since the values are server-computed: pqc.js:108-110 (`pqcKey`, `pqcSignature`, `pqcMigrateBy`) and audit-table.js:84 (`certificateFingerprint`)
- Problem:
  - These columns have no `render`, so DataTables writes the raw JSON string into the cell as HTML.
  - The values are LDAP attributes copied verbatim into DirectoryUserRow and DirectoryServerRow.
  - All of them are `visible: false` by default. But DataTables builds the cells for hidden columns too, from the same HTML. The Columns menu shows them with one click, and column-chooser saves that choice in localStorage, so it persists.
  - Every other column in these tables escapes through `CertAlert.text` or `escapeHtml`.
- Root cause: `initTable` only adds `defaultContent: ''`. There is no safe default renderer, so every column has to opt into escaping, and these do not.
- Reproduce / conditions:
  - Set a server's `ATOStatus`, or a user's `title`, to `<a href="https://evil.example/login" style="position:fixed;inset:0;z-index:9999;background:#fff">Session expired - sign in</a>`.
  - Sync, open /servers or /users, and switch the column on in Columns.
  - With `ENS_CSP_REPORT_ONLY=true` (application.yml:791), `<img src=x onerror=…>` executes.
- Execution path: LDAP → sync → DirectoryServer/DirectoryUser → DirectoryDataTablesController → DirectoryServerRow.atoStatus → JSON → DataTables cell, inserted as HTML.
- Impact:
  - With the default CSP (`script-src 'self'`, SecurityHeaders.java:24-27), script does not run.
  - Markup and CSS still do, because `style-src` allows 'unsafe-inline': a full-page overlay or a phishing link inside the application's origin, shown to administrators.
  - It becomes stored XSS whenever the CSP is report-only. The SecurityHeaders Javadoc presents the CSP as a backstop "where escaping has been got wrong", and here it is the only defence.
- Evidence:
  ```
  directory-table.js:540  columns: config.columns.map(function (column) {
  directory-table.js:541      return $.extend({defaultContent: ''}, column);
  servers-table.js:242    {data: 'atoStatus', visible: false},
  users-table.js:143      {data: 'title', visible: false},
  ```
- Remediation: escape by default in `initTable`, and do the same in pqc.js:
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
- Effort: S ; Regression risk: Low
- Test:
  - A MockMvc-plus-Playwright UI test that seeds a server with `atoStatus = '<b id=x>y</b>'`, shows the column, and asserts that `#x` does not exist and the cell text is literal.
  - A small JS unit test of the column mapping.

#### FE-3: Project editing controls are shown to users who may not use them; the 403 that follows is treated as an expired session and sends a signed-in user to the login form
- Category: Bug
- Severity: Medium | Confidence: High
- Location:
  - templates/projects.html:24-27 ("New project"), :36-49 (create form)
  - static/js/projects.js:14 (Delete button in every row), :40-53, :70-94
  - templates/project-detail.html:58-65 (remove buttons; only the admin toggle has `th:if`), :72-77 and :109-115 (pickers)
  - static/js/project-detail.js:17-29 (`change`)
  - Shared handler: static/js/directory-table.js:73-88 (`handleUnauthorized`)
  - Secondary: static/js/admin.js:193-195 (Edit and "Stop editing" in every attribute row) and :167-174 (`problem`), with templates/admin.html:73-74 and :99 (`#attribute-message` and the form are `th:if="${isAdmin}"`)
- Problem:
  - SecurityConfig.java:240-245 limits POST, PUT and DELETE on /api/v1/projects/** to `contactEditors(properties)`, and application.yml:440 defaults that to `ADMIN`. ReadOnlyRoleFilter:83 refuses every non-GET from auditors.
  - The project pages render every mutation control for everyone. Server contacts and attributes, by contrast, use a server-provided `editable` flag (server-contacts.js:41, :66; server-attributes.js:16, :82).
  - When a reader or auditor clicks Create, Delete or Remove, or picks a member, the API answers 403. `handleUnauthorized` treats 403 like 401 and runs `window.location.href = '/login'`.
  - GET /login (ViewController.java:229) renders the sign-in form even for a signed-in user. The user appears to have been logged out, signs in again, and the same thing happens.
  - On /admin, auditors (allowed at SecurityConfig:144-146) see Edit and "Stop editing" in each attribute row:
    - Edit opens a form panel that is not rendered for them.
    - "Stop editing" asks `confirm()`, gets a 403, and `problem()` (401 only) writes the error into `#attribute-message`, which does not exist for auditors. Nothing visible happens.
- Root cause:
  - The controls are not gated in the templates.
  - `handleUnauthorized` cannot tell a role refusal from a session that has ended. Both arrive as 403: an expired session on a mutating call fails the CSRF check, and AuditingAccessDeniedHandler gives a 403 to anything other than /login and /logout. The 403 body is the generic error JSON with `include-message: never`.
- Reproduce / conditions: with default configuration, sign in as a non-admin reader (or as `demo.auditor` on the non-demo profile), open /projects, type a name and press Create. The browser navigates to /login.
- Execution path: projects.js:70 click → POST /api/v1/projects → AuthorizationFilter denies → 403 → projects.js:89 `CertAlert.handleUnauthorized(xhr)` → directory-table.js:83-84 redirect to /login.
- Impact:
  - Every default non-admin and auditor is sent to the sign-in page by visible buttons.
  - It looks like a session or authentication bug.
  - Access denials are written to the audit trail as noise (`role_required`).
- Evidence:
  ```
  directory-table.js:83   if (xhr.status === 401 || xhr.status === 403) {
  directory-table.js:84       window.location.href = '/login';
  projects.js:14          + '<td class="text-end"><button type="button" class="btn btn-sm project-delete">Delete</button></td>'
  admin.js:168            if (xhr.status === 401) {
  ```
- Remediation:
  1. Expose `mayEditProjects` (the same `contactEditors` decision) as a model attribute. Wrap the projects.html and project-detail.html controls in `th:if`, and pass the flag in a `data-editable` attribute for projects.js row rendering. Hide the attribute Edit and Delete buttons when the `#attribute-form` panel is absent.
  2. In `handleUnauthorized`, redirect only on 401. On 403, check whether the session is still alive with a cheap GET such as `/api/v1/notifications/unread-count`: a 401 means go to login, otherwise show "You are not allowed to do that." Alternatively, have AuditingAccessDeniedHandler add a `X-Denied: csrf|role` header for /api/**.
  3. Use the context-aware login URL (see FE-9).
- Effort: M ; Regression risk: Low
- Test:
  - A LayoutTest-style MockMvc test asserting that /projects for a reader contains no `#project-new`.
  - A UI test: a reader clicks Delete (if it is still present) and stays on /projects with an error message.

#### FE-4: The contact and project pickers cannot be used from the keyboard; the suggestion list is emptied 150 ms after the input loses focus
- Category: Bug (accessibility, WCAG 2.1.1 / 4.1.2)
- Severity: Medium | Confidence: High
- Location:
  - static/js/server-contacts.js:186-227 (blur at :224-227)
  - static/js/project-detail.js:47-91 (blur at :88-90)
  - templates/project-detail.html:73-76 and :110-113 (markup has no ARIA)
- Problem:
  - The suggestions are `<button class="dropdown-item">` elements inside a `.dropdown-menu`.
  - Pressing Tab from the input blurs it, and `setTimeout(close, 150)` then empties the list, removing the button that has just received focus. Focus falls to `<body>`.
  - There is no ArrowDown, Escape or Enter-to-pick handling, and no `role="combobox"`, `aria-expanded`, `aria-controls` or `role="listbox"`.
  - The contact picker accepts a typed email as a fallback. The project member and server pickers have no fallback, so keyboard-only users cannot add members or servers to a project.
- Root cause: closing on blur is timed for a mouse click, not for focus moving into the list.
- Reproduce / conditions: open /projects/{id} as an admin, type two letters in "Find a person", wait for suggestions, and press Tab. The list disappears.
- Execution path: input `blur` → project-detail.js:89 `window.setTimeout(close, 150)` → `$suggestions.removeClass('show').empty()`.
- Impact: keyboard and screen-reader users cannot build projects. The self-audit (docs/accessibility/wcag-2.1-aa-self-audit.md:96) rates 2.1.1 as "P" and lists the pickers as "Manual check pending". This finding resolves that pending check as a failure.
- Evidence:
  ```
  project-detail.js:88    $input.on('blur', function () {
  project-detail.js:89        window.setTimeout(close, 150);
  ```
- Remediation:
  - Close on `focusout` of the wrapper only when focus leaves it:
    ```js
    $wrap.on('focusout', e => { if (!$wrap[0].contains(e.relatedTarget)) close(); });
    ```
  - Add ArrowDown/ArrowUp to move between items and Escape to close.
  - Mark up as an ARIA combobox: `role=combobox aria-expanded aria-controls` on the input, `role=listbox` on the menu, `role=option` on the items.
- Effort: M ; Regression risk: Low
- Test: an a11y/scan.mjs step that types into #project-user-input, presses Tab, and asserts that `document.activeElement` is a `.project-suggestion`.

#### FE-5: Search and paging requests have no stale-response guard; an older response can overwrite a newer one (mainly the audit-log search)
- Category: Reliability
- Severity: Medium | Confidence: High
- Location:
  - static/js/audit-log.js:71-105 (`load`), triggered by the 400 ms debounced search (:248-255), filter submit and reset (:236-247), and prev/next (:256-269)
  - Same pattern, lower impact: notifications.js:346-348 (`loadPage`), audit-trail.js:92-95 (`load`), integrations.js:130-133 (`loadDeliveries`), email-templates.js:143-151 (`open`) and :251-259 (`search`), server-contacts.js:194-197 and project-detail.js:62-82 (suggestion searches)
- Problem:
  - Each call issues `$.getJSON` and renders whatever arrives, including `totalPages`.
  - The requests are not serialised and the previous one is not aborted. A slow earlier response, such as a broad search with a large COUNT, can land after a fast later one.
  - The table then shows events that do not match the filter in the box, with a paging state that belongs to another query.
  - For suggestions, an older result list can replace a newer one.
- Root cause: no request sequencing. certificates.js:159-212 already does this correctly (`loading.abort()` plus `request !== loading`).
- Reproduce / conditions: on /admin/audit, type "a", pause about 450 ms, then type "dmin". The first query (broad) runs slower than the second (narrow), and the final render shows the "a" results under the "admin" filter.
- Execution path: `#f-q` input → :250 timer → `load()` → :75 `$.getJSON` → `.done` writes `#audit-log`, with no check that this request is the latest.
- Impact: on the audit investigation page, an auditor can read results that do not match the stated filter. Elsewhere the effects are cosmetic.
- Evidence:
  ```
  audit-log.js:75     $.getJSON(API + '/events?' + params.toString())
  audit-log.js:76         .done(function (result) {
  audit-log.js:77             totalPages = result.totalPages;
  ```
- Remediation: reuse the certificates.js pattern:
  ```js
  var loading = null;
  function load() {
      if (loading) loading.abort();
      var req = loading = $.getJSON(...);
      req.done(function (r) { if (req !== loading) return; ... });
  }
  ```
- Effort: S ; Regression risk: Low
- Test: a Playwright test that delays the first /events response with `page.route` and asserts the final rows match the last query.

#### FE-6: Column-search inputs for columns hidden at startup are never wired, and one shared debounce drops a quickly edited second column
- Category: Bug
- Severity: Low | Confidence: High. The code comment at directory-table.js:579-580 states that hidden columns leave no footer cell.
- Location:
  - static/js/directory-table.js:577 (`$table.DataTable(options)`), :585-590 (binding)
  - templates/users.html:134 (UID footer input)
  - static/js/users-table.js:129 (`uid`, `visible: false`)
  - Any column the user hid through column-chooser before load, restored at directory-table.js:654-657
- Problem:
  - The footer inputs are bound with `$table.find('tfoot input…')` after DataTables has initialised and detached the footer cells of hidden columns.
  - When the user later shows UID, or a column hidden in saved localStorage state, its filter input appears but does nothing.
  - All the inputs share one `debounce` closure. Typing in Name and then in Email within 350 ms cancels the Name search: Name keeps its text, but no search is applied for it.
- Root cause: direct binding after init, and one debounced function for all the inputs.
- Reproduce / conditions: /users → Columns → enable UID → type in the UID footer box. No request carries `columns[2].search.value`.
- Execution path: init → hidden footer `<th>` detached → `find('tfoot input')` misses it → shown later with no handler.
- Impact: a column filter that silently does nothing. Users may think there are no matches.
- Evidence:
  ```
  directory-table.js:579  // ':visIdx' rather than a bare index: a hidden column leaves no footer cell, so
  directory-table.js:585  $table.find('tfoot input:not([data-filter])').on('input', debounce(function () {
  ```
- Remediation: use a delegated handler with one debounce per input, computing the index at event time:
  ```js
  $table.closest('.dt-container').on('input', 'tfoot input:not([data-filter])', function () {
      var input = this;
      clearTimeout(input._t);
      input._t = setTimeout(function () {
          var col = table.column($(input).closest('th').index() + ':visIdx');
          if (col.search() !== input.value) col.search(input.value).draw();
      }, 350);
  });
  ```
- Effort: S ; Regression risk: Low
- Test: a UI test that enables UID, types into its footer box, and asserts that the next datatables request carries the search value.

#### FE-7: Create forms have no double-submit protection
- Category: Reliability
- Severity: Low | Confidence: High
- Location:
  - audit-log.js:282-297 (audit token)
  - integrations.js:155-179 (API token), :194-217 (webhook)
  - projects.js:70-94 (project)
  - certificates.js:381 (saved view), :432 (bulk contact), :458 (report form)
  - admin.js:283 (attribute form)
  - Report-send (certificates.js:484-498) and allowed-DN add (notifications.js:235) do disable their buttons.
- Problem:
  - A double click or double Enter sends two POSTs.
  - For tokens, the second response overwrites the displayed one-time secret. The first token stays active with its scopes, and its secret was never seen.
  - A second webhook makes every event deliver twice.
- Root cause: the submit control is not disabled while the request is in flight.
- Reproduce / conditions: double-click "Create token" on /admin/integrations. Two tokens are listed.
- Execution path: `submit` → `$.ajax` POST, twice.
- Impact: orphan active credentials and duplicate webhook deliveries; untidy data elsewhere.
- Evidence:
  ```
  integrations.js:155   $('#api-token-form').on('submit', function (event) {
  integrations.js:156       event.preventDefault();
  integrations.js:159       $.ajax({
  ```
- Remediation:
  ```js
  var $b = $(this).find('[type=submit]').prop('disabled', true);
  $.ajax(...).always(function () { $b.prop('disabled', false); });
  ```
- Effort: S ; Regression risk: Low
- Test: a Playwright test that double-clicks submit and asserts one POST.

#### FE-8: Copying a one-time secret ignores clipboard failure and always says "Copied"
- Category: Reliability
- Severity: Low | Confidence: High
- Location: integrations.js:36-45 (`copy`, used for API-token and webhook secrets); audit-log.js:298-307. license.js:18-28 shows the correct pattern.
- Problem: `navigator.clipboard.writeText()` returns a promise that can reject (permission denied, document not focused). The rejection is unhandled, and the button shows "Copied" anyway. The secret is shown only once.
- Root cause: success is reported regardless of the promise result.
- Reproduce / conditions: a browser with clipboard-write denied (a permissions policy, or focus moved to DevTools) → click Copy → "Copied", but the clipboard is unchanged.
- Execution path: click → `copy()` → `writeText` rejects → `unhandledrejection`.
- Impact: an administrator can lose a one-time secret and has to rotate it.
- Evidence:
  ```
  integrations.js:40      navigator.clipboard.writeText(field.value);
  integrations.js:44      $(button).text('Copied');
  ```
- Remediation: `writeText(v).then(done, function () { document.execCommand('copy'); done(); })`, as license.js does. On failure, better still to say "Select and press Ctrl+C".
- Effort: S ; Regression risk: Low
- Test: a Playwright test with clipboard permission denied asserting the button does not say "Copied".

#### FE-9: Scripts ignore the context path; about 65 hard-coded root URLs, including the two login redirects
- Category: Bug
- Severity: Low | Confidence: High. It is latent: no context path is configured today, and the Helm ingress uses "/".
- Location:
  - 64 lines with `'/api/v1…'`, `'/users/'`, `'/servers…'` and `'/projects/'` across 21 JS files (notifications.js 11, admin.js 8, project-detail.js 8, …)
  - directory-table.js:84 and sync.js:80: `window.location.href = '/login'`
  - templates/metrics.html:282: `href="/servers?risk=any&amp;certState="` (no `@{}`)
- Problem: layout.html publishes `<meta name="cert-alert-base">`, commented as "for script that builds its own URLs (a context path, if any)". The server side consistently uses `request.getContextPath()`. Only session-timeout.js:26-32 uses the meta.
- Root cause: no shared URL helper.
- Reproduce / conditions: `server.servlet.context-path=/certalert` → every AJAX call returns 404, and 401s redirect to /login outside the application.
- Execution path: any page script → `$.getJSON('/api/v1/…')`.
- Impact: the application is unusable behind a sub-path deployment, which the server side otherwise supports.
- Evidence: `sync.js:80  window.location.href = '/login';`
- Remediation: `CertAlert.url = function (p) { return base + p.replace(/^\//, ''); }`, with `base` taken from the meta as session-timeout.js does. Then route every literal through it, and use `@{/servers(risk='any',certState='')}` in metrics.html.
- Effort: M ; Regression risk: Medium (many call sites)
- Test: a `@SpringBootTest(properties="server.servlet.context-path=/ca")` run of a11y/scan.mjs, or a grep test that fails on `'/api/v1` literals outside the helper.

#### FE-10: Asset delivery cost: every page revalidates about 14 assets, each 304 still reads and hashes the whole file, there is no compression, and DataTables loads on pages that do not use it
- Category: Performance
- Severity: Low | Confidence: High for the configuration; Potential for whether a proxy compresses
- Location:
  - security/StaticAssetsConfig.java:50-57 (`ShallowEtagHeaderFilter` on /css, /js, /img, /webjars, /favicon.ico)
  - application.yml:72-74 (`use-last-modified: false`, `no-cache: true`)
  - No `server.compression` anywhere in application.yml
  - templates/fragments/layout.html:30-32 and :348-357 (four library files and six app scripts on every layout page)
- Problem:
  - Each page view sends about 14 conditional requests: 3 CSS, 10 layout scripts and page scripts.
  - For each one, Spring writes the whole resource into the ETag filter's buffer and MD5-hashes it before it can answer 304. The tabler and DataTables files are the largest.
  - Responses are not gzipped unless an upstream proxy does it.
  - The unminified `/webjars/datatables/js/dataTables.js` is loaded.
  - The DataTables JS and CSS load on 13 pages with no table: certificates, projects, project-detail, metrics, notifications, admin, audit, integrations, email-templates, license, error, not-found, license-required.
  - The revalidate-every-time policy is a documented choice. Content-hashed URLs would give the same freshness without the per-request hashing.
- Root cause: no versioned resource chain; no compression.
- Reproduce / conditions: load /users with a warm cache → about 14 asset round trips, each 304 costing a full read and hash.
- Execution path: browser → filter chain → ResourceHttpRequestHandler → ShallowEtagHeaderFilter buffers and hashes → 304.
- Impact:
  - Latency on high-RTT links, where every 304 is a round trip.
  - Server CPU per page view, and per user at scale.
  - Wasted parse work on pages that do not need DataTables.
- Evidence: `registration.addUrlPatterns("/css/*", "/js/*", "/img/*", "/webjars/*", "/favicon.ico");`
- Remediation:
  - `spring.web.resources.chain.strategy.content.enabled=true` (paths `/js/**`, `/css/**`; webjars are already version-pinned) with `cachecontrol.max-age=365d` plus `immutable` for versioned URLs. Keep `no-cache` only for unversioned paths.
  - `server.compression.enabled=true` with `mime-types` including text/css and application/javascript, unless the ingress compresses.
  - Move the DataTables tags into a `tables` fragment included by the five table pages.
  - Use `dataTables.min.js` if the webjar ships it (unverified).
- Effort: M ; Regression risk: Medium (cache-busting must cover every `th:src`)
- Test: extend StaticAssetsTest to assert the hashed URL and long max-age, and that every webjar URL in layout.html resolves with 200 (today only jquery is checked).

#### FE-11: Audit log rows open the event detail only with a mouse
- Category: Bug (accessibility, WCAG 2.1.1)
- Severity: Low | Confidence: High
- Location: static/js/audit-log.js:79 (row markup), :270-272 (click handler)
- Problem: rows are `<tr class="audit-row" … style="cursor:pointer">` with a click-only delegated handler. There is no button or link, no `tabindex` and no key handler, so keyboard users cannot open an event's detail and hash chain. The self-audit (line 53) fixed the same pattern on the People and Servers tables by using a real button.
- Root cause: an interactive `<tr>` instead of a control.
- Reproduce / conditions: on /admin/audit, Tab through the table. No row receives focus.
- Execution path: `$('#audit-log').on('click', 'tr.audit-row', …)` only.
- Impact: keyboard and screen-reader auditors cannot inspect events.
- Evidence:
  ```
  audit-log.js:79   return '<tr class="audit-row" data-seq="' + esc(row.seq) + '" style="cursor:pointer">'
  audit-log.js:270  $('#audit-log').on('click', 'tr.audit-row', function () {
  ```
- Remediation: render the time cell as `<button type="button" class="btn btn-link p-0 audit-open" data-seq=…>` and bind to `.audit-open`, or add `tabindex="0"` with Enter/Space handling.
- Effort: S ; Regression risk: Low
- Test: an a11y/scan.mjs step that focuses the first row control, presses Enter, and asserts `#audit-detail` is shown.

#### Informational
- **Silent load failures (no `.fail`):** directory-table.js:389-396 `loadStats` (stat cards stay "–"); integrations.js:50 (scopes), :90 (webhook events), :133 (deliveries). An outage looks like empty data.
- **Dead code:** admin.js:60-145 is the `#audit-table` DataTables branch. It returns early because admin.html has no `#audit-table`, and its IDs (`#audit-actor`, `#audit-kind`, …) are absent.
- **Lost update on webhook toggle:** integrations.js:232-241 PUTs the whole endpoint from the row's `data-endpoint` snapshot. A concurrent edit by another admin is reverted. Low impact.
- **`pqc-section.js` defer:** fragments/pqc.html:205 loads it with `defer` in mid-body, so it runs after the end-of-body jQuery. That order is fine.

### Checked and found sound
- **CSRF:**
  - `_csrf` and `_csrf_header` meta tags (layout.html:12-13) feed `$.ajaxSetup({headers})` (directory-table.js:43-58). That setup is registered in a ready callback before any page script's, and before any mutating call.
  - DataTables POSTs pass the headers explicitly (directory-table.js:546, pqc.js:121).
  - Every HTML POST form uses `th:action`, so the hidden field is added automatically: certificate export, consent, license upload, login, the three PQC export forms, and logout.
- **No unescaped template output:** no `th:utext` in page templates. Email HTML uses `th:text`, and the `[(...)]` forms appear only in TEXT-mode .txt templates.
- **CSP compatibility:**
  - No inline `<script>`, no `on*=` attributes, no `eval`, `new Function` or `setTimeout(string)`.
  - All scripts are external and at the end of the body.
  - Inline styles (`style=`, the banner `<style th:inline="text">` at layout.html:50) are covered by `style-src 'unsafe-inline'`.
- **Hand-built HTML is escaped (`CertAlert.escapeHtml`/`text`, directory-table.js:251-268)** in notifications, audit-trail, audit-log, admin, certificates, email-templates, integrations, metrics (SVG titles), server-contacts, server-attributes, server-probe, user-addresses, projects, project-detail, filter-panel chips and column-chooser labels. project-filter.js uses `textContent`.
- **Dangerous URLs:**
  - server-detail.html:27-34 shows "Open" only for http/https `serverUrl`.
  - The notification link is server-built (`/users/` plus a Long).
  - The email preview goes into `<iframe sandbox="">` through `srcdoc` (email-templates.html:167-168).
- **Server side of the tables:** DataTablesRequests restricts sortable and searchable columns to whitelists (USERS, SERVERS, AUDIT maps) and caps `length`.
- **Session expiry for AJAX:** /api/** returns 401 rather than a 302 to HTML (SecurityConfig.java:311-316), so no login HTML is ever parsed as JSON.
  - session-timeout.js is context-aware (26-32).
  - It wraps XHR `send` and `fetch` (152-168) and shares activity across tabs through localStorage.
  - Its timers are cleared on reschedule.
- **DataTables lifecycle:**
  - Each table is initialised once.
  - `serverSide` plus `deferRender` everywhere.
  - Global search is debounced (`searchDelay: 400`), and the custom search box and extra filters by 400 ms (directory-table.js:600-606, 646-652).
  - The draw counter discards stale table responses.
  - Expanded rows re-check `isShown()` before rendering (:620-627).
- **Polling:** the only polling is `runJob`, which backs off from 1 s to 5 s, stops after 2 hours (documented), and stops on completion; pqc.js wait is bounded too. There is no interval polling of the unread count, which loads once per page.
- **Listeners:** handlers are bound once, or on freshly replaced HTML; the notifications pager uses `.off().on()`. No accumulation was found.
- **Stale guard done right:** certificates.js:159-212 (abort plus identity check).
- **localStorage:** column-chooser keys are per user and per table, bounded. session-timeout uses one key.
- **IDs:** every `$('#id')` and `getElementById` target in page scripts exists in its template, apart from dynamically created IDs and the admin.js dead branch. No duplicate IDs per rendered page; the fragments/pqc.html repeats are in mutually exclusive fragments. metrics.js `data-metric` keys match metrics.html.
- **jQuery 4:** no other removed APIs (`.bind`, `.size`, `$.isArray`, `$.parseJSON`, `$.type`, …) besides `$.trim` (FE-1).
- **Libraries:** one jQuery; no standalone Bootstrap (Bootstrap JS only inside tabler.min.js). The modal call guards against either global name (audit-log.js:135).
- **PageResponse fields** (content, page, size, totalElements, totalPages, first, last) match what notifications.js, audit-log.js and certificates.js read.

### Test coverage gaps
- There are no JavaScript unit tests at all: no escaping, column-mapping or debounce tests.
- **a11y/scan.mjs (run by AccessibilityScanTest):**
  - Never listens for `pageerror` or `console` errors, so FE-1 would pass.
  - Submits no forms and does not exercise the pickers (FE-4) or the audit-row keyboard path (FE-11).
  - Runs only as `demo.admin`, so there is no reader or auditor pass (FE-3).
- **StaticAssetsTest** checks only `/webjars/jquery/jquery.min.js` among the webjars. Nothing verifies that `dataTables.js`, `dataTables.bootstrap5.js`, `dataTables.bootstrap5.css`, `tabler.min.css` or `tabler.min.js` resolve under webjars-locator-lite.
- **LayoutTest** is server-rendered HTML only. No test checks role gating of the project controls.
- No test for: column filters on columns hidden at startup (FE-6), stale-response ordering (FE-5), double-submit (FE-7), or a context-path deployment (FE-9).

### Not reviewed / needs runtime validation
- **Webjar contents and sizes:** not in the Gradle cache, so not measured. Unverified:
  - whether datatables 3.0.4 ships `dataTables.min.js`
  - the byte sizes of tabler.min.css, tabler.min.js and dataTables.js
  - whether tabler 1.6.1's bundle exposes `window.bootstrap` or `window.tabler`. The code tolerates either, and Tabler's `data-bs-*` usage suggests the bundled Bootstrap is active.
- **jQuery 4 `jQuery.trim` absence (FE-1):** confirm with `typeof jQuery.trim === 'undefined'` in a browser.
- **DataTables 3 internals behind FE-2 and FE-6:** HTML assignment for columns without a render, and the detaching of hidden footer cells (the code's own comment asserts the latter).
- **Server cost of the global table search:** a LIKE over many columns on 100k rows. This belongs to the DB/web slice.
- **Behind the ingress:** whether gzip is applied there (FE-10).

---

### Deliverable 1: Plugin and library inventory

| Library | Version (build.gradle.kts) | Files loaded (exact URLs, layout.html) | Pages that load it | Initialisation (file:line) | Actually used on | Duplicates | Size | Notes |
|---|---|---|---|---|---|---|---|---|
| jQuery | 4.0.0 (:105) | `/webjars/jquery/jquery.min.js` (:348) | All 18 layout pages (not login, consent or unlicensed) | `$.ajaxSetup` directory-table.js:53-58 | All layout pages (every app script uses it) | None (loaded once; no jQuery Migrate) | Not measured | v4 removed `$.trim`; the one use is broken (FE-1) |
| DataTables core | 3.0.4 (:106) | `/webjars/datatables/js/dataTables.js` (:349, unminified name) | All 18 layout pages | directory-table.js:577 (`initTable`, called from users-table.js:84, servers-table.js:173, audit-table.js:50, admin.js:97 [dead]); pqc.js:84 | users, servers, pqc, server-detail, user-detail only | None | Not measured | Loaded and parsed on 13 pages that never call it (FE-10). Whether a .min.js exists is unverified. |
| DataTables Bootstrap 5 integration | 3.0.4 | `/webjars/datatables/js/dataTables.bootstrap5.js` (:350), `/webjars/datatables/css/dataTables.bootstrap5.css` (:31) | All 18 layout pages | Automatic with core | Same 5 pages | None | Not measured | |
| Tabler core (CSS plus JS; bundles Bootstrap 5 JS) | 1.6.1 (:110, `org.webjars.npm:tabler__core`) | `/webjars/tabler__core/dist/css/tabler.min.css` (:30), `/webjars/tabler__core/dist/js/tabler.min.js` (:351) | All 18 layout pages. login, consent and unlicensed load the CSS through their own heads (verify per template). | Declarative `data-bs-toggle` (collapse, dropdown, modal) across templates; programmatic `Modal.getOrCreateInstance` audit-log.js:135; dropdown markup generated in column-chooser.js:93 | All pages (layout navbar dropdowns, collapses) | No separate Bootstrap is loaded | Not measured | Icons are an inline SVG sprite (fragments/icons.html); no icon font shipped |
| webjars-locator-lite | managed by Boot (:104) | none (resolves version-less `/webjars/...` URLs) | n/a | n/a | n/a | n/a | n/a | No test that the DataTables and Tabler URLs resolve (only jquery) |
| App scripts in the layout | n/a | `/js/directory-table.js`, `filter-panel.js`, `column-chooser.js`, `sync.js`, `notifications.js`, `session-timeout.js` (:352-357) | All 18 layout pages | Each `$(function…)` | directory-table helpers everywhere; filter-panel and column-chooser only on table and audit pages; sync only where `#sync-now` or `#changelog-status` render; notifications (unread count) everywhere | | | No `defer`; all at end of body |

### Deliverable 2: Per-page inventory (template → extra scripts → AJAX)

Every layout page also runs the layout scripts above, which call:
- GET `/api/v1/notifications/unread-count`
- GET `/api/v1/changelog`, where `#changelog-status` renders
- POST `/api/v1/sync` from `#sync-now` (admin with directory sync), then polling of its `statusUrl`

| Template | Extra scripts | AJAX / form endpoints |
|---|---|---|
| users.html | audit-trail, project-filter, users-table | POST `/api/v1/datatables/users?…filters`; GET `/api/v1/stats/users`; GET `/api/v1/projects`; GET `/api/v1/users/{id}/certificates` (row expand); GET `/api/v1/users/{id}/audit?page&size=10` |
| servers.html | server-contacts, audit-trail, project-filter, servers-table | POST `/api/v1/datatables/servers`; GET `/api/v1/stats/servers`; GET `/api/v1/projects`; GET `/api/v1/servers/{id}/certificates`; GET and POST `/api/v1/servers/{id}/contacts`; DELETE `/api/v1/servers/{id}/contacts/{cid}`; GET `/api/v1/users/search?q`; GET `/api/v1/servers/{id}/audit` |
| server-detail.html | server-contacts, server-attributes, audit-table, server-probe, server-detail; pqc-section (defer, `mayProbe`) | contacts GET, POST and DELETE as above; GET `/api/v1/users/search`; GET `/api/v1/servers/{id}/attributes`; PUT `/api/v1/servers/{id}/attributes/{aid}`; POST `/api/v1/datatables/audit?subjectType=SERVER&subjectId=`; POST `/api/v1/servers/{id}/probe?port`; POST `/api/v1/servers/{id}/pqc-test?port` |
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
| license.html | license (clipboard only) | form POST `/admin/license` (multipart) |
| error.html, not-found.html, license-required.html | layout only | global calls only |
| login.html | demo-accounts.js (demo profile only) | none |
| consent.html, unlicensed.html | none | none (logout form POST in unlicensed) |
