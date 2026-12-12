## WEB slice audit report (read-only)

### Files reviewed
All under `src/main/java/com/winllc/certalert/` unless a path says otherwise.
- **web/ (19):** AuditController, ConsentController, CurrentUserAdvice, DataTablesRequests, DirectoryApiController, DirectoryDataTablesController, GlobalExceptionHandler, LicenseController, LicenseScreenController, MetricsController, NotificationController, PageLimits, ProjectController, RevocationController, ServerAttributeController, ServerContactController, ServerProbeController, UserAddressController, ViewController
- **web/dto/ (31):** AddAliasRequest, AddContactRequest, AllowedBaseDnRequest, AllowedBaseDnsView, AuditEventRow, AuditSummary, CachedCertificateRow, ChangelogStatus, DirectoryServerOption, DirectoryServerRow, DirectoryStats, DirectoryUserOption, DirectoryUserRow, Metrics, NotificationRow, NotificationSettingsRequest, NotificationSettingsView, PageResponse, ProbeView, ProjectRequest, ProjectRow, ServerAttributeRequest, ServerAttributeRow, ServerAttributeValuesRequest, ServerAttributes, ServerContactRow, ServerContacts, SyncResponse, SyncRunRow, UserAddresses, UserEmailAliasRow
- **api/ (11):** ApiEndpoints, ApiProperties, ApiRateLimiter, ApiScope, ApiSecurityConfig, ApiToken, ApiTokenAdminController, ApiTokenAuthentication, ApiTokenRepository, ApiTokens, OpenApiController
- **license/:** EnsKeys (public signing keys only, no secret), LicenseImportGuard, LicenseInstalled, LicenseInterceptor, LicenseRequiredException, LicensedFeature, Licensing, LicensingConfiguration, RequiresFeature
- **service/:** ProjectService, ServerAttributeService, ServerContactService, UserEmailAliasService, AlreadyExistsException, ResourceNotFoundException
- **Authorization aspects only:** cluster/JobRunController, mailtemplate/web/EmailTemplateAdminController, pqc/web/(PqcAdminController, PqcApiController, PqcDataTablesController, PqcExportController, PqcPageController, PqcViews), inventory/BulkContactController, inventory/SavedViewController, inventory/InventoryApiController, export/ScheduledReportController, export/CertificateExportController, audit/AuditAdminController, audit/AuditPullController, audit/AuditStore (search), webhook/WebhookAdminController
- **URL rules:** security/SecurityConfig, security/ServerAccessPolicy, security/ReadOnlyRoleFilter
- **Contract:** src/main/resources/openapi/cert-alert-v1.yaml
- **Supporting files read:**
  - domain/Project, repository/DirectorySpecifications, repository/AuditEventRepository, ldap/LdapServerAttributes
  - db/migration V3, V4, V6, V8, V10, V11, V18, V27
  - application.yml, static/js/admin.js, docker/389ds/bootstrap/00-base.ldif, README.md
  - Tests under src/test/java/.../web, .../api and .../license
  - Library bytecode (javap only): spring-data-jpa-datatables 8.0.0, spring-web 7.0.9, spring-data-jpa 4.1.1

### Findings

#### WEB-1: GlobalExceptionHandler turns ordinary client errors into 500s and drops ResponseStatusException reasons
- Category: Bug / Reliability
- Severity: Medium | Confidence: Confirmed (class hierarchy checked in the 7.0.9 jars; handler code read)
- Location: web/GlobalExceptionHandler.java:36-40 (class javadoc), 170-192 (`handleUnexpected`). The lost reasons are at:
  - web/NotificationController.java:209-210
  - mailtemplate/web/EmailTemplateAdminController.java:107-108
  - web/ConsentController.java:83
  - cluster/JobRunController.java:35
- Problem:
  - The handler assumes every Spring MVC exception implements `ErrorResponse`. Several do not: `HttpMessageNotReadableException` (unparseable or missing JSON body, unknown enum value such as `"type":"FOO"`) and `MethodArgumentTypeMismatchException`/`TypeMismatchException` (for example `/api/v1/users/abc/audit` or `?limit=x`). These reach the catch-all branch, are logged at ERROR with a stack trace, and are answered 500 "Internal server error". The OpenAPI contract documents 400 `BadRequest` ("A filter or a body that does not make sense", yaml:1581-1585).
  - For exceptions that *are* `ErrorResponse` (all the `ResponseStatusException`s above), the detail is thrown away. The caller gets only the bare status title, for example 409 "Conflict" with no "A rehearsal of the round-up is already running…" or "No mail server is configured…" text. On HTML pages the message is null.
- Root cause: the `@ExceptionHandler(Exception.class)` catch-all relies on a wrong assumption, and the `ErrorResponse` branch passes `null` as the detail.
- Reproduce / conditions: any signed-in user (or API token):
  - `POST /api/v1/projects` with body `{` → 500
  - `GET /api/v1/users/abc/audit` → 500
  - `GET /api/v1/sync/runs?limit=x` (admin) → 500
  - Two concurrent `POST /api/v1/notifications/digest?dryRun…` → 409 with no detail
- Execution path: DispatcherServlet → argument resolution throws → ExceptionHandlerExceptionResolver → `handleUnexpected` → `log.error(...)` → 500.
- Impact:
  - Wrong status for API clients, breaking the documented contract.
  - Any user can produce unlimited ERROR stack traces, which pollutes logs and 5xx alerting.
  - Useful 409/429/404 explanations are lost.
- Evidence:
  - `GlobalExceptionHandler.java:38-40`: `every one of them implements {@link ErrorResponse} and carries its own, which {@link #handleUnexpected} reads`
  - `:183-187`: `if (e instanceof ErrorResponse framework) { ... return respond(request, status, title != null ? title : status.getReasonPhrase(), null);`
  - `:190-191`: `log.error("Unhandled exception while serving {}", request.getRequestURI(), e); return respond(request, HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error", null);`
  - javap: `public class org.springframework.http.converter.HttpMessageNotReadableException extends ...HttpMessageConversionException` (no `ErrorResponse`); `MethodArgumentTypeMismatchException extends org.springframework.beans.TypeMismatchException` (no `ErrorResponse`)
- Remediation:
```java
@ExceptionHandler({HttpMessageNotReadableException.class, TypeMismatchException.class})
public Object handleUnreadable(Exception e, HttpServletRequest request) {
    log.debug("Unreadable request to {}: {}", request.getRequestURI(), e.toString());
    return respond(request, HttpStatus.BAD_REQUEST, "Invalid request",
            "The request could not be read: check the body and the parameters");
}
// in handleUnexpected's ErrorResponse branch:
String detail = e instanceof ResponseStatusException rse ? rse.getReason() : null;
return respond(request, status, title != null ? title : status.getReasonPhrase(), detail);
```
- Effort: S ; Regression risk: Low
- Test: MockMvc tests should expect:
  - malformed JSON on `POST /api/v1/projects` → 400 problem+json
  - `GET /api/v1/users/abc/audit` → 400
  - `GET /api/v1/jobs/{unknown}` → 404 with detail "No such run"
  - email-template test with no mail host → 409 with detail

#### WEB-2: DataTables requests are only partly bounded; duplicate columns multiply predicates, and bad order/filter values cause 500s
- Category: Security (authenticated DoS) / Performance / Bug
- Severity: Medium | Confidence: High for the mechanism (library bytecode verified); Potential for exact DB cost (needs runtime measurement)
- Location:
  - web/DataTablesRequests.java:65-90 (`bounded`), 93-98 (`checked`)
  - Callers: web/DirectoryDataTablesController.java:87,115; web/AuditController.java:131; pqc/web/PqcDataTablesController.java:100
  - repository/DirectorySpecifications.java:100-102 (`expiringWithinDays`)
- Problem: `bounded()` caps `length`, refuses SearchPanes and maps or neutralises unknown column names. It does not limit:
  - **(a) Number of columns, or duplicates.** The library adds one predicate per leaf with no de-duplication. A body with tens of thousands of `{"data":"dn","searchable":true,...}` entries and one global search value produces as many `LIKE '%…%'` predicates, OR'd. Column search values produce AND'd predicates. These run in both the page query and the count query. No DB statement timeout is configured, and the JSON body size is not limited.
  - **(b) Order index and direction.** `createPageable` does `input.getColumns().get(order.getColumn())`. An index past the end throws, as does an invalid `dir` (`Sort.Direction.fromString`). The library catches it into `output.error`, then `checked()` throws `IllegalStateException` → 500 with an ERROR log.
  - **(c) Filter parameters.** `expiringWithinDays` (Integer, unbounded) becomes `now.plus(days, DAYS)`. Huge values pass a timestamp outside the database range → error → 500.
- Root cause: input validation in `bounded()` covers length and column names only.
- Reproduce / conditions: any signed-in user, including auditors (READS_BY_POST allows `/api/v1/datatables/**`):
  - `POST /api/v1/datatables/users` with ~10-50k duplicated `dn` columns and `search.value=a`
  - `order:[{column:999,dir:"asc"}]` → 500
  - `?expiringWithinDays=2147483647` → 500 (PostgreSQL rejects the timestamp; needs runtime confirmation)
- Execution path: controller → `bounded()` → `repository.findAll(input, spec…)` → `SpecificationBuilder$DataTablesSpecification.initPredicatesRecursively` (one `List.add` per leaf) → SQL with N predicates.
- Impact:
  - CPU and memory spent in Hibernate SQL rendering and DB planning/execution, per request, by any user.
  - Above ~65k bind parameters the driver fails → 500.
  - 500s and ERROR logs for malformed but harmless input.
- Evidence:
  - `DataTablesRequests.java:77-88`: `for (Column column : input.getColumns()) { String path = ... columns.get(column.getData()); if (path == null) { column.setSearchable(false); ... } else { column.setData(path); } }` (no count cap, no de-duplication, no order checks)
  - `DataTablesRequests.java:94-95`: `if (output.getError() != null) { throw new IllegalStateException("The table could not be read: " + output.getError());`
  - javap of the 8.0.0 jar:
    - `AbstractPredicateBuilder.addChild` at the leaf → `Node.addChild(new Node(name, filter))` (no de-duplication)
    - `SpecificationBuilder$DataTablesSpecification.initPredicatesRecursively` → `List.add` of one predicate per leaf
    - `DataTablesRepositoryImpl.findAll` catches `java/lang/Exception` → `DataTablesOutput.setError(e.toString())`
  - `DirectorySpecifications.java:101`: `Instant cutoff = now.plus(days, ChronoUnit.DAYS);`
- Remediation:
```java
static final int MAX_COLUMNS = 64, MAX_ORDERS = 8, MAX_SEARCH = 256;
List<Column> cols = input.getColumns();
if (cols == null || cols.size() > MAX_COLUMNS) throw new IllegalArgumentException("Too many columns");
Set<String> seen = new HashSet<>();
for (Column c : cols) {
    String path = c.getData() == null ? null : columns.get(c.getData());
    if (path == null || !seen.add(path)) { c.setSearchable(false); c.setOrderable(false); c.setSearchValue(""); }
    else c.setData(path);
    if (c.getSearch() != null && c.getSearch().getValue() != null && c.getSearch().getValue().length() > MAX_SEARCH) throw new IllegalArgumentException("Search too long");
}
if (input.getOrder() != null) {
    if (input.getOrder().size() > MAX_ORDERS) throw new IllegalArgumentException("Too many sort columns");
    for (var o : input.getOrder())
        if (o.getColumn() == null || o.getColumn() >= cols.size() || !("asc".equalsIgnoreCase(o.getDir()) || "desc".equalsIgnoreCase(o.getDir())))
            throw new IllegalArgumentException("Bad sort");
}
if (input.getStart() != null && input.getStart() > PageLimits.DEEPEST_ROW) throw new IllegalArgumentException("Page too deep");
// global search length too; and clamp expiringWithinDays to e.g. 0..3650 in the controller
```
  Also consider a `jakarta.persistence.query.timeout` or a PostgreSQL `statement_timeout` for web requests.
- Effort: S ; Regression risk: Low (the DataTables client sends at most ~15 distinct columns)
- Test: extend DataTablesRequestsTest with:
  - duplicated columns → duplicates made unsearchable
  - 1000 columns → 400
  - order index out of range or `dir:"x"` → 400
  - `expiringWithinDays` above the cap → 400

#### WEB-3: License read-only mode refuses reading POSTs (PQC exports, email-template preview), though the README says exports stay available
- Category: Bug
- Severity: Low | Confidence: High (behaviour confirmed in code; intent judged from README:79)
- Location: license/LicenseInterceptor.java:50-52, 80-84, 96-103. Affected endpoints:
  - pqc/web/PqcExportController.java:32-34, 48, 72, 90
  - mailtemplate/web/EmailTemplateAdminController.java:43, 97
- Problem: in READ_ONLY mode every non-safe method is refused unless the path is in `READING_POSTS`. That list holds only `/api/v1/datatables/**` and `/api/v1/certificates/export`. The three PQC export POSTs, and the template preview (which "sends and saves nothing", SecurityConfig.java:185), get 403 `license_read_only`. ReadOnlyRoleFilter already treats these same paths as reads.
- Root cause: the list of read-only POSTs is kept in two places (`ReadOnlyRoleFilter.READS_BY_POST` and `LicenseInterceptor.READING_POSTS`), and the interceptor's copy is out of date.
- Reproduce / conditions: expired licence past grace (or a release the licence does not cover), with the `risky-names` feature in the licence → `POST /api/v1/pqc/export/certificates` → 403 `license_read_only`.
- Impact: customers with a lapsed licence cannot export PQC data, against README.md:79 ("read-only | Everything readable — pages, tables, exports").
- Evidence:
  - `LicenseInterceptor.java:50-52`: `READING_POSTS = List.of(...parse("/api/v1/datatables/**"), ...parse("/api/v1/certificates/export"));`
  - `:80-83`: `if (check.mode() == LicenseState.Mode.READ_ONLY && !SAFE.contains(request.getMethod()) && !readingPost(request)) { throw LicenseRequiredException.readOnly(check);`
- Remediation: add `PqcExportController.INVENTORY`, `ENTITIES`, `REPORT` and `EmailTemplateAdminController.PREVIEW` to `READING_POSTS`. Better, derive both lists from one shared constant, excluding saved-view writes, which should stay blocked.
- Effort: S ; Regression risk: Low
- Test: in the LicenseModesTest ReadOnly group, check that a PQC export → 200 and the template preview → 200.

#### WEB-4: HEAD gets past the GET-only admin/auditor rule for sync run history and previews
- Category: Security (authorization)
- Severity: Low | Confidence: High (URL rules read; Spring Security method matchers match the exact method)
- Location:
  - security/SecurityConfig.java:175-180 (rule), 246-247 (`anyRequest().authenticated()`)
  - Handlers: web/DirectoryApiController.java:147, 168, 174-180
- Problem: the role rule for `/api/v1/sync/runs`, `/sync/prune/preview` and `/sync/certificate-cleanup/preview` only matches `HttpMethod.GET`, and no any-method rule follows it. A `HEAD` request falls through to `anyRequest().authenticated()`, and Spring MVC sends HEAD to the GET handler. Every other GET-only role rule in the file is followed by an any-method rule (lines 143-162, 181-189).
- Root cause: the matcher is method-specific and has no fallback.
- Reproduce / conditions: a plain signed-in user (no ADMIN/AUDITOR) sends `HEAD /api/v1/sync/runs` → 200 (GET → 403). Runs the query; the body is dropped, but headers such as Content-Length may show the response size (needs runtime confirmation).
- Impact: small. Handlers run cheap queries for unauthorised users, and the response size leaks. No content is disclosed.
- Evidence: `SecurityConfig.java:175-180`: `.requestMatchers(HttpMethod.GET, "/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview").hasAnyRole("ADMIN", "AUDITOR")`
- Remediation: drop `HttpMethod.GET` from this matcher (POSTs to `/api/v1/sync/**` are already ADMIN at 194-200), or add `.requestMatchers("/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview").hasRole("ADMIN")` straight after it.
- Effort: S ; Regression risk: Low
- Test: MockMvc `head("/api/v1/sync/runs")` as a plain user → 403. No test anywhere uses HEAD today.

#### WEB-5: A managed server attribute can name any LDAP attribute (for example userCertificate), which gets around the certificate-cleanup switch
- Category: Security
- Severity: Low (admin only) | Confidence: High. Depends on the directory ACL; the reference ACL allows it.
- Location:
  - service/ServerAttributeService.java:385-396 (`requireAttribute`)
  - ldap/LdapServerAttributes.java:91-97 (`replace`)
  - web/ServerAttributeController.java:68-70, 149-153
- Problem: the definition only checks the attribute *syntax*. An application admin can define a managed attribute `userCertificate` (or `objectClass`, `member`, `aci`, …) and then `PUT /api/v1/servers/{id}/attributes/{defId}` with `[]`. That issues `REPLACE_ATTRIBUTE` with no values, which removes every certificate from the server entry. The deployment-level `cert-alert.ldap.certificate-cleanup.enabled` switch is meant to be the only way the app deletes certificates (DirectoryApiController.java:155-157: "not a way around the switch").
- Root cause: no deny-list or allow-list of writable attribute names.
- Reproduce / conditions: ADMIN role, and a directory ACL that lets the service account write `userCertificate`. docker/389ds/bootstrap/00-base.ldif:34-36 grants it unconditionally, under any target. Cleanup can be disabled.
- Impact: an app admin can make destructive directory writes that the operator has switched off, and other fields can be overwritten as far as the ACL allows.
- Evidence:
  - `ServerAttributeService.java:390`: `if (!trimmed.matches("^[a-zA-Z][a-zA-Z0-9-]*$")) {`
  - `LdapServerAttributes.java:94-95`: `template.modifyAttributes(dn, new ModificationItem[] { new ModificationItem(DirContext.REPLACE_ATTRIBUTE, replacement) });`
  - 00-base.ldif:34: `aci: (targetattr="userCertificate")`
- Remediation:
```java
private static final Set<String> RESERVED = Set.of("objectclass","usercertificate","cacertificate",
    "certificaterevocationlist","authorityrevocationlist","cn","uid","member","uniquemember","aci",
    "userpassword","entrydn","entryuuid","nsuniqueid","serverpoc");
if (RESERVED.contains(trimmed.toLowerCase(Locale.ROOT))) throw new IllegalArgumentException("'%s' is not a managed attribute".formatted(trimmed));
```
  Or use an operator-set allow-list, `cert-alert.server-attributes.allowed`.
- Effort: S ; Regression risk: Low
- Test: in ServerAttributeApiTest, define `userCertificate` → 400.

#### WEB-6: Audit summary runs uncached full-table aggregates on every page view
- Category: Performance / Database
- Severity: Low | Confidence: High
- Location:
  - web/AuditController.java:154-166
  - repository/AuditEventRepository.java:34-35
  - static/js/admin.js:40-41, 56-58
- Problem: each load of a page with `#audit-total` runs six queries:
  - `count(*)`
  - two `countByOccurredAtAfter` (indexed)
  - `select count(distinct e.actor)` on a column with no index (only `actor_id` is indexed, V18:39)
  - `earliest`
  - `latest`

  The audit table grows without limit by default (`retention-days: ${ENS_AUDIT_RETENTION_DAYS:0}`, application.yml:868). MetricsService caches its equivalent for one minute.
- Root cause: no caching, plus an aggregate on an unindexed column.
- Reproduce / conditions: millions of audit rows; refresh the admin/audit page.
- Impact: two sequential scans per view on the largest table.
- Evidence: `AuditController.java:160-164`: `auditRepository.count(), ... auditRepository.countDistinctActors(),`
- Remediation: memoise the `AuditSummary` for 60 s (same pattern as MetricsService), and count distinct `actor_id` (indexed) or drop that figure.
- Effort: S ; Regression risk: Low
- Test: unit test that two calls within the TTL hit the repository once.

#### WEB-7: Check-then-insert uniqueness gives 500s under concurrency; project names are unique case-insensitively in code but case-sensitively in the DB
- Category: Reliability / Database
- Severity: Low | Confidence: High
- Location:
  - service/ProjectService.java:89-93 (create), 106-110 (rename); V8__create_project.sql:16
  - service/ServerContactService.java:66-74, 96-105
  - service/UserEmailAliasService.java:83-84
  - inventory/SavedViewController.java:74-82
  - project join-table adds (ProjectService.java:137-149, 180-194)
  - inventory/BulkContactController.java:89-93
  - web/GlobalExceptionHandler.java (no `DataIntegrityViolationException` handler)
- Problem: uniqueness is checked with `exists…` and then inserted. Concurrent requests both pass the check and the unique constraint fails → `DataIntegrityViolationException` → 500 and an ERROR log, not 409.
  - Projects: the check is case-insensitive but the DB constraint `UNIQUE (name)` is case-sensitive. A concurrent "Ops" and "OPS" both succeed. After that, `findByNameIgnoreCase` (returns `Optional`) on rename to either name throws `IncorrectResultSizeDataAccessException` → 500.
  - Bulk contact add: a constraint failure mid-loop aborts the request with 500 after earlier servers were already committed, without saying which.
- Root cause: application-level uniqueness checks without DB-level enforcement that matches them, and no translation of constraint failures.
- Reproduce / conditions: two parallel `POST /api/v1/projects {"name":"Ops"}` / `{"name":"OPS"}`, or two parallel adds of the same contact.
- Impact: sporadic 500s, possible duplicate project names, and rename breaking for those names afterwards.
- Evidence:
  - `ProjectService.java:89`: `if (projects.existsByNameIgnoreCase(trimmed)) {`
  - V8:16: `CONSTRAINT uk_project_name UNIQUE (name)`
  - `BulkContactController.java:89-92`: `} catch (AlreadyExistsException e) { already.add(id); } catch (ResourceNotFoundException e) { notFound.add(id); }`
- Remediation:
  - Migration: `CREATE UNIQUE INDEX uk_project_name_ci ON project (lower(name));` after de-duplicating.
  - Add a handler: `@ExceptionHandler(DataIntegrityViolationException.class) → 409 "That already exists"` (log at debug).
  - In the bulk loop, catch `DataIntegrityViolationException` into `already`.
- Effort: M ; Regression risk: Low
- Test: a concurrent-create test with two threads → one 200, one 409; a rename test with names that differ only in case.

#### WEB-8: Server attribute definition input is not validated, so bad input gives 500s
- Category: Bug
- Severity: Low | Confidence: Confirmed
- Location:
  - web/ServerAttributeController.java:68-70, 82-84 (no `@Valid`)
  - web/dto/ServerAttributeRequest.java:19-26 (no constraints)
  - service/ServerAttributeService.java:111, 155
  - V10__create_server_attribute.sql:17-19
- Problem:
  - `type` null with `multiValued:true` → NPE at `type.allowsMultipleValues()` → 500.
  - `type` null with `multiValued` false → `type VARCHAR(16) NOT NULL` violation → 500.
  - `name` > 120, `description` > 500 or option values > 200 → DB truncation error → 500.
- Root cause: missing Bean Validation and service checks.
- Reproduce / conditions: admin sends `POST /api/v1/admin/server-attributes {"ldapAttribute":"foo","multiValued":true}`.
- Impact: 500 and ERROR log instead of 400.
- Evidence: `ServerAttributeService.java:111`: `boolean several = multiValued && type.allowsMultipleValues();`
- Remediation: `@NotNull ServerAttributeType type, @Size(max=120) String name, @Size(max=500) String description, @Size(max=100) List<@Size(max=200) String> options, @Size(max=120) String ldapAttribute`, and `@Valid` on both endpoints. Alternatively throw IAE in the service when `type == null`.
- Effort: S ; Regression risk: Low
- Test: ServerAttributeApiTest cases for a null type and over-long name/description → 400.

#### WEB-9: Bulk contact add reports a missing user as every server "not found"
- Category: Bug
- Severity: Low | Confidence: Confirmed
- Location: inventory/BulkContactController.java:73-95; service/ServerContactService.java:62-64
- Problem: `contacts.addUser` throws `ResourceNotFoundException.user(userId)` when the *user* does not exist. The loop catches it as a server-level not-found, so the response is `added:0, notFound:[all server ids]`, with status 200. The cause is hidden, and up to 500 servers are checked for nothing.
- Root cause: the user's existence is not checked before the loop, and the catch block assumes not-found means the server.
- Reproduce / conditions: `POST` the bulk-contact endpoint with `{"userId": 999999, "serverIds":[1,2,3]}` → `notFound:[1,2,3]`.
- Impact: misleading result in the UI or API.
- Evidence: `BulkContactController.java:91-92`: `} catch (ResourceNotFoundException e) { notFound.add(id); }`; `ServerContactService.java:64`: `userRepository.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));`
- Remediation: before the loop, `if (byUser && !users.existsById(request.userId())) throw ResourceNotFoundException.user(request.userId());` (404).
- Effort: S ; Regression risk: Low
- Test: bulk add with an unknown userId → 404.

#### WEB-10: Page numbers are unbounded on the inventory API and audit event search (500 on overflow, deep OFFSET scans)
- Category: Bug / Performance
- Severity: Low | Confidence: Confirmed (spring-data-jpa 4.1.1 `PageableUtils` checked)
- Location:
  - inventory/InventoryApiController.java:61, 94, 114, 137
  - audit/AuditStore.java:90
- Problem: `page` is only floored at 0. `page*size` > `Integer.MAX_VALUE` → `InvalidDataAccessApiUsageException("Page offset exceeds Integer.MAX_VALUE")` → 500 (see WEB-1). Large valid offsets scan to the end of the table, including the unbounded audit table. PageLimits.DEEPEST_ROW (10,000) is applied in NotificationController and AuditController history but not here.
- Root cause: PageLimits is not used on these endpoints.
- Reproduce / conditions: `GET /api/v1/certificates?page=2147483647&size=500` (token or session) → 500.
- Impact: 500 and ERROR log; avoidable heavy scans.
- Evidence:
  - `InventoryApiController.java:94`: `PageRequest.of(Math.max(page, 0), pageSize(size), Sort.by("id"))`
  - `AuditStore.java:90`: `PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, 200), Sort.by(Sort.Direction.DESC, "seq"))`
- Remediation: route both through PageLimits (reject `(long) page * size > DEEPEST_ROW` with IAE → 400), or offer keyset (`afterId`) paging for deep reads.
- Effort: S ; Regression risk: Low (document the limit in the OpenAPI)
- Test: extend DeepPagesTest to these endpoints.

#### WEB-11: Audit export is a state-changing GET, against the project's own "POST because it is audited" rule
- Category: Security (CSRF-style trail pollution / load)
- Severity: Low | Confidence: High
- Location: audit/AuditAdminController.java:154-177
- Problem: `GET /api/v1/admin/audit/export` writes an `audit.exported` record and streams up to MAX_EXPORT rows. GET is not CSRF-protected. Session cookies are `same-site: lax` (application.yml:149), which still sends them on top-level cross-site navigations, and X.509 client certificates go cross-site regardless. A third-party page can make an admin's or auditor's browser run exports. That writes trail entries under their name with attacker-chosen filters, and runs heavy queries.
- Root cause: an audited action is exposed as GET. README.md:3331 says the certificate export is "a POST because it is audited".
- Reproduce / conditions: a signed-in admin or auditor visits a page holding a link/redirect to `/api/v1/admin/audit/export?format=ndjson&...`.
- Impact: misleading audit records and avoidable load. No data reaches the attacker (the download goes to the victim).
- Evidence: `AuditAdminController.java:159`: `@GetMapping("/api/v1/admin/audit/export")`; `:173`: `audit.record(AuditRecord.of(AuditRecord.Category.AUDIT, "audit.exported")`
- Remediation: change to `@PostMapping` (CSRF-protected), update the UI to submit a form, add it to `ReadOnlyRoleFilter.READS_BY_POST` (AUDIT_PATHS are already excluded from licensing), and update the OpenAPI.
- Effort: S ; Regression risk: Medium (UI link and SIEM scripts may use GET)
- Test: GET → 405; POST without CSRF → 403; POST with CSRF → 200 plus one `audit.exported`.

#### WEB-12: Implementation and OpenAPI contract disagree; the rename response reports zero counts
- Category: Bug
- Severity: Low | Confidence: Confirmed
- Location:
  - src/main/resources/openapi/cert-alert-v1.yaml:450-474 and the following project server/admin operations (6 operations)
  - yaml 351-362 (probe)
  - yaml 1396-1406 (retire attribute)
  - web/ProjectController.java:65-67 and 76-113
  - web/dto/ProjectRow.java:36-37
  - web/ServerAttributeController.java:98-105
- Problem:
  - The add/remove project member/server/admin operations are documented as `"200": Json` but return 204 with no body (`@ResponseStatus(HttpStatus.NO_CONTENT)`).
  - `DELETE /api/v1/admin/server-attributes/{id}` is documented as "Retire an attribute, and every value of it". The code keeps the values ("The values stay in the directory").
  - `/api/v1/servers/{id}/probe` leaves out the `port` parameter that the controller accepts (`@RequestParam(required = false) Integer port`) and its 403/409 responses.
  - `PUT /api/v1/projects/{id}` returns `ProjectRow.of(project)` = `from(project, 0, 0, 0)`, so clients see 0 members, admins and servers after a rename.
- Root cause: contract not kept in step with the code; OpenApiDocumentTest checks only that operations and scopes exist.
- Reproduce / conditions: a generated client calling these operations.
- Impact: generated clients may fail on a 204 with no body; the retire semantics are misdocumented; UI/API consumers get wrong counts.
- Evidence: yaml:462 `"200": { $ref: "#/components/responses/Json" }`; yaml:1399 `summary: Retire an attribute, and every value of it`; ProjectRow.java:37 `return from(project, 0, 0, 0);`
- Remediation: change those six responses to `"204": { description: Done }`, correct the retire summary, add `port` and the 403/409 responses to the probe operation, and have rename return real counts (reuse the list query's counting).
- Effort: S ; Regression risk: Low
- Test: extend OpenApiDocumentTest to compare documented success codes with `@ResponseStatus`; a rename test asserting the counts.

#### WEB-13: Adding or removing a project member, admin or server loads the whole collection
- Category: Performance
- Severity: Low | Confidence: High
- Location: domain/Project.java:60-87, 105-135; service/ProjectService.java:137-149, 160, 180-194
- Problem: `project.add(user)` / `add(server)` work on LAZY `@ManyToMany` sets, so Hibernate loads every member/server entity of the project to add or remove one row. Bulk UI operations repeat this per call.
- Root cause: entity-collection manipulation for join-table rows.
- Reproduce / conditions: a project with thousands of servers or members.
- Impact: O(n) load per add or remove.
- Evidence: `Project.java:72`: `@ManyToMany(fetch = FetchType.LAZY, cascade = {CascadeType.PERSIST, CascadeType.MERGE})`; `ProjectService.java:140`: `if (project.add(user)) {`
- Remediation: use repository-level native inserts/deletes, e.g. `@Modifying @Query(value="insert into project_user(project_id,user_id) values (:p,:u) on conflict do nothing", nativeQuery=true) int addMember(...)`, and decide whether to audit from the affected-row count.
- Effort: M ; Regression risk: Medium
- Test: Hibernate statistics test asserting a constant query count for an add to a large project.

#### WEB-14 (Informational): Small inaccuracies in the authorization UI
- Category: Bug
- Severity: Informational | Confidence: Confirmed
- Location: api/ApiTokenAdminController.java:56-57; api/ApiTokens.java:255-256; web/UserAddressController.java:132-141
- Problem:
  - The token list shows `active` for tokens that authentication refuses: past `cert-alert.api.max-lifetime` since creation, or whose creator lost the role. The row state only uses `isExpired(now)`, and also uses `Instant.now()` instead of the injected clock.
  - `UserAddressController.mayEdit` returns true for auditors when contact editors = AUTHENTICATED, so auditors see edit controls whose submits ReadOnlyRoleFilter then refuses. ServerAccessPolicy checks the auditor first.
- Evidence: `ApiTokenAdminController.java:57`: `String state = token.isRevoked() ? "revoked" : token.isExpired(now) ? "expired" : "active";` vs `ApiTokens.java:256`: `if (token.isExpired(now) || (max != null && !now.isBefore(token.getCreatedAt().plus(max)))) {`
- Remediation: compute the state with the same predicate ApiTokens uses (expose `ApiTokens.stateOf(token, now)`), and check `SignedInDirectoryUser.isReadOnly` first in `mayEdit`.
- Effort: S ; Regression risk: Low
- Test: list a token older than max-lifetime → state "expired".

### Checked and found sound

**Condensed endpoint inventory**
- **Admin or auditor reads; admin writes:**
  - `/admin`, `/admin/integrations`, `/admin/email-templates`, `/api/v1/audit/summary`, `/admin/audit/**`, `/admin/license/**`: GET for admin/auditor; other methods ADMIN.
  - `/api/v1/admin/**` (server-attributes, PQC policy, webhooks, API tokens, scheduled reports, email templates, audit events/export/verify/delivery/tokens): GET plus verify/preview POST for admin/auditor; the rest ADMIN.
  - `/api/v1/jobs/**`: admin/auditor.
- **ADMIN only:**
  - POST `/api/v1/sync/**`, `/changelog/**`, `/revocation/check`, `/notifications/digest`
  - PUT `/notifications/settings`, POST/DELETE `/notifications/allowed-dns`
  - PUT `/servers/*/attributes/**`
  - POST/DELETE `/projects/*/admins/**`
- **Contact editors:** POST/PUT/DELETE projects (plus the ProjectService/ServerAccessPolicy checks) and user addresses.
- **Any signed-in user plus a per-server policy check:** server contacts POST/DELETE, `/servers/{id}/probe`, `/pqc-test`, bulk contacts.
- **Any signed-in user, read-only:** DataTables POSTs, inventory GETs, PQC reads, certificate export (POST, audited), saved views (owner-scoped), notifications (self-scoped).
- **Public:** OpenAPI document, consent, health/info.
- **API tokens:** separate stateless chain; only `ApiEndpoints.RULES` method+path pairs with the required scope are allowed; anything else `denyAll`.
- **State-changing GETs found:** only the audit export (WEB-11).

**Authorization**
- ServerAccessPolicy: auditor refused first; project admins limited to servers of projects they administer (`existsAdminOfServer`); POC by identifiers.
- No IDOR found:
  - Contact removal is scoped by server (`findByIdAndServerId`).
  - Saved-view delete is filtered by owner → 404.
  - Scheduled reports, webhooks and API-token admin reject token principals and check roles.
  - Project admins cannot add servers or admins (ADMIN rule).
- ReadOnlyRoleFilter whitelist matches README 1410-1421. Auditors cannot change state except the documented read-by-POST endpoints.

**API tokens**
- Secret is `cat_` + 32 random bytes; only the SHA-256 is stored (unique 64 chars); lookup is by hash, so no secret comparison is needed.
- Revoked, expired and max-lifetime checks run on every request; the creator's standing is re-checked live; effective scopes are narrowed.
- No raw token is logged.
- ApiRateLimiter: per-token-id buckets in a ConcurrentHashMap, each synchronized; bounded by the number of tokens; keyed by token, not address, so proxies do not matter.
- The unknown-token and sign-in sets are capped at 10k. Scope-to-role mapping does not escalate (ADMIN only from ADMIN-requiring scopes; unlisted routes `denyAll`).

**Input handling**
- DataTables: `length < 1` and `-1` refused, length capped at `max-page-size` 500, unknown column names made unsearchable and unorderable, no property-path injection (paths come from server-side maps). WEB-2 covers the remaining gaps.
- Export sort whitelist (CertificateInventory.sort) and keyset chunked export.
- Mass assignment: all request DTOs are records mapped field by field to service calls; no entity binding. `ProjectRequest`, `AddContactRequest`, `AddAliasRequest` and `NotificationSettingsRequest` are validated.

**LDAP and errors**
- LDAP writes use DNs from the DB and validated attribute names; no filter or DN built from request strings in ServerContactService, ServerAttributeService or UserEmailAliasService. Values are length- and choice-validated. Attribute names are covered by WEB-5.
- GlobalExceptionHandler: no stack traces or internal messages in responses; IAE messages are app-authored; the committed-response path is handled correctly.

**Licensing**
- LicenseInterceptor exclusions (login, consent, error, license screen, OpenAPI, actuator, audit paths) are appropriate; `@RequiresFeature` lookup is correct.

**Performance**
- PQC DataTables fetch owners (no N+1); ServerContact repository uses an EntityGraph.
- `open-in-view: false` with no lazy access in DTO mapping (attribute options are EAGER).
- MetricsService is cached for one minute; run history and webhook delivery limits are clamped.
- Consent rate-limiting by address is documented for proxies (README 983).

### Test coverage gaps
- No test sends HEAD to role-restricted GET endpoints (WEB-4).
- No malformed-JSON or path-type-mismatch tests, and none asserting `ResponseStatusException` detail (WEB-1).
- DataTablesRequestsTest has no cases for duplicate or excess columns, out-of-range order index, invalid `dir`, or a huge `expiringWithinDays` (WEB-2).
- LicenseModesTest ReadOnly covers only `/api/v1/certificates/export`; nothing for PQC exports or template preview in read-only mode (WEB-3).
- No concurrency tests for unique-name or contact creation, and no case-variant project-name test (WEB-7).
- ServerAttributeApiTest has no null-type, over-length, or reserved-attribute-name cases (WEB-5, WEB-8).
- No bulk-contact test with an unknown user (WEB-9).
- DeepPagesTest does not cover InventoryApiController or the audit events search (WEB-10).
- OpenApiDocumentTest does not compare documented status codes or parameters with the implementation (WEB-12).

### Not reviewed / needs runtime validation
- Actual DB cost and failure threshold of the duplicated-column DataTables request (WEB-2), and PostgreSQL behaviour for an out-of-range `expiringWithinDays` timestamp: needs a running PostgreSQL.
- Whether HEAD responses on the sync endpoints carry a meaningful Content-Length (WEB-4).
- Whether production directory ACLs grant `userCertificate` writes the way the reference bootstrap does (WEB-5).
- security/ beyond SecurityConfig, ServerAccessPolicy and ReadOnlyRoleFilter (authentication providers, CSRF config details, ConsentFilter) is another reviewer's slice.
- Thymeleaf templates and front-end JS were only consulted for callers (admin.js); controllers outside the listed files were not reviewed.
- Gradle was not run, per the brief.

