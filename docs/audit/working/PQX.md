## PQX slice report: post-quantum module, exports and scheduled reports, certificate inventory, demo mode

This was a read-only audit. Nothing under the repository was changed and Gradle was not run. Throwaway checks are in <scratch>/PQX/:
- Check.java, Check2.java, Check3.java: UnboundID listener behaviour.
- harness/com/winllc/certalert/pqc/ClassifyCheck.java: the real PqcClassifier, PqcStandards, PqcPolicy and AlgorithmIds compiled with javac against the Gradle-cache jars (BC 1.86, SnakeYAML 2.6) and the bundled pqc/standards.yml.

### Files reviewed
All paths are under src/main/java/com/winllc/certalert/ unless noted.
- **pqc/**: AlgorithmIds, PqcBackfill, PqcClassificationPages, PqcClassificationService, PqcClassifier, PqcConfiguration, PqcExport, PqcPolicy, PqcPolicyService, PqcPolicySetting, PqcPolicySettingRepository, PqcProperties, PqcReportRepository, PqcReportService, PqcSnapshot, PqcSnapshotRepository, PqcStandards.
- **pqc/web/**: PqcAdminController, PqcApiController, PqcDataTablesController, PqcExportController, PqcPageController, PqcViews.
- **src/main/resources/pqc/standards.yml**: every OID and TLS codepoint row.
- **export/**: CertificateExport, CertificateExportController, CsvTableWriter, ExportProperties, PdfReportWriter (all 819 lines), ScheduledReport, ScheduledReportController, ScheduledReportRepository, ScheduledReports, TableWriter, XlsxTableWriter.
- **inventory/**: BulkContactController, CertificateFilter, CertificateFilters, CertificateInventory, CertificateInventoryRow, CertificateSpecifications, InventoryApiController, SavedView, SavedViewController, SavedViewRepository.
- **demo/**: DemoAccountSeed, DemoAccounts, DemoCertificates, DemoDirectoryData, DemoDirectoryLoader, DemoDirectoryServer, DemoMode, DemoPqcEndpointTests, DemoProject, DemoProperties, DemoSecurityConfig.
- **Config**: src/main/resources/application-demo.yml and application.yml (management, jpa and pqc sections).
- **Migrations**: db/migration/V27__create_saved_view_and_scheduled_report.sql and V40__post_quantum_compliance.sql.
- **Templates**: templates/fragments/pqc.html, server-detail.html and project-detail.html (where they call PQC).
- **README.md**: "Post-quantum compliance" (about lines 3044-3240), "Demo mode" (about lines 1459-1640), and the exports, saved views and scheduled reports section.
- **Supporting code read**: domain/CachedCertificate.java (classifyPostQuantum and truncate), domain/EmailAddresses.java, service/RevocationPageProcessor.java (write path), cluster/JobRuns.java (AlreadyRunningException), docker-compose.demo.yml.
- **Tests read**: demo/DemoModeTest, DemoDirectoryDataTest; export/InventoryExportTest, PdfReportWriterTest, ScheduledReportTest, TableWriterTest; inventory/ExpirySummaryTest, InventoryPointOfContactTest, InventoryWalkTest; pqc/PqcClassifierTest, PqcStandardsTest, PqcModuleTest.

### Findings

#### PQX-1: The demo's embedded LDAP server listens on every interface and accepts unauthenticated writes
- **Category**: Security
- **Severity | Confidence**: Medium | Confirmed
- **Location**: demo/DemoDirectoryServer.java:53-60
- **Problem**: The demo directory listens on all network interfaces. It permits ADD, MODIFY, DELETE and MODIFY_DN, and requires authentication for none of them. Anyone who can reach the port (default 18390, per application-demo.yml:38-40) can change the directory the demo signs people in against. That breaks the README promise "Nothing changes, whoever you are" (README.md about line 1557): group memberships, entries and certificates can all be rewritten, for example by adding an account to the admin group.
- **Root cause**: `InMemoryListenerConfig.createLDAPConfig(name, port)` uses a null listen address, which means all interfaces. `InMemoryDirectoryServerConfig` allows every operation type by default.
- **Reproduce/conditions**: `./gradlew bootRun --args='--spring.profiles.active=demo'` on a host with a LAN or public interface. With docker-compose.demo.yml, any container on the `demo` network can also reach it, because `expose` is not needed between containers.
  - Check.java printed `listenAddress=null`, `allowed=[ABANDON, ADD, BIND, COMPARE, DELETE, EXTENDED, MODIFY, MODIFY_DN, SEARCH, UNBIND]` and `authRequired=[]`.
  - Check3.java, configured exactly like DemoDirectoryServer, modified `uid=demo.admin` over an anonymous remote connection. Output: `anonymous remote modify via 127.0.0.1 ok: owned`.
- **Execution path**: DemoDirectoryServer constructor builds the config, calls `startListening()` (all interfaces), and then DemoDirectoryLoader seeds it with `server.add`.
- **Impact**: A visitor's changes persist for the life of the process. Directory attributes the app renders become attacker-controlled. On a demo run on a shared network, outsiders can change who is an administrator.
- **Evidence**:
  ```java
  53  InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(baseDn);
  ...
  58  config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("demo", port));
  ...
  60  this.server.startListening();
  ```
- **Remediation**: Use `InMemoryListenerConfig.createLDAPConfig("demo", InetAddress.getLoopbackAddress(), port, null)` and `config.setAllowedOperationTypes(BIND, SEARCH, COMPARE, ABANDON, UNBIND, EXTENDED)`.
  - Verified in Check2.java: the loader's in-process `server.add(...)` still succeeds (`internal add ok`), and a remote add is refused with `53 (unwilling to perform)`.
- **Effort**: S. Regression risk: low. Any demo feature that relied on remote LDAP writes would break, and none was found.
- **Test**: In DemoModeTest, open an LDAP connection to the demo port, attempt a modify, and assert result code 53.

#### PQX-2: The demo's read-only rule does not apply to /actuator/** for the published admin account, so POST /actuator/loggers works
- **Category**: Security
- **Severity | Confidence**: Medium | High (not exercised at runtime)
- **Location**: demo/DemoSecurityConfig.java:157-158, compared with the method check at 200-202 and 318-322; application.yml:184-185
- **Problem**: The `/actuator/**` matcher has no HTTP method and comes before the catch-all `anyRequest()` read-only rule. Any method by ROLE_ADMIN is therefore authorised.
  - application.yml exposes `loggers`, which accepts POST.
  - The demo administrator's credentials are printed on the sign-in page by design.
  - So any visitor can sign in as admin, take the CSRF token from any page, and `POST /actuator/loggers/ROOT {"configuredLevel":"TRACE"}`. They can also set OFF on a logger.
  - The README says every method other than GET, HEAD and OPTIONS is refused (README.md about lines 1559-1562) and lists three exemptions. The code has more: actuator with any method, the PQC export POSTs, the email-template preview, and `POST /admin/license` while the demo is unlicensed.
- **Root cause**: The admin-reads matcher is path-only (`"/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**"`). It was meant for reads, but it matches every method.
- **Reproduce/conditions**: Demo profile with the actuator on the application port (the default; no `management.server.port` in application-demo.yml):
  1. Sign in as the demo admin.
  2. `POST /actuator/loggers/ROOT` with `X-XSRF-TOKEN` or `_csrf` and body `{"configuredLevel":"TRACE"}`.
  3. Expect 204, and the log level changes.
  - Not run: this would need the app running.
- **Execution path**: DemoSecurityConfig filter chain, then the `/actuator/**` rule, `hasRole("ADMIN")`, which grants. The LoggersEndpoint write operation runs.
- **Impact**: Log flooding (disk or CPU denial of service at TRACE), or silencing loggers on a public demo. It also breaks the documented read-only guarantee. `/api/v1/jobs/**` and `/admin` currently have only GET handlers, so today they are latent rather than exploitable.
- **Evidence**:
  ```java
  157  .requestMatchers("/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**")
  158  .hasRole("ADMIN")
  ...
  200  .anyRequest()
  201  .access((authentication, context) -> new AuthorizationDecision(
  202          signedIn(authentication.get()) && isRead(context.getRequest()))))
  ```
  application.yml:185: `include: health,info,metrics,loggers,prometheus`. DemoModeTest has no actuator case (grep for "actuator" returns nothing).
- **Remediation**: Use `.requestMatchers(HttpMethod.GET, ...)` (and HEAD) for that rule, so writes fall through to the read-only rule. Optionally drop `loggers` from exposure in application-demo.yml. Update the README exemption list to match the code.
- **Effort**: S. Regression risk: low.
- **Test**: Add `POST /actuator/loggers/ROOT` as admin to `everyUnsafeMethodIsRefusedEvenForTheAdministrator` (DemoModeTest about lines 295-325) and expect 403.

#### PQX-3: The classifier calls a certificate "quantum-safe" without checking that the policy accepts its signature
- **Category**: Bug (compliance correctness)
- **Severity | Confidence**: Medium | Confirmed (reproduced)
- **Location**: pqc/PqcClassifier.java:102-117
- **Problem**: The README defines Quantum-safe as "ML-DSA, SLH-DSA or ML-KEM, signed post-quantum, in a parameter set the policy accepts" (README.md:3066). The signature-approval check, however, applies only when the signature is pure PQ *and* the key is not a key-establishment key. As a result, under `cnsa-2.0-web` (which approves only ML-DSA-87 and ML-KEM-1024), each of these is `QUANTUM_SAFE`:
  - (a) an ML-KEM-1024 key signed with ML-DSA-44, ML-DSA-65 or SLH-DSA-SHA2-128s
  - (b) an ML-DSA-87 key under a composite signature whose PQ half is unapproved, such as ML-DSA-44 + RSA-2048-PSS, 1.3.6.1.5.5.7.6.37
  - (c) an ML-DSA-87 key under an unrecognised signature OID

  The same framework rates an ML-DSA-87 key signed with ML-DSA-65 as HYBRID, so the outcomes are inconsistent.
- **Root cause**: The condition `signature.kind() == AlgorithmIds.Kind.PQ && ... && !key.keyEstablishment()` misses:
  - `Kind.COMPOSITE` signatures (their `pqName` half is never checked);
  - `Kind.UNKNOWN` signatures (these fall through to the quantum-safe branch);
  - and it exempts KEM keys entirely.
- **Reproduce/conditions**: Run `java -cp <scratch>/PQX/classes:src/main/resources:<bc+snakeyaml jars> com.winllc.certalert.pqc.ClassifyCheck`. Output:
  ```
  ML-KEM-1024 key, ML-DSA-44 sig -> QUANTUM_SAFE | ... NSA CNSA 2.0: web browsers, servers and cloud services accepts it.
  ML-KEM-1024 key, SLH-DSA-SHA2-128s sig -> QUANTUM_SAFE | ...
  ML-DSA-87 key, ML-DSA-65 sig -> HYBRID | ML-DSA-87 is post-quantum, but ... accepts only ML-DSA-87 and ML-KEM-1024 ...
  ML-DSA-87 key, composite ML-DSA-44+RSA2048 sig -> QUANTUM_SAFE | ...
  ML-DSA-87 key, unknown sig 1.2.3.4 -> QUANTUM_SAFE | ...; its signature (Unknown) is not one this recognises. ... accepts it.
  ```
- **Execution path**: The sweep, backfill or reclassify walk calls PqcClassificationService.classify, then PqcClassifier.classify, then CachedCertificate.classifyPostQuantum. The result reaches every PQC report, export, snapshot and the CNSA milestone counts.
- **Impact**: Compliance reports overstate readiness. Certificates that do not meet CNSA 2.0 never appear in the "need migration" lists or milestone counts.
- **Evidence**:
  ```java
  102  } else if (!framework.approves(key.pqName())
  103          || (signature.kind() == AlgorithmIds.Kind.PQ && signature.pqName() != null
  104                  && !framework.approves(signature.pqName()) && !key.keyEstablishment())) {
  105      category = PqcStandards.Applies.PQ_UNAPPROVED;
  ...
  107  } else {
  108      String signed = signature.kind() == AlgorithmIds.Kind.UNKNOWN
  109              ? "; its signature (%s) is not one this recognises".formatted(signature.label())
  ...
  114              PqcReadiness.QUANTUM_SAFE, key.label(), signatureLabel,
  ```
  The only KEM test is PqcClassifierTest:142, ML-KEM-1024 signed by ML-DSA-87, which is the approved case.
- **Remediation**:
  - Check the signature's PQ component for both PQ and COMPOSITE signatures, using `signature.pqName()`, whatever the key type.
  - Treat an UNKNOWN signature as UNKNOWN or HYBRID, not QUANTUM_SAFE.
  - If the KEM exemption is deliberate, document it in the README table and the classifier Javadoc.
  - A policy-key bump is not needed: changing the logic changes nothing in the key, so add a revision bump to force reclassification.
- **Effort**: S. Regression risk: medium, because counts on existing deployments shift. Add a standards `revision` bump so the walk reclassifies.
- **Test**: Parameterised PqcClassifierTest cases for KEM plus unapproved ML-DSA, approved key plus composite with unapproved half, and approved key plus unknown signature, under cnsa-2.0-web.

#### PQX-4: Lost updates on cached_certificate between the PQC walk and other writers (no @Version, full-row UPDATEs)
- **Category**: Concurrency
- **Severity | Confidence**: Low-Medium | Potential
- **Location**: pqc/PqcClassificationPages.java:33-45; domain/CachedCertificate.java:596-622 (also about line 249); service/RevocationPageProcessor.java:142-164; DirectoryPersistenceService.java:461 (sync-time classify)
- **Problem**: CachedCertificate has neither `@Version` nor `@DynamicUpdate`. A grep for `@Version` in domain finds only ChangelogCursor:71 and DirectoryEntry:67, and the build has no Hibernate bytecode enhancement. Hibernate therefore writes every column on flush.
  - The PQC walk reads a page of up to `pageSize` certificates and updates the pqc_* columns.
  - The revocation page processor separately re-reads the same rows and updates the revocation columns.
  - Under PostgreSQL READ COMMITTED, whichever commits second writes back the other's stale columns.
- **Root cause**: Read-modify-write of whole entities by independent short transactions, with no optimistic lock and no column-scoped UPDATE.
- **Reproduce/conditions**: A refresh-triggered or admin-triggered PQC walk overlapping a revocation run over the same certificates. Not reproduced, so this is Potential.
- **Execution path**:
  - Walk: `classifyPage` calls `findClassifiedOtherwise`, then `classifyPostQuantum` (sets fields), then commit (full-row UPDATE).
  - Concurrently: RevocationPageProcessor.write reads `ownedBy(...)`, calls `recordRevocation(...)`, then commits (full-row UPDATE).
- **Impact**:
  - If the PQC write wins, the revocation status written seconds earlier reverts. A REVOKED certificate shows as not revoked until the next run, and the next run announces it again because `before != REVOKED`.
  - If revocation wins, the PQC classification reverts. This self-heals on the next walk because pqc_policy also reverts.
  - Sync-time updates have the same exposure.
- **Evidence**:
  ```java
  // PqcClassificationPages.java
  33  @Transactional
  34  public Page classifyPage(PqcPolicy policy, LocalDate today, String key, long afterId, int size, Instant now) {
  35      List<CachedCertificate> stale = certificates.findClassifiedOtherwise(key, afterId, PageRequest.of(0, size));
  ```
  ```java
  // RevocationPageProcessor.java
  158  answer.certificate.recordRevocation(
  ```
- **Remediation**: Make the PQC walk write only its own columns: a JPQL or native `update CachedCertificate set pqcReadiness=..., ... where id=:id`, or `@DynamicUpdate` on CachedCertificate. Alternatively add `@Version` and retry on `OptimisticLockException`, checking that sync batching tolerates it.
- **Effort**: M. Regression risk: medium (`@Version` interacts with sync batch writes).
- **Test**: An integration test with two transactions interleaved via latches (revocation write and PQC classify of the same id), asserting that both columns persist.

#### PQX-5: The PQC entity listings load every server, person, project and organisation profile into memory, unpaged
- **Category**: Performance / memory
- **Severity | Confidence**: Medium | High
- **Location**: pqc/PqcReportService.java:476-500; pqc/web/PqcApiController.java:66-68; pqc/PqcExport.java:178 and 301-303
- **Problem**: `allEntities(type)` uses `PageRequest.of(0, Integer.MAX_VALUE)` for server and person profiles. The project and organisation combinations are also unpaged. Everything is built into a `List<EntityRow>` and sorted in memory. Callers:
  - `GET /api/v1/pqc/entities` returns the whole list as one JSON array, with no paging parameters.
  - The entity export (CSV or XLSX) and every PDF report (`entities(pdf)`) call `allEntities()` for every kind.
  - These run outside `ExportProperties.maxRows`.
- **Root cause**: Grouped aggregation queries returned as a list, with no keyset walk or limit.
- **Reproduce/conditions**: An inventory with tens of thousands of people or servers. Each call materialises one row per entity, several times for concurrent callers. The JSON response is fully buffered by Jackson.
- **Execution path**: PqcApiController.entities, then PqcReportService.allEntities, then certificates.serverProfiles(all) and userProfiles(all), plus the combine() maps.
- **Impact**: Heap pressure and long requests. Any user allowed to read the PQC API can trigger it repeatedly (the API-token rate limiter is per-token; sessions are unlimited).
- **Evidence**:
  ```java
  476  public List<EntityRow> allEntities(String type) {
  477      List<EntityRow> rows = new ArrayList<>();
  478      PageRequest all = PageRequest.of(0, Integer.MAX_VALUE);
  479      if (wanted(type, "server")) {
  480          certificates.serverProfiles(all).forEach(p -> rows.add(row("server", p, ...
  ```
  ```java
  // PqcApiController.java
  67  public List<PqcReportService.EntityRow> entities(@RequestParam(required = false) String type) {
  68      return reports.allEntities(type == null || type.isBlank() ? null : type.trim().toLowerCase(Locale.ROOT));
  ```
- **Remediation**:
  - Page the API with `page`/`size` clamped to `ApiProperties.maxPageSize`, as InventoryApiController does.
  - Have the exports stream profiles with a `Stream`/keyset per kind and cap them with `maxRows`.
  - In the PDF, list only the top N entities per kind and point to the entity export for the rest.
- **Effort**: M. Regression risk: low-medium (API shape change; version or add paging params).
- **Test**: A unit test that `allEntities` is never called with an unbounded Pageable, and an API test asserting the page size cap.

#### PQX-6: No concurrency cap on heavy exports (200k-row PDF, XLSX or CSV per request)
- **Category**: Performance / availability
- **Severity | Confidence**: Low | Potential
- **Location**: export/CertificateExportController.java:58; pqc/web/PqcExportController.java:56, 94; export/ExportProperties.java (maxRows 200_000)
- **Problem**: Each export streams and is row-capped, which is good. However:
  - The number of simultaneous exports per user or overall is not limited.
  - The PQC PDF report adds all entities (PQX-5) on top of up to 200k certificate rows (thousands of pages), compressing each page.
  - A grep of export, pqc, inventory, web and config for `Semaphore` or `tryAcquire` finds only PqcEndpointTestService.
- **Root cause**: Limits exist per request, not per caller.
- **Reproduce/conditions**: Several parallel `POST /pqc/export/report` requests from one session on a large inventory. Not run.
- **Execution path**: The controller counts, calls `writeReport`, and walks forEachCertificate (500-row chunks), with a PdfReportWriter page each time.
- **Impact**: Request threads and database connections are held for minutes, and CPU is spent on deflate. Signed-in users can degrade the service.
- **Evidence**: `long limit = Math.min(matching, properties.getMaxRows());` (PqcExportController.java:94), with no surrounding admission control.
- **Remediation**: A small `Semaphore` or per-principal in-flight counter around export writers (as PqcEndpointTestService does at line 143), returning 429 when full. Optionally use a lower row cap for the PDF.
- **Effort**: S. Regression risk: low.
- **Test**: The controller returns 429 when the semaphore is exhausted.

#### PQX-7: CSV formula neutralisation can be bypassed in locales whose list separator is `;`
- **Category**: Security (CSV injection)
- **Severity | Confidence**: Low | Potential
- **Location**: export/CsvTableWriter.java:54; export/TableWriter.java:54-69
- **Problem**:
  - `neutralise()` inspects only the start of each cell.
  - A cell is quoted only if it contains `,`, `"`, CR or LF.
  - Excel in locales whose list separator is `;` (much of Europe) splits an unquoted field at `;` when the file is opened directly.
  - So a directory-controlled value such as a subject DN, CN or display name of `x;=HYPERLINK("http://evil","click")` produces a new cell beginning with `=`. OWASP's CSV-injection guidance names this separator case explicitly.
- **Root cause**: Neutralisation and quoting assume `,` is the only separator.
- **Reproduce/conditions**: A certificate or person attribute containing `;=...`, exported as CSV and opened by double-click in Excel with a `;` list separator. The Excel behaviour was not verified here.
- **Execution path**: CertificateExport or PqcExport, then CsvTableWriter.format, then TableWriter.neutralise. The cell is not quoted.
- **Impact**: A formula or link runs in the analyst's spreadsheet.
- **Evidence**:
  ```java
  54  if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
  55      return "\"" + value.replace("\"", "\"\"") + "\"";
  ```
- **Remediation**: Also quote values containing `;` (and `\t`). Quoting is harmless for `,`-locale readers.
- **Effort**: S. Regression risk: very low.
- **Test**: TableWriterTest case: `format(new Text("a;=1+1"))` returns `"a;=1+1"` quoted.

#### PQX-8: Each project page aggregates every project, and each server page computes the server section twice
- **Category**: Performance
- **Severity | Confidence**: Low | High
- **Location**: pqc/PqcReportService.java:591-595 and 568-576; pqc/web/PqcViews.java:33-34, 41-42; templates/fragments/pqc.html:130, 149, 226; server-detail.html:52, 110
- **Problem**:
  - `project(projectId)` runs `projectServerProfiles()` and `projectMemberProfiles()`, grouped over all projects, combines them, and then filters to one id.
  - `server(serverId)` loads every certificate the server holds (`findForServer`) plus counts and tests. It is called by both the `serverReadiness` and `serverEndpointTest` fragments on the same page, with no request-scoped cache.
- **Root cause**: Fleet-wide grouped queries are reused for single-entity views, and the result is not memoised per request.
- **Reproduce/conditions**: Open /projects/{id} with many projects, or /servers/{id}. Watch the SQL log.
- **Impact**: Page latency and database load grow with the whole fleet rather than with the entity.
- **Evidence**:
  ```java
  591  public Section project(Long projectId) {
  592      List<EntityRow> profile = combine(
  593  certificates.projectServerProfiles(), certificates.projectMemberProfiles(),
  594              p -> String.valueOf(p.getId()), p -> row("project", p, null, null))
  595              .stream().filter(row -> projectId.equals(row.id())).toList();
  ```
  fragments/pqc.html:130 `th:with="pqc=${@pqcViews.server(serverId)}"` and :149 `th:with="pqc=${@pqcViews.server(serverId)}, tests=..."`.
- **Remediation**: Add repository queries filtered by project id, and compute `server(serverId)` once in the controller model (or `@RequestScope` it).
- **Effort**: S-M. Regression risk: low.
- **Test**: A Hibernate statistics or query-count assertion on the project and server detail pages.

#### PQX-9: The endpoint-test outcome counts silently stop at 1000 servers
- **Category**: Bug
- **Severity | Confidence**: Low | High
- **Location**: pqc/PqcReportService.java:557-559
- **Problem**: The post-quantum report's `byOutcome` totals come from at most 1000 "latest per server" tests. A fleet with more tested servers gets undercounted totals, with no truncation note. The PDF and page present them as fleet totals.
- **Root cause**: The aggregate is computed by counting entities from a capped page instead of a grouped COUNT.
- **Reproduce/conditions**: More than 1000 servers with endpoint tests.
- **Impact**: The TLS readiness summary is understated or misleading.
- **Evidence**:
  ```java
  557  List<PqcEndpointTest> latest = tests.findLatestPerServer(PageRequest.of(0, 1000));
  558  latest.forEach(test -> byOutcome.merge(test.getOutcome().name(), 1L, Long::sum));
  ```
- **Remediation**: A `select outcome, count(*)` over latest-per-server in the repository. Keep the 20-row page for "recent" only.
- **Effort**: S. Regression risk: low.
- **Test**: Repository test with more than 1000 servers (or a lowered constant) asserting the exact counts.

#### PQX-10: A policy change during a running walk is refused, and the running walk keeps writing the old policy
- **Category**: Concurrency
- **Severity | Confidence**: Low | High
- **Location**: pqc/PqcClassificationService.java:98-120; pqc/web/PqcAdminController.java:76-77; pqc/PqcBackfill.java:66
- **Problem**:
  - `reclassifyStale()` captures `policy` and `key` once and then walks the whole cache. It does not check between pages whether the policy changed or whether the lock is still held (no `JobLocks.ensureHeld()`).
  - If an administrator changes the framework or dates mid-walk, `reclassify()` submits `step.exclusive(LOCK, ...)`, which throws AlreadyRunningException. The admin's change is saved, but the reclassification for it is refused.
  - The in-flight walk then keeps stamping rows with the old key, and the next hourly refresh has to redo them all.
  - If the ShedLock lease ever lapsed during a very long walk, a second replica could walk concurrently. The lock is renewed according to the cluster package, so this part is theoretical.
- **Root cause**: The walk holds a policy snapshot for its whole duration and has no early exit.
- **Reproduce/conditions**: A large cache (100k or more) and a policy change during the startup backfill or a refresh walk.
- **Impact**: Reports show the old policy's classification for up to an hour after a change, and the change's job run shows "already running".
- **Evidence**:
  ```java
  098  public Run reclassifyStale() {
  099      PqcPolicy policy = policies.current();
  100      LocalDate today = policies.today();
  101      String key = policy.key(today);
  ...
  106      while (true) {
  107          PqcClassificationPages.Page page = pages.classifyPage(policy, today, key, cursor, size, Instant.now(clock));
  ```
- **Remediation**: Before each page, re-read `policies.current().key(today)`. If it changed, restart from cursor 0 with the new policy, and call `locks.ensureHeld(LOCK)`. Alternatively, have the admin action set a "rerun requested" flag that the running walk honours.
- **Effort**: S. Regression risk: low.
- **Test**: A walk with a stubbed policy service whose key changes after page 1, asserting the restart.

#### PQX-11: Input length and range checks do not match the database, so valid-looking requests fail with 500 or reports fail every run
- **Category**: Reliability / validation
- **Severity | Confidence**: Low | High
- **Location**: inventory/CertificateFilters.java:39-46 and 71; inventory/SavedViewController.java:71-73; export/ScheduledReports.java:132-133 and 336-356; export/ScheduledReport.java:109; V27__create_saved_view_and_scheduled_report.sql:21, 32, 34; inventory/CertificateSpecifications.java:84-86 and 88-95; pqc/PqcStandards.java:408 compared with V40 (`framework VARCHAR(64)`) and CachedCertificate.java:603 (`truncate(policy, 80)`)
- **Problem**:
  - (a) `parse()` strips a leading `?` before enforcing MAX_LENGTH 2000. The callers store the unstripped, trimmed string, so a 2001-character `?...` passes validation and fails the `VARCHAR(2000)` insert.
  - (b) Up to 20 recipients are allowed, each of unbounded length (the regex has no length cap). They are joined into `VARCHAR(2000)`, so long addresses overflow and fail the insert.
  - (c) `expiresWithinDays` (any int) and `expiresFrom`/`expiresTo` (any ISO date) are unbounded. For example `expiresWithinDays=2000000000` or `expiresTo=+99999-01-01` produce timestamps PostgreSQL rejects ("timestamp out of range"). A saved view or scheduled report holding such a filter fails on every run.
  - (d) A custom standards file framework `id` has no length check. Ids over 64 characters fail the snapshot and settings inserts. The policy key is `id@12hex/n` and is truncated to 80 on write but compared untruncated in `findClassifiedOtherwise`, which would reclassify every certificate on every walk.
- **Root cause**: Validation limits are not derived from the column sizes, and numeric and date ranges are unchecked.
- **Reproduce/conditions**:
  - (a) Save a view with `query` set to `"?" + "a=..."` totalling 2001 characters.
  - (b) 20 addresses of about 110 characters each on an allowed domain.
  - (c) `GET /api/v1/certificates?expiresWithinDays=2000000000` on PostgreSQL.
  - (d) A custom `CERT_ALERT_PQC_STANDARDS_FILE` with a 70-character id.
- **Impact**: Generic 500s and repeated `report.failed` runs. In case (d), a perpetual reclassification walk. No security impact.
- **Evidence**:
  ```java
  // CertificateFilters.java
  42  if (text.startsWith("?")) {
  43      text = text.substring(1);
  45  if (text.length() > MAX_LENGTH) {
  ```
  ```java
  // SavedViewController.java
  71  String query = request.query() == null ? "" : request.query().trim();
  73  CertificateFilters.parse(query);
  ```
  ```java
  // CertificateSpecifications.java
  86  root.get("notAfter"), now, now.plus(filter.expiresWithinDays(), ChronoUnit.DAYS)));
  ```
  ```java
  // ScheduledReport.java
  109  this.recipients = String.join(",", recipients);
  ```
- **Remediation**:
  - Store the normalised (`?`-stripped) query.
  - Cap each address at 254 characters and the joined length at 2000.
  - Clamp `expiresWithinDays` to, say, 1..36500, and dates to years 1900-9999, inside `CertificateFilters.parse` and the `@ModelAttribute` binding.
  - In `PqcStandards.read`, reject ids longer than 64 characters or not matching `[a-z0-9.-]+`.
- **Effort**: S. Regression risk: low.
- **Test**: One unit test per limit (2001-character `?` query, long recipients, huge `expiresWithinDays`, 65-character framework id).

### Checked and found sound
- **PdfReportWriter**:
  - Literal strings escape `(`, `)` and `\`. Non-ASCII is mapped through WinAnsi with octal escapes; unmappable characters are replaced, not emitted raw.
  - Helvetica widths match the AFM metrics for the rows checked.
  - xref offsets come from a counting stream captured before each `n 0 obj`, with 20-byte entries (`%010d 00000 n \n`).
  - Pages are streamed and deflated one at a time, not held in memory. `wrap()` always advances.
- **XlsxTableWriter**: uses inline strings with XML escaping. It strips XML-1.0-invalid characters (`c == '\t' || '\n' || '\r' || (c >= 0x20 && c != 0xFFFE && c != 0xFFFF)`), clips cells at 32,767, uses the correct 25569 epoch for date serials, escapes `&` in header and footer, and writes streaming ZIP.
- **Formula neutralisation** (TableWriter.neutralise) covers leading `= + - @`, tab and CR, including after leading whitespace, in both CSV and XLSX (PQX-7 is the only gap).
- **Content-Disposition** filenames are constants in every export controller, so there is no header injection. Responses set `nosniff` and `no-store`, and the export audit record is written before streaming.
- **Export walk**: CertificateInventory.forEachCertificate uses keyset paging (CHUNK 500, nulls-last consistent with `default_null_ordering: last`), short read-only transactions and `entityManager.clear()`, so no full export sits in memory. Row caps hold: maxRows 200k and reportMaxRows 50k with BoundedStream at 15 MB.
- **Sorting** is whitelisted (CertificateInventory SORTABLE) and InventoryApiController clamps page size to ApiProperties.maxPageSize. CertificateSpecifications escapes LIKE wildcards (`\`, `%`, `_` with an escape character) and lowercases. There is no property-path injection: filter keys are a fixed allowlist (CertificateFilters line 29) and enums are parsed.
- **Saved views**: scoped to the owner for list and delete, capped at 100 per person, with a unique (owner, page, name) constraint. Stored filters are re-parsed as query strings, not deserialised objects. API tokens are refused.
- **Scheduled reports**:
  - The owner's standing is re-resolved from the directory on every run (`standing.of(dn, Duration.ZERO)`) and requires ROLE_ADMIN, so demoted or removed owners stop.
  - Recipients are lowercased, deduplicated, validated against the domain allowlist (`*.x` means subdomains only), limited to 1-20, and re-checked at send time.
  - Each run takes a per-report lock (`scheduled-report-<id>`) plus the scheduler lock, so it runs once across replicas.
  - `nextAfter` catches up after downtime and moves on after a failure. Admin or auditor only, never an API token.
- **BulkContactController**: capped at 500, with a per-server policy check and no API token.
- **Standards data**: all OIDs checked against NIST CSOR and RFC 9881, 9909, 9935 and 10073 numbering:
  - ML-DSA .3.17-.19; HashML-DSA .3.32-.34; SLH-DSA .3.20-.31; ML-KEM .4.1-.3; composites 1.3.6.1.5.5.7.6.37-.54.
  - TLS groups 0x11EB, 0x11EC, 0x11ED, 0x0200-0x0202 and X25519Kyber; signature schemes 0x0904-0x0906.
  - `PqcStandards.read` is strict (SafeConstructor, required fields, known sources), and PqcConfiguration fails startup on an unknown framework.
- **Snapshots** grow at about 6 rows per framework per day (primary key day, framework, readiness, deleted and re-inserted under the lock), so growth is bounded.
- **Backfill** runs once across replicas under the `pqc-classification` ShedLock on a virtual thread, skipping when nothing is stale.
- **PqcPolicyService**: its 60-second per-replica cache is documented. PqcDataTablesController bounds columns and sort.
- **Demo mode** is off by default and switched on only by the `demo` profile. application-demo.yml keeps its own H2 in-memory database, disables email and turns prune and cleanup off. The API-token chain is `DemoMode.Off`, so tokens cannot authenticate in demo, and the audit API chain is GET-only.
- **Demo default password** (DemoProperties) is exposed only via CurrentUserAdvice when demo is enabled and is never used by non-demo profiles. Its value is not repeated here. DemoCertificates uses one throwaway key pair, with Bouncy Castle at lowest provider priority.

### Test coverage gaps
- DemoModeTest does not cover any actuator path or `POST /actuator/loggers` (PQX-2), and has no LDAP write attempt against the demo listener (PQX-1).
- PqcClassifierTest lacks: KEM keys signed with unapproved PQ, composite signatures whose PQ half is unapproved, and PQ keys with an unknown signature under cnsa-2.0-web (PQX-3).
- There is no concurrency test for the PQC walk against revocation or sync writes on the same rows (PQX-4).
- There are no tests for: the `/api/v1/pqc/entities` size or paging (PQX-5); export admission limits (PQX-6); CSV values containing `;` (PQX-7); query counts on project and server PQC fragments (PQX-8); more than 1000 endpoint-test outcomes (PQX-9); a policy change mid-walk (PQX-10); or the boundary cases in PQX-11 (2001-character `?` query, long recipient list, out-of-range `expiresWithinDays` and dates on PostgreSQL, a 65-character framework id).

### Not reviewed / needs runtime validation
- PqcEndpointTestService, PqcEndpointEvaluator and PqcEndpointTest were not reviewed (another reviewer's slice).
- PQX-2 was not run against a live app. Behaviour may differ if `management.server.port` moves the actuator to a separate context.
- PQX-4 depends on actual interleaving under PostgreSQL READ COMMITTED. Not reproduced.
- PQX-7 depends on Excel's locale-specific CSV parsing. Not tested.
- PDF and XLSX output was reviewed in code only, not opened in Acrobat or Excel. PostgreSQL query plans for the grouped profile queries at 100k or more certificates were not measured.
