# Consolidated finding register (lead auditor)

Source of truth for docs/audit. Raw reviewer reports: {PQX,OPS,NOTIFY,SEC,WEB,OUT,AUD,DB,FE,SYNC}.md (this folder).
Runtime notes: RUNTIME.md; load results: load-results.txt; EXPLAIN: explain.txt.

Rules for writers: use only facts in these files. Keep the reviewer ID as the finding ID. Where the register
changes a severity or confidence, the register wins. Merged IDs appear only as "also reported as" in the
surviving finding. "Lead verification" is evidence gathered by the lead auditor and must be cited as such.

## Merges (duplicates removed)

| Surviving ID | Absorbs | Why |
|---|---|---|
| OPS-1 | AUD-2 | Same readiness-group regression (merge e050c9c) |
| SEC-4 | WEB-4 | Same HEAD bypass of GET-only rule on /api/v1/sync/{runs,prune/preview,certificate-cleanup/preview} |
| WEB-7 | DB-9 | Same case-insensitive-in-code / case-sensitive-in-DB uniqueness; WEB-7 adds 500-on-race and bulk loop |
| AUD-6 | WEB-6 | Same uncached audit summary aggregates; AUD-6 also covers search/count |
| DB-2 | PQX-4 | Same lost-update root cause on cached_certificate (no @Version, full-row UPDATE) |
| SEC-2 | DB-4 | DB-4 (SSO resolver holds transaction across LDAP) is one path of SEC-2 |
| FE-10 | GEN asset measurements | Lead measured sizes, compression, revalidations at runtime |
| DB-6 | GEN search SQL capture | Lead captured the 8-column non-sargable LIKE SQL and EXPLAIN |
| DB-1 | SYNC-2 | Same sweep-start-time status regression; use SYNC-2's remediation (separate seenAt/evaluatedAt and never move a status back) and its test |
| AUD-14 | SYNC-12 | Same root: JobLocks.java:134-135 logs lock refusal at INFO; affects audit delivery (5 s) and changelog (10 s) loops |

## Lead-auditor findings (GEN-*)

| ID | Title | Cat | Sev | Conf | Evidence |
|---|---|---|---|---|---|
| GEN-1 | spring-data-jpa-datatables 8.0.0 drags QueryDSL code generation (querydsl-apt, codegen, ecj 3.26.0 ~3.1 MB, classgraph ~557 KB; ~4.4 MB total) into the production runtime classpath; QueryDSL is unused | Dependency | Low | Confirmed | runtime/deps-runtime.txt; grep of src finds no com.querydsl use. Fix: `exclude(group="com.querydsl")` on that dependency in build.gradle.kts, then run full test suite |
| GEN-2 | Jackson 2.21.8 (via datatables, OpenSAML) and Jackson 3.1.7 (Boot 4) both on runtime classpath | Dependency | Informational | Confirmed | deps-runtime.txt; build.gradle.kts overrides both BOMs. No action beyond tracking: both are patched lines |
| GEN-3 | Startup ordering: AllowedBaseDnStartup seeds on ApplicationReadyEvent, after ApplicationRunners; DemoDirectoryLoader (ApplicationRunner) runs the round-up first and sees "No allowed base DNs are set" | Bug | Low | Confirmed (demo profile); Potential for other early dispatchers (changelog connector SmartLifecycle starts during refresh) | harness log 12:26:51.594 "No allowed base DNs are set" then 12:26:51.657 "Started the allowed base DN list". service/AllowedBaseDnStartup.java `@EventListener(ApplicationReadyEvent.class)`; demo/DemoDirectoryLoader.java `implements ApplicationRunner`. Fix: seed in an ApplicationRunner with @Order(HIGHEST_PRECEDENCE) or on ApplicationStartedEvent |
| GEN-4 | CI test-postgres job never sets CERT_ALERT_TEST_POSTGRES_URL, so PostgresMigrationTest (CONCURRENTLY index validity, V42/V43) never runs in CI | Test | Medium | Confirmed | .github/workflows/ci.yml:48-89 sets SPRING_DATASOURCE_* only; PostgresMigrationTest.java:22 `@EnabledIfEnvironmentVariable(named="CERT_ALERT_TEST_POSTGRES_URL")`. Lead ran it locally against PostgreSQL 16.15: passes. Fix: add `CERT_ALERT_TEST_POSTGRES_URL: jdbc:postgresql://localhost:5432/certalert?user=<ci-db-user>&password=<ci-db-password>` to the job env |
| GEN-5 | Build hygiene: javac [removal] warnings at SecurityConfig.java:317-318 (DelegatingAuthenticationEntryPoint ctor, setDefaultEntryPoint); Gradle `registering` delegate deprecations at build.gradle.kts:165,177 | Maintainability | Low | Confirmed | compile output during baseline |
| GEN-6 | Layout-wide calls: every layout page calls /api/v1/notifications/unread-count; header pages call /api/v1/changelog even when the connector is off. (CORRECTED: the '/users loads stats/users twice' claim was a capture artifact, refuted by the GEN-6 re-check in RUNTIME.md) | Performance | Informational (was Low) | Confirmed | Playwright request capture and re-check (RUNTIME.md) |
| GEN-7 | Every users/servers/pqc DataTables draw runs an unfiltered `select count(*)` (12 ms at 201k rows, index-only scan) of the whole table in addition to the page query and the filtered count (library behaviour of DataTablesRepositoryImpl.findAll) | Performance/DB | Low | Confirmed | PostgreSQL log_statement capture: users_default = 6 statements per draw incl. 2 counts (RUNTIME.md). Fix options: cache recordsTotal per table for ~60 s, or a custom repository method that skips the unfiltered count when no filter is applied (filtered count == total) |

## Severity / confidence after lead review (changes from reviewer only)

| ID | Reviewer said | Register | Reason |
|---|---|---|---|
| OUT-1 | Critical / Confirmed | Critical / Confirmed | Lead re-ran <scratch>/OUT/der/Huge.java: 288-byte self-signed cert, CDP or AKI value `30 84 7F FF FF FF`, `-Xmx1g -XX:+ExitOnOutOfMemoryError` -> "Terminating due to java.lang.OutOfMemoryError: Requested array size exceeds VM limit". Repo Der.parse is byte-identical to the harness copy. Control (well-formed value) survives. Crash-loop after restart: inferred, not run |
| NOTIFY-1 | High (bordering Critical) / Confirmed | High / Confirmed (end to end) | Reviewer reproduced on the sandbox component. Lead reproduced end to end in the running application (harness JVM -Xmx1g, without ExitOnOutOfMemoryError): signed in as the demo administrator, POST /api/v1/admin/email-templates/expiring-user/preview with the reviewer's 1,465-byte template (<scratch>/NOTIFY/t11.html) -> HTTP 500 after 0.79 s and the harness log shows `jakarta.servlet.ServletException: Handler dispatch failed: java.lang.OutOfMemoryError: Java heap space`; a control preview of `<p>hello</p>` returned 200 in 0.07 s. With the shipped -XX:+ExitOnOutOfMemoryError the JVM would terminate. Requires an ADMIN or AUDITOR session, an admin-scope API token, or the demo's published administrator credentials |
| FE-1 | High / High | High / Confirmed | Lead Playwright run (../tools/fe-probe.js): jQuery 4.0.0, `typeof jQuery.trim === "undefined"`, submitting #allowed-dn-form raises pageerror "$.trim is not a function", zero requests sent |
| FE-2 | Medium / High | Medium / Confirmed | Lead Playwright run: atoStatus `<b id="fe2-probe">` became a real element after showing the column; inline onerror handler blocked only by CSP ("Executing inline event handler violates ... script-src 'self'") |
| WEB-1 | Medium / Confirmed | Medium / Confirmed (runtime) | Lead curl against harness: GET /api/v1/users/abc/audit -> 500 (MethodArgumentTypeMismatchException); GET /api/v1/sync/runs?limit=x -> 500; POST /api/v1/datatables/users body `{` -> 500 (HttpMessageNotReadableException). 7 ERROR stack traces logged |
| WEB-2 | Medium / High+Potential | High / Confirmed | Lead curl: order column 999 -> 500 (IndexOutOfBoundsException); dir "x" -> 500; expiringWithinDays=2147483647 -> 500 with PostgreSQL "timestamp out of range: 5881637-06-21" then UnexpectedRollbackException. Lead amplification probe (../tools/dupcols.js, users table of 3,004 rows, global search 'zzq', N duplicated `dn` columns, sequential single requests): 0 extra -> 71 ms (2 KB body); 1,000 -> 1,361 ms (106 KB); 5,000 -> 7,038 ms (524 KB); 20,000 -> 26,861 ms (2 MB); all HTTP 200. Roughly linear, ~1.3 ms per extra column. Split between Hibernate SQL construction and database execution was not profiled. Reachable by any signed-in role including auditors; each request holds a Tomcat thread and (during the queries) a pooled connection. Severity raised to High: any reader can make one request cost ~27 s, and about 10 in parallel would occupy the default 10-connection pool (estimate from the measurement) |
| WEB-10 | Low / Confirmed | Low / Confirmed (runtime) | Lead curl: /api/v1/certificates?page=2147483647&size=500 and /api/v1/admin/audit/events?page=2147483647 -> 500 "Page offset exceeds Integer.MAX_VALUE" |
| SEC-1 | High / High | High / High | Lead grep: DirectoryStanding.of called only from ApiTokens (158,266,385) and ScheduledReports (326); never on sign-in. README.md:1045-1046 promises immediate effect |
| OPS-1 | Medium / Confirmed | Medium / Confirmed | Lead checked git: 1ed0ca4 removed db; merge e050c9c restored it; HEAD application.yml readiness `include: readinessState,db,auditLog` |
| PQX-2 | Medium / High | Medium / High | Not reproducible in lead harness: harness moved actuator to a separate management port (18081) where the session cookie is not accepted. Code evidence stands |
| PQX-1 | Medium / Confirmed | Medium / Confirmed | Lead saw demo LDAP listener bound on 0.0.0.0:18390 in harness |
| FE-10 | Low / High | Medium / Confirmed | Lead runtime measurements: no HTTP compression; tabler.min.css 635,394 B (79,895 gzip); dataTables.js unminified 436,374 B (109,475 gzip) while dataTables.min.js (121,932 B) ships in the webjar; all static assets `Cache-Control: no-cache` + ETag, no Last-Modified -> 18-20 conditional 304 requests per navigation; cold login 692 KB; first page after login 765 KB |
| DB-6 | Low / Potential | Medium / Confirmed | Lead EXPLAIN ANALYZE at 201,268 synthetic rows (RUNTIME.md): rare-term search page 490 ms + unfiltered count 12 ms ≈ 500 ms DB time per zero-match draw (CORRECTED: the filtered count, 181 ms, is not run for an under-full first page; the earlier ~680 ms summed it in) vs ~40 ms default draw; 8 pg_trgm GIN indexes cut rare-term page/count to 0.3/0.2 ms and selective-term count 158 -> 7 ms, no help for unselective terms, cost 50 MB index on a 58 MB table. Load test at 3,000 rows: search draw p50 128 ms vs 41.5 ms default at c=50. The contact-filter lower() part of DB-6 remains Potential (not EXPLAINed) |

| SYNC-11 | Low / Confirmed | Informational / Refuted on PostgreSQL | Lead check: V43__Index_lowercase_dn.java creates idx_directory_user_lower_dn and idx_directory_server_lower_dn CONCURRENTLY on PostgreSQL; both present in harness pg_indexes. The two `lower(dn)=` lookups are index-backed in production. Applies only to H2 (dev/default profile). Keep only as a note |
| SYNC-1 | High / Confirmed | High / Confirmed | Lead confirmed String-DN calls: LdapEntryReader.java:84 `ldapTemplate.search(dn, ...)`, LdapCertificateStore.java:53,88. Reproduction by reviewer: <scratch>/SYNC/repro/LdapRepro*.java (UnboundID in-memory + spring-ldap-core 4.1.1). Not re-run end to end by lead (demo profile has no changelog) |

All other findings: keep reviewer severity and confidence.

## Final top list (for Executive Summary / Phase 1)

Critical: OUT-1.
High: NOTIFY-1, SEC-1, SYNC-1, OUT-2, WEB-2, FE-1.
Medium (security/availability first): OPS-1, AUD-1, AUD-5, SEC-2, AUD-3, AUD-4, FE-2, WEB-1, OUT-3, OUT-4, OUT-5, PQX-1, PQX-2, PQX-3, PQX-5, DB-1, DB-2, NOTIFY-2, NOTIFY-3, OPS-2, OPS-3, OPS-4, FE-3, FE-4, FE-5, GEN-4, FE-10, SYNC-3, SYNC-4, SYNC-5, SYNC-6, SYNC-7.

## Shared root causes / amplifiers (cross-layer)

1. `-XX:+ExitOnOutOfMemoryError` (Dockerfile:182, values.yaml:637) turns every unbounded allocation into a process exit: OUT-1, NOTIFY-1, OUT-2, AUD-13, PQX-5, PQX-6. The flag itself is reasonable (fail fast); the fix is bounding the allocations. OPS-3 (SerialGC, no heap dump) makes diagnosis harder.
2. Untrusted directory content is treated as trusted input in several sinks: OUT-1 (DER parser), OUT-5 (fetch targets), OUT-6 (logs), OUT-7 (chat markup), FE-2 (HTML), DB-3 (column lengths), NOTIFY-10 (logs), WEB-5 (attribute names, admin side).
3. Directory I/O inside DB transactions (and JobLocks renewal without query timeout, SYNC-6) / on request threads: SEC-2 (+DB-4), NOTIFY-3; ties LDAP health to Hikari pool health. OPS-1 then takes every replica out of the load balancer when the pool saturates.
4. Read-modify-write of whole entities without @Version/@DynamicUpdate: DB-2 (+PQX-4), AUD-3, DB-10, NOTIFY-2.
5. Global exception handler gaps: WEB-1 makes WEB-2, WEB-10, PQX-11, WEB-8 and WEB-7 surface as 500 + ERROR log.
6. Table draws: browser (searchDelay 400, 1 request per typing burst - sound) -> POST /api/v1/datatables/* -> DataTablesRequests.bounded (WEB-2 gaps) -> library findAll: unfiltered COUNT (GEN-7) + page SELECT + filtered COUNT, each with 8-column non-sargable LIKE when searching (DB-6) -> full JSON row DTO -> DataTables render (FE-2 for unrendered columns).
7. DNs handled as strings instead of LdapName: SYNC-1 (JNDI composite-name parsing of '/' and '\\'), SYNC-9 (split at first raw comma), SYNC-8 (directory's spelling vs configured base). SYNC-1 + SYNC-7 compound: every modify of a '/'-DN entry deletes it and its hand-entered data with no audit record.
8. Changelog cursor correctness: SYNC-3 (cursor written before recovery sweep), SYNC-4 (cursor ahead of directory never detected), SYNC-5 (bounds read failure treated as 'none') all end in silent cache divergence while the UI reports 'Live'.
