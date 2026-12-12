# Testing and benchmark plan

This plan defines how each remediation batch in [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md) is verified. It records the
baseline measured during the audit and the method for comparing before and after. All measurements were taken in an
isolated container with synthetic data. None touched production. Measurements that were not taken are listed with the
command needed to take them.

The scripts used for the baseline are in [`tools/`](tools/). They read credentials from `HARNESS_USER` and
`HARNESS_PASSWORD` and read session cookies from captured scenario files. No credential is stored in them.

## 1. Baseline (audited commit `6c83737`, tag `v0.0.8`)

### 1.1 Test suite
| Run | Result | Duration |
|---|---|---|
| `./gradlew test` (H2, default) | 1,255 passed, 0 failed, 2 skipped (`PostgresMigrationTest`: env var unset; `DevLdifGenerator`: by design) | 4 m 55 s |
| `./gradlew test` against local PostgreSQL 16.15 with `CERT_ALERT_TEST_POSTGRES_URL` set | 1,256 passed, 0 failed, 1 skipped | 4 m 43 s |
| GitHub Actions run on the audited commit | all jobs green (build, test-postgres on 17.11, a11y, helm, release-bundle, image, release) | n/a |

There were no failing tests before any change. Any failure after a change belongs to that change.

The slowest test classes were `CertAlertApplicationTests` (16.9 s), `NotificationTest` (16.6 s),
`NotificationDigestScaleTest` (13.0 s) and `DirectorySyncServiceTest` (11.8 s).

### 1.2 Runtime baseline (harness: about 3,000 people, 1,000 servers, 6,143 certificates; PostgreSQL 16.15; 4 vCPU / 16 GB shared by app, DB and load generator)

The numbers below are indicative lower bounds for this environment, not production capacity.

- Context start 23.0 s; demo sweep of 4,007 entries in about 5.2 s.
- Page TTFB 15-28 ms, except `/pqc` at 216 ms.
- SQL statements per request (minimum of 3 runs):
  - users draw 6, users search 5, servers 6, pqc 6, certificates API 5;
  - unread count 4, stats 3, metrics 0, `/users` HTML 4.

Load (closed loop, 12 s per run, 0 errors), rps / p50 / p95 / p99 in ms:

| Scenario | c=1 | c=10 | c=50 |
|---|---|---|---|
| users draw | 164 / 5.8 / 8.2 / 12.2 | 668 / 13.8 / 25.8 / 40.1 | 944 / 41.5 / 123.9 / 165.8 |
| users search (no match) | 80 / 12.2 / 16.0 / 21.4 | 339 / 28.6 / 46.6 / 56.0 | 360 / 127.9 / 316.3 / 423.9 |
| servers draw | 210 / 4.5 / 6.4 / 10.3 | 949 / 9.7 / 19.3 / 25.7 | 1111 / 41.3 / 92.1 / 119.1 |
| pqc draw | 152 / 6.3 / 8.5 / 12.7 | 609 / 15.1 / 29.7 / 38.6 | 723 / 55.8 / 157.3 / 201.5 |
| certificates API | 148 / 6.4 / 9.1 / 13.9 | 598 / 15.2 / 30.7 / 38.5 | 686 / 59.1 / 164.7 / 207.2 |
| unread count | 597 / 1.6 / 2.4 / 4.2 | 3205 / 2.7 / 6.6 / 9.4 | 3674 / 12.0 / 27.0 / 36.1 |
| stats | 358 / 2.7 / 3.6 / 5.6 | 1721 / 5.3 / 10.2 / 13.6 | 1982 / 21.7 / 52.6 / 70.6 |
| `/users` HTML | 169 / 5.3 / 9.8 / 14.9 | 341 / 27.1 / 55.3 / 69.0 | 329 / 132.2 / 355.1 / 477.5 |

The scaled EXPLAIN (201,268 users), the duplicate-column amplification (71 ms rising to 26,861 ms) and the frontend
transfer sizes (692 KB cold login page, 765 KB first page after login, 18-20 revalidations per navigation) are
tabulated in [PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md) and
[FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md).

Frontend lifecycle results:
- 40 redraws on `/users`, `/servers` and `/pqc`: listeners and DOM nodes stayed flat and the heap plateaued.
- Row expand/collapse on `/users`, 20 cycles: listeners 115 → 145, nodes 2,673 → 2,802, heap 2,564 → 4,127 KB.
  Whether this keeps growing or plateaus is recorded in [FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md) §5.3.
- Typing a 6-character search sent 1 request.
- No console errors on any page, apart from FE-1 when its form is submitted.

## 2. Regression testing requirements

For every batch:
1. Write a failing test first for each finding fixed. The test is named in the finding's field 19 (BUG_REPORT.md,
   SECURITY_REPORT.md or PERFORMANCE_REPORT.md).
2. Run `./gradlew test` on H2, then run it again with `CERT_ALERT_TEST_POSTGRES_URL` pointing at a disposable
   PostgreSQL. Both must be green. Compare skipped counts against section 1.1.
3. Run `./gradlew a11yTest` for any template or JS change. After W1.7 the scan must also fail on any `pageerror`.
4. Rerun the benchmark scenario(s) from section 3 that cover the changed path, and compare per section 5.

Missing test coverage found by the audit, by category (finding IDs in brackets). Each becomes a new test when its
item is implemented:

| Category | Gaps |
|---|---|
| Boundary and malformed input | Malformed DER lengths and nesting (OUT-1); duplicated, extra and out-of-range DataTables columns and orders, huge filters and page numbers (WEB-2, WEB-10); malformed JSON and type mismatches (WEB-1); over-long certificate fields and audit summaries (DB-3); oversized and NUL usernames (AUD-1); templates that build huge values (NOTIFY-1); escaped commas and `/` in DNs (SYNC-1, SYNC-9); IPv6 literal endpoints (OUT-9) |
| Concurrency | Sweep against refresh near a threshold (DB-1); lost updates on `cached_certificate` (DB-2) and audit tokens (AUD-3); concurrent project create (WEB-7); session limit races (SEC-9); concurrent chain appends (AUD-9); concurrent CRL downloads (OUT-2) |
| Transaction and external failures | Failing recovery sweep (SYNC-3); changelog reset (SYNC-4); bounds read failure (SYNC-5); hung or failed lock renewal (SYNC-6); audit write failing after licence install (AUD-10); undecryptable webhook secrets (OUT-3); poison syslog event (AUD-1) |
| Database timeouts and pool | LDAP hang during sign-in must not consume connections (SEC-2); statement timeout on web reads (W1.5) |
| Authentication and authorisation | HEAD on every GET-only role rule (SEC-4); deleted, disabled or locked entry sign-in (SEC-1); proxy secret not in the saved request (SEC-5); consent exemptions (SEC-7); reader and auditor UI passes (FE-3) |
| Large datasets | Scaled EXPLAIN tests on PostgreSQL for search, contact filter, export keyset and `findStale` (DB-6, DB-7, SYNC-13); 1M-row audit table (AUD-6); 300k-entry CRL (OUT-2); 200k legacy audit rows (AUD-13) |
| Duplicate submissions | Double-click on create forms (FE-7) |
| JS plugin initialisation and cleanup | `pageerror` collection in the a11y scan (FE-1); escape-by-default rendering (FE-2); hidden-column filters (FE-6); stale-response ordering (FE-5) |
| Browser compatibility | Only Chromium was exercised. Add Firefox and WebKit projects to the Playwright scan (they are bundled with Playwright). |
| Session expiration | 401 versus 403 handling in `handleUnauthorized` (FE-3); flash maps under the JDBC store (SEC-3) |
| Application recovery | Restart during a gap-recovery sweep (SYNC-3); OUT-1 crash-loop check after W1.1 (a certificate that used to kill the JVM must be harmless after restart) |
| Multi-instance | Two replicas: template staleness (NOTIFY-2), session limit (SEC-9), audit file on RWO PVC (OPS-7), lock renewal (SYNC-6); readiness group membership (OPS-1) |
| CI | `PostgresMigrationTest` must actually run in CI (GEN-4) |

## 3. Performance test scenarios

| ID | Scenario | Tool / command | Covers |
|---|---|---|---|
| B1 | Table draws, API and pages at concurrency 1/10/50 | Harness, then `node tools/capture.js` (writes scenarios), then `tools/run-load.sh` | GEN-7, DB-6, WEB-2, PQX-5, FE |
| B2 | Sustained load for 10 minutes at c=50 with JFR and GC logging | Harness JVM with the flags in section 4; `node tools/load2.js http://localhost:18080 scen-users_default.json 50 600` | OPS-3, SEC-2, memory and GC baseline |
| B3 | Scaled EXPLAIN of draw queries with and without trigram indexes | `tools/explain.sh` (needs a `harness` database populated by one harness start) and `tools/trgm.sql` | DB-6, GEN-7 |
| B4 | DataTables amplification | `node tools/dupcols.js` | WEB-2 |
| B5 | Audit search, summary and export on 1M audit rows | Seed `audit_event` with `generate_series` in a throwaway database; EXPLAIN the queries quoted in AUD-6 | AUD-6, WEB-10 |
| B6 | Sweep and round-up at scale | Existing `./gradlew benchmark` (`DigestBenchmarkTest`, 20k people / 5k servers). **Not run during the audit.** Record its timings as the baseline before W2.4. | DB-2, DB-1, NOTIFY |
| B7 | Slow LDAP during sign-in and sweeps | Put `toxiproxy` (or `tc qdisc ... netem delay 30s`) between the app and the directory; fire more concurrent certificate sign-ins than the pool size; watch `hikaricp_connections_pending` | SEC-2, SYNC-6, OPS-1 |
| B8 | Two replicas on one database | Two harness JVMs on different ports against one PostgreSQL; run the template edit, session limit and lock scenarios | NOTIFY-2, SEC-9, SYNC-6, OPS-7 |
| F1 | Frontend transfer and caching | `node tools/lifecycle.js` (cold and warm transfer sizes, redraw growth) | FE-10, GEN-6 |
| F2 | Plugin lifecycle (redraws, row toggles) | `node tools/lifecycle.js`, `node tools/toggle.js` | FE lifecycle |
| F3 | Throttled devices and Web Vitals | Lighthouse CI or Playwright with CDP `Network.emulateNetworkConditions` (e.g. 400 ms RTT, 1.6 Mbps) and `Emulation.setCPUThrottlingRate` 4. **Not run during the audit.** | FE-10, LCP/INP |
| S1 | Security regressions | `tools/probe-web.sh` (malformed inputs give 400), `node tools/fe-probe.js` (FE-1, FE-2) | WEB-1, WEB-2, WEB-10, FE-1, FE-2 |

### Starting the harness
1. Create a throwaway worktree: `git worktree add ../ca-harness HEAD`.
2. Copy `docs/audit/tools/RuntimeHarnessTest.java.txt` to `src/test/java/com/winllc/certalert/harness/RuntimeHarnessTest.java` in that worktree. Never commit it.
3. Start a disposable PostgreSQL and create an empty database for the harness.
4. Run:
   ```
   SPRING_DATASOURCE_URL=jdbc:postgresql://127.0.0.1:<port>/harness \
   SPRING_DATASOURCE_USERNAME=<db-user> SPRING_DATASOURCE_PASSWORD=<db-password> \
   SPRING_DATASOURCE_DRIVER_CLASS_NAME=org.postgresql.Driver \
   ./gradlew --no-daemon test --tests '*RuntimeHarnessTest' -Dharness.people=3000 -Dharness.servers=1000
   ```
5. Wait for `build/harness/READY`. Run the scripts with `HARNESS_USER` and `HARNESS_PASSWORD` set to the demo
   administrator account documented for the demo profile.
6. Stop with `touch build/harness/STOP`.

Gradle forwards `-D` system properties to the test JVM only if the build passes them on. If it does not, change the
defaults in the copied class.

## 4. Profiling instructions (not performed during the audit)

The audit did not record CPU or allocation profiles, GC logs, heap utilisation under load, Hikari pool utilisation or
thread utilisation. To collect them during B2:
- **JFR:** add `-XX:StartFlightRecording=duration=600s,filename=build/b2.jfr,settings=profile` to the test JVM
  (`tasks.test { jvmArgs(...) }` in the throwaway worktree) and open the file in JDK Mission Control.
- **async-profiler:** `asprof -d 120 -e cpu -f build/cpu.html <pid>`, then `-e alloc` for allocations.
- **GC:** `-Xlog:gc*,safepoint:file=build/gc.log:time,uptime,level,tags`. Compare the collector chosen with a 1536Mi
  container limit (`docker run -m 1536m ...`) against the test JVM (OPS-3).
- **Heap:** `jcmd <pid> GC.heap_info` and `jcmd <pid> GC.class_histogram | head -40` before and after B2.
- **Pool and threads:** scrape `http://localhost:18081/actuator/prometheus` every 5 s for
  `hikaricp_connections_active`, `hikaricp_connections_pending`, `tomcat_threads_busy_threads`, `jvm_memory_used_bytes`
  and `jvm_gc_pause_seconds`.
- **Database:** `pg_stat_statements` (`shared_preload_libraries`) for total and mean time per normalised query, and
  `log_statement=all` on a throwaway server to count statements per request (the method used for section 1.2).
- **Browser:** Playwright with CDP `Performance.getMetrics` and `HeapProfiler.collectGarbage` (as in
  `tools/lifecycle.js`) for listeners, nodes and heap; Chrome DevTools Performance panel for long tasks.

## 5. Before-and-after comparison methodology

1. Use the same host, harness dataset sizes, PostgreSQL version and settings, and the same scenario files (recapture
   the cookie and CSRF token only).
2. Warm the application with one 12 s run per scenario first. Then take three runs per scenario and report the
   median of each percentile. Treat a difference of under about 10% at c=1 as noise unless it repeats.
3. For SQL-level changes, compare statement counts per request (`log_statement=all`) and EXPLAIN (ANALYZE, BUFFERS),
   minimum of 3 executions, on the same scaled database.
4. For frontend changes, compare Resource Timing `transferSize` (cold and warm) and request counts per navigation, not
   decoded sizes.
5. Record results in a table next to section 1.2's baseline in the PR description of each batch.

## 6. Proposed acceptance criteria

| Area | Criterion |
|---|---|
| OUT-1 | 288-byte crafted certificate (CDP or AKI) is parsed with empty endpoints. The JVM stays up under `-XX:+ExitOnOutOfMemoryError`. |
| NOTIFY-1 | PoC preview is rejected in under 5 s with heap growth under 64 MB. The JVM stays up. |
| WEB-2 | 20,000 duplicated columns gives 400 in under 100 ms (baseline 26,861 ms, 200). |
| WEB-1 / WEB-10 | All S1 malformed requests give 400 and zero ERROR log lines. |
| GEN-7 | Default draw statement count falls from 6 to 5. |
| DB-6 | Rare-term search draw at 201k rows uses the trigram BitmapOr plan. Rare-term draw (total count plus page query) under 20 ms in B3 (baseline about 500 ms; a page-filling term such as 'novak' about 177 ms). Sweep duration regression within the budget agreed after measuring B6. |
| DB-2 | A sweep of an unchanged directory issues 0 UPDATEs to `cached_certificate`. |
| SEC-2 | Under B7 with N = pool size + 5 concurrent sign-ins, `hikaricp_connections_pending` stays 0. |
| FE-10 | Versioned assets cause no network request on warm navigation. Compressed transfer of the cold login page is recorded and lower than 692 KB. |
| OPS-1 | The readiness group excludes `db` (test). B7 with the database slowed leaves pods Ready. |
| General | Full suites green on H2 and PostgreSQL; no new skipped tests; a11y scan has zero violations and zero page errors. |
