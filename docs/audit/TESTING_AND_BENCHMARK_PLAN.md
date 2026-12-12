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

## 7. After remediation

Final verification (audit stage 9) of branch `claude/wonderful-euler-10my1m` at `7c4545b`: 86 commits after the
audited `6c83737` before this document's own update, 214 files changed under `src/main` and 117 under `src/test`.
Implementation status per work item is in [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md#implementation-status).

### 7.1 Test suites

| Run | Before (`6c83737`) | After (`7c4545b`) |
|---|---|---|
| `./gradlew test` on H2 | 1,255 passed, 2 skipped | 1,543 tests, 0 failed, 10 skipped |
| `./gradlew test` on PostgreSQL 16.15, fresh database, set up as CI does (`SPRING_DATASOURCE_*` and `CERT_ALERT_TEST_POSTGRES_URL`) | 1,256 passed, 1 skipped | 1,543 tests, 0 failed, 2 skipped (5 m 25 s) |
| `./gradlew a11yTest` | one scan, 0 violations | two scans (root and `server.servlet.context-path=/ca`): 82 page checks, 0 WCAG violations, 0 page errors, 0 requests outside the context path |
| GitHub Actions, manual runs on the branch | n/a (audited commit's own run: all green) | Run 49009416829 attempt 2 (at `7c4545b`): build, test-postgres (PostgreSQL 17.12), a11y, helm, release-bundle and image all green. The first attempt's build failed resolving a dependency version range from Maven Central, with no change to the build files since a run that passed; re-running the failed job passed. Run 49017175533 (at `efe03e1`, which changed only CI and documents) failed one H2 test, a race in the test itself (below). Run 49018279081 at the fix, `6386beb`: build, test-postgres, a11y, helm, release-bundle and image all green; the build's H2 suite ran 1,543 tests with 0 failed and 10 skipped, test-postgres 1,543 with 0 failed and 2 skipped. |

The skips on H2 are the 8 PostgreSQL-only tests (plans, migrations, the session time zone check) plus the two
below; on PostgreSQL they are only `DevLdifGenerator` (a generator, skipped by design) and
`AuditHealthIndicatorTest.aVolumeThatFillsTurnsItDown`, which needs a small volume that really fills
(`CERT_ALERT_TEST_FULL_VOLUME`). That test was run separately on the final commit against a 2 MB tmpfs and passed.
Every test therefore ran on the final commit. One existing test, `CredentialPairTest`, depended on test order (it
failed after any class that left a server in the shared database) and was fixed (`7c4545b`).

A second existing test, `PqcModuleTest.anAdministratorChoosesTheFrameworkAndEveryCertificateIsClassifiedAgain`,
raced the reclassification that its own change of policy starts. It walked the cache without the walk's lock while
that background walk ran, and both rewrote the day's `pqc_snapshot` rows (delete, then insert), which the table's
primary key refuses for one of them. It passed in every local run and in two CI runs, then failed once in CI
(run 49017175533). Every caller outside the test holds `PqcBackfill.LOCK`, so the product is not affected; the race
had been in the test since it was written. The test now waits for the background walk to finish and walks once more
under the lock (`6386beb`). With a 300 ms pause put between the snapshot delete and insert for this check only, the
old test produced the `PK_PQC_SNAPSHOT` violation and the new one none; three reruns of the class without the pause
pass.

A manual run does not build the release bundle, install it with Podman, or publish anything; those steps run only on
a pull request or a release tag, and were not exercised for this branch.

### 7.2 Image scans (Trivy 0.75.0, as CI)

| Image | Before | After |
|---|---|---|
| Product image (`cert-alert:ci`, UBI 9) | about 60 fixable HIGH/CRITICAL on the old runtime base, 17 of them in `.trivyignore` | 0, with an empty `.trivyignore` |
| Application jar (`trivy rootfs` on the boot jar) | n/a | 0 fixable HIGH/CRITICAL |
| Bundled PostgreSQL | 17.11-alpine, not scanned in CI; 33 fixable HIGH/CRITICAL OS findings | 17.12-alpine by digest: 0 OS findings; 26 in its `gosu` binary (Go standard library), reported in the job summary, fixable only upstream |

### 7.3 Load, before and after (B1)

Method as in section 5: the same harness and scenario files for both commits, each on a freshly seeded PostgreSQL
16.15 database (3,000 people, 1,000 servers), run back to back on the same 4 vCPU container (18:34 to 19:13 UTC). Each
scenario had one warm-up run, then three 12 s runs at each concurrency. The figures are the medians of the three.
Every request in both runs was answered 200, with no errors.

| Scenario | c | rps before / after | p50 ms before / after | p95 ms before / after | p99 ms before / after | KB per response before / after | Statuses after |
|---|---|---|---|---|---|---|---|
| users_default | 1 | 255 / 265 | 3.7 / 3.6 | 5.0 / 4.7 | 7.7 / 6.5 | 15.7 / 15.7 | 200:9124 |
| users_default | 10 | 1255 / 1188 | 7.4 / 7.8 | 13.6 / 14.4 | 17.8 / 18.6 | 15.7 / 15.7 | 200:42658 |
| users_default | 50 | 1255 / 1231 | 36.3 / 37.6 | 95.7 / 96.5 | 124.6 / 130.8 | 15.7 / 15.7 | 200:44179 |
| users_search | 1 | 109 / 114 | 9.0 / 8.7 | 11.1 / 10.0 | 13.0 / 11.3 | 0.1 / 0.1 | 200:4113 |
| users_search | 10 | 450 / 462 | 21.3 / 20.8 | 34.5 / 33.9 | 41.9 / 40.6 | 0.1 / 0.1 | 200:16581 |
| users_search | 50 | 450 / 452 | 108.9 / 108.5 | 213.1 / 212.5 | 273.9 / 288.6 | 0.1 / 0.1 | 200:16428 |
| users_deep_page | 1 | 204 / 221 | 4.7 / 4.4 | 6.2 / 5.4 | 7.3 / 6.8 | 0.1 / 0.1 | 200:7967 |
| users_deep_page | 10 | 889 / 958 | 10.6 / 9.9 | 18.4 / 16.9 | 22.7 / 20.8 | 0.1 / 0.1 | 200:34294 |
| users_deep_page | 50 | 1018 / 1014 | 47.3 / 47.6 | 101.9 / 100.4 | 136.8 / 139.5 | 0.1 / 0.1 | 200:36547 |
| servers_default | 1 | 271 / 287 | 3.6 / 3.4 | 4.7 / 4.2 | 6.3 / 5.8 | 19.2 / 19.2 | 200:10307 |
| servers_default | 10 | 1274 / 1332 | 7.4 / 7.1 | 13.3 / 12.5 | 17.1 / 15.8 | 19.2 / 19.2 | 200:47864 |
| servers_default | 50 | 1328 / 1386 | 35.7 / 34.5 | 79.4 / 78.9 | 101.2 / 100.6 | 19.2 / 19.2 | 200:49940 |
| pqc_default | 1 | 206 / 200 | 4.7 / 4.9 | 5.7 / 6.1 | 7.2 / 7.6 | 14.3 / 14.3 | 200:7236 |
| pqc_default | 10 | 867 / 871 | 11.0 / 10.8 | 18.7 / 19.0 | 23.5 / 23.6 | 14.3 / 14.3 | 200:30505 |
| pqc_default | 50 | 920 / 883 | 51.3 / 53.7 | 132.6 / 136.8 | 167.2 / 165.3 | 14.3 / 14.3 | 200:32081 |
| certs_api | 1 | 196 / 206 | 5.0 / 4.7 | 6.2 / 5.8 | 8.0 / 7.6 | 53.6 / 53.6 | 200:7395 |
| certs_api | 10 | 763 / 772 | 12.5 / 12.2 | 21.3 / 21.2 | 26.2 / 26.5 | 53.6 / 53.6 | 200:27842 |
| certs_api | 50 | 779 / 793 | 61.5 / 60.4 | 156.8 / 151.3 | 183.2 / 175.5 | 53.6 / 53.6 | 200:28736 |
| unread_count | 1 | 725 / 759 | 1.3 / 1.3 | 1.8 / 1.7 | 2.8 / 2.7 | 0.0 / 0.0 | 200:27162 |
| unread_count | 10 | 4040 / 4019 | 2.1 / 2.1 | 5.3 / 5.4 | 7.3 / 7.7 | 0.0 / 0.0 | 200:140012 |
| unread_count | 50 | 4543 / 4704 | 9.3 / 9.2 | 24.7 / 23.3 | 33.7 / 31.4 | 0.0 / 0.0 | 200:169789 |
| stats_users | 1 | 428 / 461 | 2.3 / 2.1 | 2.9 / 2.7 | 4.0 / 3.5 | 0.1 / 0.1 | 200:16695 |
| stats_users | 10 | 2016 / 2238 | 4.5 / 4.1 | 9.0 / 8.0 | 12.2 / 10.5 | 0.1 / 0.1 | 200:80630 |
| stats_users | 50 | 2500 / 2540 | 17.9 / 17.7 | 48.5 / 47.5 | 64.1 / 63.1 | 0.1 / 0.1 | 200:91247 |
| page_users_html | 1 | 247 / 265 | 3.9 / 3.7 | 5.4 / 4.6 | 6.8 / 6.3 | 27.3 / 27.7 | 200:9483 |
| page_users_html | 10 | 360 / 431 | 26.2 / 21.7 | 49.9 / 41.7 | 61.4 / 52.7 | 27.3 / 27.7 | 200:15564 |
| page_users_html | 50 | 355 / 432 | 131.1 / 99.8 | 298.0 / 268.6 | 389.6 / 356.1 | 27.3 / 27.7 | 200:15612 |

What this shows:
- **No regression.** The bounds, escaping, authorization and audit changes on these paths cost nothing measurable.
  Every difference in throughput and in p50/p95 on the table draws, the API, the counters and the statistics is
  within the 10% that section 5 treats as noise, apart from the one below.
- **`/users` HTML at c=10 and c=50: 20% more throughput** (360 → 431 and 355 → 432 rps; p50 131 → 100 ms at c=50).
  The cause was not isolated. W2.5 is the change to what this page renders (asset links, and the changelog badge
  only when its connector is on).
- **What this run does not show.** The harness runs under the `test` profile, which counts every draw
  (`table-total-kept-for: 0s`), and trigram search indexes are off by default. GEN-7 is therefore measured
  separately at its production default in 7.4, and DB-6 is the EXPLAIN result in W2.2 (opt-in).

The audit-time baseline in 1.2 was one run per scenario, with no warm-up, earlier in the day, and its absolute figures
are lower throughout. Compare within this table, not across the two.

### 7.4 Table totals at their production default (GEN-7)

The final commit again, on another freshly seeded database, with `table-total-kept-for` at its production default
of 1 minute instead of the `test` profile's 0 s. Same method; medians of three runs; all 200, no errors.

| Scenario | c | rps 0 s / 1 m | p50 ms 0 s / 1 m | p95 ms 0 s / 1 m | p99 ms 0 s / 1 m |
|---|---|---|---|---|---|
| users_default | 1 | 265 / 296 | 3.6 / 3.2 | 4.7 / 4.1 | 6.5 / 6.6 |
| users_default | 10 | 1188 / 1299 | 7.8 / 7.1 | 14.4 / 13.4 | 18.6 / 17.8 |
| users_default | 50 | 1231 / 1314 | 37.6 / 34.5 | 96.5 / 90.6 | 130.8 / 120.5 |
| users_search | 1 | 114 / 120 | 8.7 / 8.3 | 10.0 / 9.7 | 11.3 / 11.2 |
| users_search | 10 | 462 / 475 | 20.8 / 20.2 | 33.9 / 32.9 | 40.6 / 40.9 |
| users_search | 50 | 452 / 473 | 108.5 / 103.4 | 212.5 / 203.0 | 288.6 / 272.0 |
| servers_default | 1 | 287 / 307 | 3.4 / 3.2 | 4.2 / 4.0 | 5.8 / 5.8 |
| servers_default | 10 | 1332 / 1432 | 7.1 / 6.5 | 12.5 / 11.6 | 15.8 / 14.9 |
| servers_default | 50 | 1386 / 1490 | 34.5 / 31.8 | 78.9 / 77.5 | 100.6 / 96.5 |
| pqc_default | 1 | 200 / 234 | 4.9 / 4.2 | 6.1 / 5.0 | 7.6 / 6.4 |
| pqc_default | 10 | 871 / 959 | 10.8 / 9.8 | 19.0 / 17.2 | 23.6 / 21.5 |
| pqc_default | 50 | 883 / 995 | 53.7 / 47.0 | 136.8 / 124.3 | 165.3 / 158.6 |

Draw throughput is 4-17% higher with the total kept, with lower p50 and p95 throughout. A draw inside the minute runs
one statement fewer (`TableTotalStatementsTest`). At 3,000 rows that statement is cheap. At the 201,268 rows of the
scaled EXPLAIN it was 12.1 ms per draw (section 1.2), so the saving grows with the table.

### 7.5 Acceptance criteria (section 6)

| Area | Result |
|---|---|
| OUT-1 | Met. Crafted CDP and AKI values, and a 20,000-deep nesting, parse with empty endpoints (regression tests in `74d5d90`); against the old parser the test JVM died ("Requested array size exceeds VM limit"). |
| NOTIFY-1 | Met by test: the reviewer's two proof-of-concept templates are fixtures and are refused (`5bd983a`). The 5 s and 64 MB figures were not re-measured at the end. |
| WEB-2 | Met. On the harness after Batch B, 20,000 duplicated columns were answered 400 in 54 ms (baseline 26,861 ms, 200). |
| WEB-1 / WEB-10 | Met for the status: malformed requests are answered 400 by test (`a4a56d1`). The count of ERROR log lines was not re-checked. |
| GEN-7 | Met: one statement fewer per draw inside the minute (`TableTotalStatementsTest`), and 7.4. |
| DB-6 | Met, as opt-in. With trigram indexes on, the rare-term draw uses the BitmapOr plan (`TrigramIndexesTest`) and fell from 490 ms to 0.3 ms at 201k rows. A sweep-like full update took 14-16 s instead of 7 s with the indexes, which is why they are off by default (REMEDIATION_PLAN W2.2). |
| DB-2 | Met by test: a sweep of an unchanged directory writes no certificate (`CertificateWritesTest`, `2801cdf`). |
| SEC-2 | Mechanism met by test: no transaction, so no connection, is held during directory calls at sign-in (`CertificateSignInTransactionTest`). B7 (a slowed directory under concurrent sign-ins) was not run. |
| FE-10 | Partly met. Cold sign-in page 737 KB to 147 KB and first page 822 KB to 216 KB (Playwright, demo profile, measured by `9ceecf9`); conditional requests per warm navigation 13-17 to 1, not 0. The one that remains was not identified. |
| OPS-1 | Met by test: the readiness group is `readinessState` and `auditLog`, without `db` (`ObservabilityTest`). B7 with a slowed database was not run. |
| General | Met: full suites green on H2 and PostgreSQL, every test ran (7.1), and the accessibility scans have no violations or page errors. |

### 7.6 Not measured at the end

- B2 (sustained load with JFR and GC logs), B5 (1M audit rows), B6 (`./gradlew benchmark`), B7 (slow LDAP or
  database) and B8 (two replicas): not run, for the reasons in section 4 and AUDIT_COVERAGE.md §7. The memory
  findings were checked one at a time instead (OUT-2, NOTIFY-1, AUD-13; see their commits).
- F1 to F3 (frontend transfer, lifecycle, throttled devices) were not repeated on the final commit; FE-10's figures
  above are from its own commit.
- The release bundle build and its Podman install run in CI only on a pull request or a release tag, and were not
  run for this branch.

Raw output of 7.3 and 7.4 is in [`working/ab-load-before.txt`](working/ab-load-before.txt),
[`working/ab-load-after.txt`](working/ab-load-after.txt) and [`working/ab-load-gen7.txt`](working/ab-load-gen7.txt);
the runner is [`tools/run-load3.sh`](tools/run-load3.sh).
