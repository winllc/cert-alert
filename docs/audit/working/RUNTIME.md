# Runtime measurements (lead auditor)

Environment: 4 vCPU / 15 GiB container, OpenJDK 21.0.13, PostgreSQL 16.15 (local, throwaway),
Chromium via Playwright (pre-installed). App = HEAD 6c83737 in a scratch worktree, run as a
@SpringBootTest(DEFINED_PORT 18080) harness with profiles test+demo (test license, generated
directory of 3,000 people + 1,000 servers + 4 demo accounts = 4,007 entries), Hikari 10,
ldap page-size 500 / batch-size 200, management port 18081.

## Baseline tests
- H2: 1255 passed, 0 failed, 2 skipped (PostgresMigrationTest, DevLdifGenerator), 4m55s.
- PostgreSQL 16.15: 1256 passed, 0 failed, 1 skipped (DevLdifGenerator), 4m43s; includes
  PostgresMigrationTest via CERT_ALERT_TEST_POSTGRES_URL (CI never sets it).
- CI on HEAD (tag v0.0.8, run 47578165122): build, test-postgres, a11y, helm, release-bundle,
  image, release all success.
- javac: 2 [removal] warnings SecurityConfig.java:317-318 (DelegatingAuthenticationEntryPoint).
- Slowest test classes: CertAlertApplicationTests 16.9s, NotificationTest 16.6s,
  NotificationDigestScaleTest 13.0s, DirectorySyncServiceTest 11.8s.

## Startup / sweep
- Context start 23.0s (test JVM, includes Flyway on empty PG).
- Demo first sweep of 4,007 entries (LDAP -> parse -> PG): 12:26:46.067 -> 12:26:51.306 = ~5.2s
  (~770 entries/s).
- RACE (confirmed): demo round-up at 12:26:51.594 logged "No allowed base DNs are set" and
  AllowedBaseDnService seeded the list at 12:26:51.657. DemoDirectoryLoader is an
  ApplicationRunner (runs before ApplicationReadyEvent); AllowedBaseDnStartup listens for
  ApplicationReadyEvent.
- Demo LDAP listener 18390 bound to 0.0.0.0 (/proc/net/tcp 00000000:47D6) -> PQX-1 confirmed.

## Pages (Playwright, signed in as demo.admin; PostgreSQL)
path | TTFB ms | DCL ms | LCP ms | requests | JS heap KB | DOM nodes | listeners | API calls on load
/users | 15 | 134 | 124 | 24 | 2560 | 2670 | 115 | stats/users x2 (capture artifact, see "GEN-6 re-check"), changelog, unread-count, projects, datatables/users
/servers | 25 | 165 | 124 | 24 | 2576 | 2541 | 115 | changelog, projects, unread-count, stats/servers, datatables/servers
/certificates | 26 | 183 | 184 | 21 | 2237 | 2595 | 50 | unread-count, changelog, admin/reports, saved-views, certificates?page=0&size=50 (54 KB)
/projects | 22 | 133 | 132 | 18 | 2152 | 747 | 34 | unread-count, projects
/metrics | 18 | 144 | 156 | 18 | 2165 | 1664 | 32 | unread-count, metrics
/notifications | 20 | 123 | 124 | 19 | 2178 | 895 | 41 | settings, unread-count, notifications, allowed-dns
/pqc | 216 | 424 | 336 | 20 | 2605 | 4203 | 115 | changelog, unread-count, datatables/pqc/certificates
/admin | 17 | 109 | 116 | 21 | 2180 | 977 | 38 | changelog, unread-count, revocation, server-attributes, audit/summary
/admin/integrations | 18 | 113 | 124 | 22 | 2174 | 1117 | 38 | 6 calls
/admin/email-templates | 15 | 115 | 196 | 21 | 2541 | 1249 | 39 | 5 calls
/admin/audit | 24 | 125 | 144 | 21 | 2233 | 2289 | 44 | 5 calls
/admin/license | 28 | 132 | 136 | 17 | 2150 | 1115 | 33 | unread-count
No console errors, no page errors, no failed requests, no duplicate element ids on any page.
/pqc is the slowest server render (TTFB 216 ms vs 15-28 ms elsewhere).

## Static assets (curl)
- No Content-Encoding on any asset (server.compression off). tabler.min.css 635,394 B
  (gzip 79,895 B); dataTables.js 436,374 B (gzip 109,475 B); tabler.min.js 135,181 B;
  jquery.min.js 78,748 B; directory-table.js 28,768 B; app.css 20,046 B.
- Layout loads the UNMINIFIED /webjars/datatables/js/dataTables.js (436 KB); the webjar ships
  dataTables.min.js (121,932 B).
- Cache-Control: no-cache on every static asset; ETag present, no Last-Modified; If-None-Match
  -> 304 works. Webjar URLs resolve to versioned paths (/webjars/tabler__core/1.6.1/...).
- Transfer (Resource Timing): login page cold 692 KB (5 resources); first page after login
  765 KB (22 resources, 7 revalidated); warm navigation /servers 49 KB but 20 conditional
  revalidation requests (304) per page; /certificates warm 82 KB, 18 revalidations.

## Interaction lifecycle
- Typing 6 chars into the users table search at 120 ms/char -> 1 request (searchDelay 400 works).
- 40 ajax.reload/page draws on /users, /servers, /pqc: listeners and DOM nodes flat (115 /
  2673 etc.), heap +~400 KB then plateau -> no per-draw leak.
- 10 x (/servers <-> /users) navigations: heap/listeners back to baseline (full page loads).
- Row toggle on /users (click first cell twice, 20x): listeners 115 -> 145, nodes 2673 -> 2802,
  heap 2564 -> 4127 KB (investigating).

## Load test (lead, 2026-12-12 ~12:40-12:47 UTC)
Environment: harness app (profiles test+demo, ~3,000 users / ~1,000 servers / 6,143 cached certificates, PostgreSQL 16.15 local,
Hikari 10), 4 vCPU / 16 GB container shared by app, database and load generator (so absolute numbers are a lower bound and
not representative of production hardware). Tool: ../tools/load2.js (closed-loop, N concurrent clients, 12 s per run,
replays a captured request with the demo admin session + CSRF header). Statement logging off during runs. 0 errors in all 27 runs.

| Scenario | c=1 rps / p50 / p95 / p99 ms | c=10 rps / p50 / p95 / p99 | c=50 rps / p50 / p95 / p99 | resp KB |
|---|---|---|---|---|
| users_default (DataTables draw) | 164 / 5.8 / 8.2 / 12.2 | 668 / 13.8 / 25.8 / 40.1 | 944 / 41.5 / 123.9 / 165.8 | 15.7 |
| users_search ('smi', no match) | 80 / 12.2 / 16.0 / 21.4 | 339 / 28.6 / 46.6 / 56.0 | 360 / 127.9 / 316.3 / 423.9 | 0.1 |
| users_deep_page (start past end) | 178 / 5.5 / 7.1 / 9.0 | 751 / 12.6 / 22.1 / 27.0 | 806 / 49.6 / 147.1 / 197.8 | 0.1 |
| servers_default | 210 / 4.5 / 6.4 / 10.3 | 949 / 9.7 / 19.3 / 25.7 | 1111 / 41.3 / 92.1 / 119.1 | 19.2 |
| pqc_default | 152 / 6.3 / 8.5 / 12.7 | 609 / 15.1 / 29.7 / 38.6 | 723 / 55.8 / 157.3 / 201.5 | 14.3 |
| certs_api (GET /api/v1/certificates) | 148 / 6.4 / 9.1 / 13.9 | 598 / 15.2 / 30.7 / 38.5 | 686 / 59.1 / 164.7 / 207.2 | 53.6 |
| unread_count | 597 / 1.6 / 2.4 / 4.2 | 3205 / 2.7 / 6.6 / 9.4 | 3674 / 12.0 / 27.0 / 36.1 | 0 |
| stats_users | 358 / 2.7 / 3.6 / 5.6 | 1721 / 5.3 / 10.2 / 13.6 | 1982 / 21.7 / 52.6 / 70.6 | 0.1 |
| page_users_html (GET /users) | 169 / 5.3 / 9.8 / 14.9 | 341 / 27.1 / 55.3 / 69.0 | 329 / 132.2 / 355.1 / 477.5 | 27.3 |
Observations: the search draw sustains about 38% of the default draw's throughput at c=50, at about 3x its median latency, even at 3,000 rows.
The server-rendered /users page saturates at about 330-340 rps, below every JSON endpoint; the cause (Thymeleaf layout rendering,
licence/advice work per page) was not profiled.
CPU/heap/GC/pool utilisation during the runs was not recorded (no JFR or async-profiler run).

## Scaled EXPLAIN (lead) - throwaway database "scale", directory_user replicated to 201,268 rows (synthetic, 67 copies of the
demo rows with unique dn/uid/email; selectivity is therefore artificial). PostgreSQL 16.15, EXPLAIN (ANALYZE, BUFFERS).
| Query (per draw) | No trigram | With 8 pg_trgm GIN indexes on lower(col) |
|---|---|---|
| A unfiltered count(*) (every draw, GEN-7) | 12.1 ms (index-only scan) | n/a |
| B default page, first 25 by earliest_expiry | 4.9 ms | n/a |
| C default filtered count (status <> EXPIRED) | 21.6 ms (parallel seq scan) | n/a |
| D search page, rare term '%smi%' (0 matches) | 490.2 ms (walks entire earliest_expiry index, 182k buffer hits) | 0.32 ms (BitmapOr of 8 GIN scans) |
| E search filtered count, rare term | 181.5 ms (parallel seq scan) | 0.20 ms |
| search page, selective 'novak' (7,973 matches) | 6.9 ms (min of 3) | 9.2 ms |
| search count, selective 'novak' | 157.8 ms (min of 3) | 7.0 ms |
| G search page, common '%an%' (191,151 matches) | 4.9 ms | 5.5 ms |
| H search count, common '%an%' | 110.1 ms | 79.0 ms (planner keeps seq scan) |
| F deep page OFFSET 9975 | 11.0 ms | n/a |
Index cost: 8 GIN indexes = 50 MB for a 58 MB table; build 6.0 s; write overhead on sweep UPDATEs not measured.
So at ~200k rows a zero-match rare-term search draw costs about 12 + 490 ≈ 500 ms of database time (CORRECTED from ~680 ms: the
filtered count is not run for an under-full first page, see "SQL statements per request") (vs ~40 ms for a default draw)
and holds one pooled connection for that time; trigram indexes reduce rare/selective-term draws by 1-3 orders of magnitude,
do not help very unselective terms, and roughly double the table's on-disk footprint.

## Runtime confirmations (lead)
- WEB-1/WEB-2/WEB-10: see REGISTER.md (all 500 with ERROR stack traces; root causes from harness log).
- FE-1, FE-2: ../tools/fe-probe.js results in REGISTER.md.
- OUT-1: lead re-ran <scratch>/OUT/der/Huge.java; JVM terminated with OutOfMemoryError under -XX:+ExitOnOutOfMemoryError.
- PQX-2: not reproducible in harness (separate management port).
- SYNC-11: refuted on PostgreSQL (V43 lower(dn) indexes present).

## WEB-2 duplicate-column amplification (lead, ../tools/dupcols.js, sequential single requests, users table 3,004 rows)
| Extra duplicated `dn` columns | Body | Status | Time |
|---|---|---|---|
| 0 | 2 KB | 200 | 71 ms |
| 1,000 | 106 KB | 200 | 1,361 ms |
| 5,000 | 524 KB | 200 | 7,038 ms |
| 20,000 | 2 MB | 200 | 26,861 ms |
Roughly linear (~1.3 ms per extra column). Not profiled whether time is in Hibernate SQL rendering or PostgreSQL.

## NOTIFY-1 end-to-end (lead)
Harness JVM -Xmx1g (no ExitOnOutOfMemoryError). Demo admin session. Control: preview `<p>hello</p>` -> 200 in 0.070 s.
PoC: preview of <scratch>/NOTIFY/t11.html (1,465 bytes) -> HTTP 500 in 0.788 s; log: "Handler dispatch failed:
java.lang.OutOfMemoryError: Java heap space". Process survived only because the test JVM lacks -XX:+ExitOnOutOfMemoryError.

## Row expand/collapse follow-up (lead, 2026-12-12 ~12:53-12:57 UTC, harness restarted on the same database)
Tool: ../tools/toggle.js (each cycle = click first-row expand cell, wait for /api response, click again; samples after
HeapProfiler.collectGarbage). Raw output: toggle.out, toggle-long.out.
- /users:   0 -> 10 -> 20 -> 40 -> 80 cycles: listeners 115 -> 145 -> 145 -> 145 -> 145; nodes 2670 -> 2799 (flat);
            heap 2461 -> 3978 -> 4021 -> 4079 -> 4155 KB; .cert-detail nodes left in DOM: 0.
- /servers: listeners 115 -> 149 (flat after first step); nodes 2541 -> 2718 (flat); heap 2530 -> 4057 -> 4099 -> 4179 -> 4264 KB.
- /users long run 0/80/160/320/480 cycles: listeners 115/145/145/145/145; nodes 2674/2803/2803/2803/2803;
  heap 2463/4158/4252/4403/4439 KB (per-cycle increments 1.2, 0.9, 0.2 KB -> decelerating).
Conclusion: one-time step on first expand (child-row machinery), then nodes and listeners constant and heap growth
decelerating to ~0.2 KB/cycle. No leak; no finding. Closes the "(investigating)" item above.

## SQL statements per request (lead, 3,000-user harness, recorded from the session log)
Method: PostgreSQL `log_statement=all` on the throwaway server; each captured request sent 3 times on its own; lowest count of
`LOG:  statement|execute` lines kept. Counts include BEGIN/COMMIT.
users_default 6 | users_search ('smi', 0 matches) 5 | users_deep_page 6 | servers_default 6 | pqc_default 6 | certs_api 5 |
unread_count 4 | stats_users 3 | metrics_api 0 | page_users_html 4.
Itemised users_default: BEGIN READ ONLY; select count(*) from directory_user; page select; filtered count; COMMIT (sixth line not itemised).
The search draw omits the filtered count: Spring Data skips the count query when the first page is under-full.

## GEN-6 re-check (lead, 2026-12-12 ~13:11 UTC, harness restarted on the same database)
Tool: tools/stats-check.js. Sign in, wait for network idle plus 1.5 s, then load /users, /servers, /users, /projects, /users,
recording /api/ requests per navigation. Raw output: stats-check.out.
Result: every /users load issues GET /api/v1/stats/users exactly once (3 of 3 loads); /servers issues stats/servers once.
The "stats/users x2" in the page survey above was a capture artifact: pages.js waits only for the `load` event after sign-in,
so the landing /users page's still-pending stats response was recorded against the first surveyed page (also /users).
GEN-6 duplicate claim refuted; the layout-wide unread-count and changelog calls remain (Informational).
## OPS-3: SerialGC against G1 under load (W3.4, measured during remediation)

Measured on the isolated runtime harness only: localhost, the test and demo profiles,
synthetic directory data (3,000 people and 1,000 servers), H2. Each run drove the same nine
scenarios at concurrency 1, 10 and 50 for 12 seconds each (`run-load.sh`).

- **Collectors.** The first run used SerialGC, which the JVM picks by itself in a 1,536 MiB
  container (reproduced earlier inside a cgroup). The second used G1.
- **Heap.** Gradle's test task fixed the heap at 1 GiB in both runs, so the comparison is of
  collectors at the same heap. The 75% against 65% sizing was not measured directly.
- **Instruments.** GC logging (`-Xlog:gc*`), Native Memory Tracking and `ps` RSS at the end
  of the load.
- **Environment.** A 4-CPU, 16 GB container with no cgroup memory limit. The test profile
  logs `com.winllc.certalert` at DEBUG, which adds allocation to both runs equally.

| | SerialGC | G1 |
|---|---|---|
| GC pauses | 1,681 | 698 |
| Total pause time | 15.4 s | 4.3 s |
| Median pause | 5.8 ms | 4.6 ms |
| p99 pause | 117.8 ms | 37.1 ms |
| Longest pause | 448.9 ms | 69.1 ms |
| Full collections | 10 | 0 |
| RSS at the end | 1,163,276 KB | 1,339,836 KB |
| NMT committed: total | 900 MB | 1,116 MB |
| NMT committed: heap | 526 MB | 680 MB |
| NMT committed: GC structures | 2 MB | 73 MB |
| NMT committed: metaspace | 163 MB | 163 MB |
| NMT committed: code | 112 MB | 91 MB |

Request latency was mixed between the runs and noisy at this length (12 s per scenario).
G1 was faster on the certificates API at concurrency 10 and 50, and on the post-quantum
page at concurrency 50. SerialGC was faster on the people table at concurrency 10 and 50.
The raw lines are in the scratch area (`load-serial.txt`, `load-g1.txt`) and are not
repeated here. Throughput is not the reason for the change. The longest pauses are, and so
is the memory G1 needs beyond the heap, about 280 MB over a 1 GB heap: at 75% of 1,536 MiB
(1,152 MiB of heap), heap plus overhead would approach the limit.

Chosen: `-XX:+UseG1GC -XX:MaxRAMPercentage=65.0 -XX:MaxMetaspaceSize=256m
-XX:MaxDirectMemorySize=128m -XX:+ExitOnOutOfMemoryError -XX:+HeapDumpOnOutOfMemoryError
-XX:HeapDumpPath=/tmp`. The G1 run above used the metaspace and direct-memory caps. Peak
metaspace was 163 MB committed. A local check confirmed that the heap dump is written
before ExitOnOutOfMemoryError ends the process.

Not measured:
- RSS inside a real 1,536 MiB cgroup at 65% (no container engine in this environment);
- a full sweep against a large directory, and PDF exports, under the new options.

`TESTING_AND_BENCHMARK_PLAN.md` B2/B6 describe how to take both.
