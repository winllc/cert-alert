# Performance report

Scope: cert-alert at commit `6c83737` (tag `v0.0.8`). This report covers backend request paths, database queries
and indexes, the browser-to-API call pattern, memory and concurrency. Frontend asset delivery is summarised here and
written up in full in [FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md) (FE-10). Findings homed in other documents
are referred to by ID and home document only:
[SECURITY_REPORT.md](SECURITY_REPORT.md), [BUG_REPORT.md](BUG_REPORT.md),
[ARCHITECTURE_REVIEW.md](ARCHITECTURE_REVIEW.md).

Contents

1. Scope, environment and method
2. Profiling and benchmark results
3. Findings (3.1 Backend, 3.2 Database, 3.3 Network/API, 3.4 Memory and concurrency)
4. Cross-layer analysis
5. Unverified performance hypotheses
6. Recommended optimisations, prioritised

---

## 1. Scope, environment and method

### 1.1 What the numbers are, and what they are not

All measurements in this report come from **one 4 vCPU / 16 GB (15 GiB) container**. The application, the PostgreSQL
database and the load generator all ran in that container and competed for the same four CPUs. The data was
**synthetic**: about 3,000 users, 1,000 servers and 6,143 cached certificates for the page, request and load
measurements, and a scaled copy of the users table with 201,268 rows for the query plans. **Absolute numbers are
indicative lower bounds, not production capacity.** They are useful for comparing one request type with another, and
one query plan with another, on the same machine. They are not a sizing guide.

Two things pull the other way, so the numbers should not be over-read in either direction. The application reached
PostgreSQL over loopback, with no network hop. The directory was the in-process demo LDAP server, which answers
immediately.

| Item | Value |
|---|---|
| Host | 4 vCPU / 15 GiB container, shared by the application, PostgreSQL and the load generator |
| JVM | OpenJDK 21.0.13. This was the Gradle test JVM, not the container image's `JAVA_OPTS`, so the GC and heap ergonomics of OPS-3 were not in play |
| Database | PostgreSQL 16.15, local and throwaway; HikariCP pool of 10 |
| Application | HEAD `6c83737` in a scratch worktree, run as a test harness on port 18080, management port 18081 |
| Profiles and data | `test` + `demo` (test licence, generated directory): 3,000 people + 1,000 servers + 4 demo accounts = 4,007 entries; 6,143 cached certificates; LDAP page size 500, batch size 200 |
| Scaled data (query plans only) | Throwaway database `scale`: `directory_user` replicated to 201,268 rows (67 copies of the demo rows with unique dn/uid/email). Selectivity is therefore artificial |
| Browser | Chromium through Playwright, signed in as the demo administrator |

### 1.2 Method

1. **Static review.** Ten reviewers read the code slice by slice (PQX, OPS, NOTIFY, SEC, WEB, OUT, AUD, DB, FE, SYNC).
   The lead auditor merged duplicates, re-rated some findings and added GEN-* findings. Where the register changed a
   severity or confidence, this report uses the register's rating.
2. **Baseline tests.** The full suite ran on H2 (1,255 passed, 0 failed, 2 skipped, 4 m 55 s) and on PostgreSQL 16.15
   (1,256 passed, 0 failed, 1 skipped, 4 m 43 s).
3. **Runtime harness.** The lead ran the application from a throwaway test class in the scratch worktree. It was
   **not committed to the repository** and is not part of it. Its shape, for reproduction:

   ```java
   // Throwaway: scratch worktree only. Serves the app on a fixed port until a stop file appears.
   @SpringBootTest(
           webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
           properties = {
               "server.port=18080",
               "server.ssl.enabled=false",
               "cert-alert.demo.people=${harness.people:3000}",
               "cert-alert.demo.servers=${harness.servers:1000}",
               "cert-alert.ldap.page-size=500",
               "cert-alert.ldap.batch-size=200",
               "spring.jpa.properties.hibernate.generate_statistics=true",
               "management.server.port=18081",
               "management.endpoints.web.exposure.include=health,metrics,prometheus"
           })
   @ActiveProfiles({"test", "demo"})
   class RuntimeHarnessTest {
       @Test
       void serveUntilStopped() throws Exception { /* sleep until a stop file exists */ }
   }
   ```

   It ran against a local PostgreSQL 16.15 database.
4. **Page metrics.** A Playwright script, signed in as the demo administrator, recorded TTFB, DOMContentLoaded, LCP,
   request counts, JS heap, DOM nodes, event listeners and the API calls each page made on load.
5. **Static assets.** `curl` recorded sizes, compression, caching headers and revalidation behaviour.
   Playwright Resource Timing recorded the transfer per navigation.
6. **SQL per request.** PostgreSQL statement logging (`log_statement`) during single requests. It was off during the
   load runs.
7. **Load test.** A closed-loop Node script (`load2.js`, also throwaway) ran N concurrent clients for 12 s per run. Each
   client replayed a captured request with the demo administrator's session cookie and CSRF header. There were 9
   scenarios at concurrency 1, 10 and 50: 27 runs, 0 errors.
8. **Query plans.** `EXPLAIN (ANALYZE, BUFFERS)` on the scaled copy, for each statement of a users-table draw. The
   remediation experiment added 8 `pg_trgm` GIN indexes on `lower(col)` and re-ran the plans.
9. **Targeted probes.** Requests built to confirm specific findings: WEB-1, WEB-2 (including a duplicate-column
   amplification probe), WEB-10, NOTIFY-1 end to end, FE-1 and FE-2. The OUT-1 crash harness was also re-run.

CPU, heap, GC, thread and connection-pool utilisation were **not recorded** during any run. Section 2.8 lists what was
not measured and how to measure it.

---

## 2. Profiling and benchmark results

### 2.1 Page metrics and startup (Playwright, PostgreSQL, demo administrator)

| path | TTFB ms | DCL ms | LCP ms | requests | JS heap KB | DOM nodes | listeners | API calls on load |
|---|---|---|---|---|---|---|---|---|
| /users | 15 | 134 | 124 | 24 | 2560 | 2670 | 115 | stats/users x2, changelog, unread-count, projects, datatables/users |
| /servers | 25 | 165 | 124 | 24 | 2576 | 2541 | 115 | changelog, projects, unread-count, stats/servers, datatables/servers |
| /certificates | 26 | 183 | 184 | 21 | 2237 | 2595 | 50 | unread-count, changelog, admin/reports, saved-views, certificates?page=0&size=50 (54 KB) |
| /projects | 22 | 133 | 132 | 18 | 2152 | 747 | 34 | unread-count, projects |
| /metrics | 18 | 144 | 156 | 18 | 2165 | 1664 | 32 | unread-count, metrics |
| /notifications | 20 | 123 | 124 | 19 | 2178 | 895 | 41 | settings, unread-count, notifications, allowed-dns |
| /pqc | 216 | 424 | 336 | 20 | 2605 | 4203 | 115 | changelog, unread-count, datatables/pqc/certificates |
| /admin | 17 | 109 | 116 | 21 | 2180 | 977 | 38 | changelog, unread-count, revocation, server-attributes, audit/summary |
| /admin/integrations | 18 | 113 | 124 | 22 | 2174 | 1117 | 38 | 6 calls |
| /admin/email-templates | 15 | 115 | 196 | 21 | 2541 | 1249 | 39 | 5 calls |
| /admin/audit | 24 | 125 | 144 | 21 | 2233 | 2289 | 44 | 5 calls |
| /admin/license | 28 | 132 | 136 | 17 | 2150 | 1115 | 33 | unread-count |

What the table shows:
- **Server render time is small everywhere except `/pqc`.** TTFB is 15-28 ms on every page except `/pqc`, where it is
  216 ms. `/pqc` also has the largest DOM (4,203 nodes) and the latest DCL (424 ms). Nobody profiled why `/pqc` is
  slower (section 5).
- **DOMContentLoaded is 109-183 ms and LCP 116-196 ms**, apart from `/pqc` (DCL 424 ms, LCP 336 ms). These are
  unthrottled desktop figures on loopback. Throttled-device figures were not measured (section 2.8).
- **Every page asks for the unread count.** The pages whose calls were itemised also ask for the changelog status,
  apart from `/projects`, `/metrics`, `/notifications` and `/admin/license`. `/users` asks for its stats twice (GEN-6).
- There were no console errors, page errors, failed requests or duplicate element ids on any page.

Startup and sweep (harness log):
- Context start took 23.0 s in the test JVM, including Flyway on an empty PostgreSQL database.
- The demo's first sweep took about 5.2 s for 4,007 entries (LDAP, parse, PostgreSQL), about 770 entries/s. This was
  a first sweep, so it was mostly inserts. A re-sweep of an unchanged directory, which is where DB-2's write
  amplification shows, was not timed.

Interaction lifecycle (Playwright):
- Typing 6 characters into the users search at 120 ms per character produced **1 request**, so the 400 ms
  `searchDelay` works.
- After 40 `ajax.reload` and paging draws on /users, /servers and /pqc, listener and DOM node counts stayed flat. The
  heap grew by about 400 KB and then plateaued, so there is no per-draw leak.
- After 10 navigations between /servers and /users, heap and listeners were back at baseline.
- Toggling a row's detail on /users 20 times (two clicks each) moved listeners from 115 to 145, nodes from 2,673 to
  2,802 and heap from 2,564 to 4,127 KB. The lead's notes mark this "investigating". The cause is not established and
  it is not rated as a finding (section 5).

### 2.2 SQL statements per request

The lead captured statement counts with the PostgreSQL statement log for users-table draws. The other rows come from
code reading, as marked. They give the query shape, not a measured count.

| Request | Statements per request | Source |
|---|---|---|
| `POST /api/v1/datatables/users?hideExpired=true`, default draw | **6**, including **2 counts**: the unfiltered `select count(*) from directory_user` (GEN-7) and the filtered count | Lead statement-log capture (register, GEN-7) |
| `POST /api/v1/datatables/users`, global search draw | **5**. The page query carries 8 OR'd `lower(col) like ? escape '~'` predicates (DB-6) | Lead statement-log capture |
| `POST /api/v1/datatables/servers` and `/api/v1/datatables/pqc/certificates` | Same library path: total count, page query, and the page's count query | Library bytecode (DB.md); not counted |
| Servers draw filtered by `pocUserId` (contact of a person) | Each of those statements carries `EXISTS ... lower(contacts) IN (...)` OR `EXISTS ... lower(contact.email) IN (...)` (DB-6, contact-filter part) | Code reading; not EXPLAINed |
| `GET /api/v1/audit/summary` (every load of `/admin`) | 6 aggregates: `count(*)`, two range counts, `count(distinct actor)`, `min`, `max` (AUD-6) | Code reading |
| `GET /api/v1/notifications/allowed-dns` (every load of `/notifications`) | 2 full-table counts with per-row string functions and a leading-wildcard LIKE, once per base (NOTIFY-11) | Code reading |
| `/servers/{id}` page, PQC fragments | `PqcViews.server(serverId)` runs twice: the certificates, counts and tests for the server, each time (PQX-8) | Code reading |
| Project member, admin or server add/remove | Loads the whole collection to add or remove one join row (WEB-13) | Code reading |

**Library behaviour (from the bytecode of spring-data-jpa-datatables 8.0.0).** `DataTablesRepositoryImpl.findAll`
first calls `count()` (or `count(preFilteringSpec)`) for `recordsTotal`. It returns early when that is 0. Otherwise it
calls Spring Data's `findAll(Specification, Pageable)`, which runs the page query and the page's count query, and takes
`recordsFiltered` from `Page.getTotalElements()`. The search draw issued 5 statements and the default draw 6. That fits
Spring Data's paged read, which does not run the count query when the first page comes back with fewer rows than were
asked for. The capture did not itemise which statement the search draw omitted. Section 2.5 shows why this matters.

To reproduce per-request counts for other endpoints, see section 2.8. (The harness already enables Hibernate
statistics, which log JDBC statement counts per session.)

### 2.3 Load test (lead, 2026-12-12, about 12:40-12:47 UTC)

Environment: the harness application (profiles `test` + `demo`; about 3,000 users, about 1,000 servers and 6,143
cached certificates; PostgreSQL 16.15 local; Hikari 10). It ran in a 4 vCPU / 16 GB container shared by the
application, the database and the load generator, so absolute numbers are a lower bound and do not represent
production hardware. Tool: `load2.js`, a closed-loop script with N concurrent clients and 12 s per run. It replays a
captured request with the demo administrator's session and CSRF header. Statement logging was off during the runs.
All 27 runs had 0 errors.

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

Observations (lead):
- The search draw sustains about 38% of the default draw's throughput at c=50, at about 3x its median latency, even
  at 3,000 rows.
- The server-rendered /users page saturates at about 330-340 rps, below every JSON endpoint. Its cause (Thymeleaf
  layout rendering, licence/advice work per page) was not profiled.
- CPU, heap, GC and pool utilisation during the runs were not recorded (no JFR or async-profiler run).

Further reading of the same table (no new measurements):
- From c=10 to c=50, throughput rises little for every scenario, and p50 rises roughly in proportion to concurrency.
  That is what a saturated resource looks like. Which resource saturated was not recorded: the application's CPU,
  PostgreSQL, or the load generator on the same four CPUs.
- At c=1 the search draw's median is about twice the default draw's (12.2 vs 5.8 ms) at only 3,000 rows. At 201,268
  rows the gap grows by orders of magnitude (section 2.5).
- `page_users_html` does not scale past c=10 (341 rps at c=10, 329 rps at c=50). Every JSON scenario still gains
  throughput between c=10 and c=50. HTML rendering is the lowest ceiling measured (section 5).
- `unread_count` and `stats_users` are the cheapest calls measured. GEN-6's redundant calls cost little per call; they
  matter through their volume and round trips.

### 2.4 Request amplification probe: duplicated DataTables columns (WEB-2)

The lead sent sequential single requests to `POST /api/v1/datatables/users` (3,004 rows, global search `'zzq'`), each
with N extra duplicated `dn` columns. WEB-2 is homed in [SECURITY_REPORT.md](SECURITY_REPORT.md) and is now rated High /
Confirmed.

| Extra duplicated `dn` columns | Body | Status | Time |
|---|---|---|---|
| 0 | 2 KB | 200 | 71 ms |
| 1,000 | 106 KB | 200 | 1,361 ms |
| 5,000 | 524 KB | 200 | 7,038 ms |
| 20,000 | 2 MB | 200 | 26,861 ms |

The cost is roughly linear, about 1.3 ms per extra column. Nobody profiled whether the time goes to Hibernate SQL
rendering or to PostgreSQL. Any signed-in role can send this, auditors included. Each request holds a Tomcat thread
and, while its queries run, a pooled connection. The register estimates from this measurement that about 10 such
requests in parallel would occupy the default 10-connection pool. Section 4.1 places this in the table-draw chain.

### 2.5 Scaled EXPLAIN (lead)

Throwaway database `scale`. `directory_user` was replicated to 201,268 rows (synthetic: 67 copies of the demo rows with
unique dn/uid/email), so selectivity is artificial. PostgreSQL 16.15, `EXPLAIN (ANALYZE, BUFFERS)`.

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

Index cost: the 8 GIN indexes take 50 MB for a 58 MB table and took 6.0 s to build. Their write overhead on sweep
UPDATEs was not measured.

Lead's interpretation: at about 200k rows a search draw costs about 12 + 490 + 181 = **~680 ms of database time** for a
rare term, against **~40 ms** for a default draw (A + B + C = 12.1 + 4.9 + 21.6 ms). It holds one pooled connection for
that time. Trigram indexes cut rare- and selective-term draws by 1-3 orders of magnitude. They do not help very
unselective terms, and they roughly double the table's on-disk footprint.

How to read the plans:
- **D is the expensive statement.** With no usable index for the OR'd `LIKE '%term%'` predicates, the planner walks
  `idx_directory_user_earliest_expiry` in sort order and tests every row: 182,391 shared buffer hits. It is looking
  for 25 matches that do not exist. A common term (G) is cheap, because the first 25 matches turn up early in the walk.
  This is a worst-case shape: **the rarer the term, the slower the page query**.
- **The counts (C, E, H) are parallel sequential scans.** In the plans they run as a leader plus two workers
  (`loops=3`). Concurrent searches therefore compete for the four CPUs as well as for connections.
- **Trigram indexes fix the rare and selective cases** (D 490.2 to 0.32 ms; E 181.5 to 0.20 ms; the 'novak' count
  157.8 to 7.0 ms). They cost a little on a selective page (6.9 to 9.2 ms). They do not change the plan for a
  two-letter common term (H: the planner keeps the sequential scan, 110.1 to 79.0 ms).
- **The ~680 ms figure assumes all three statements run.** A, D and E were timed one at a time on an idle database,
  and the lead's figure is their sum. The search draw issued 5 statements, not 6 (section 2.2). A rare-term search
  that matches nothing returns an under-full first page, for which Spring Data normally skips the count query. So
  that draw may not run E at all, and its database time would be closer to A + D (about 502 ms). The page query D
  dominates either way. Section 4.1 carries both bounds.
- **Deep paging is bounded.** OFFSET 9,975 costs 11.0 ms (F). `PageLimits.DEEPEST_ROW` (10,000) caps how deep a table
  page may start. At 3,000 rows, `users_deep_page` performed like a default draw.

### 2.6 Frontend transfer (summary)

Static assets, measured with curl and Resource Timing. FE-10 is written up in full in
[FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md), where the register re-rated it to Medium / Confirmed.
- No asset is compressed (no `Content-Encoding`; `server.compression` is off).
  - `tabler.min.css`: 635,394 B (79,895 B gzipped).
  - `dataTables.js`: 436,374 B (109,475 B gzipped). It is the unminified build, although the webjar ships
    `dataTables.min.js` (121,932 B).
  - `tabler.min.js` 135,181 B; `jquery.min.js` 78,748 B; `directory-table.js` 28,768 B; `app.css` 20,046 B.
- Every static asset is sent with `Cache-Control: no-cache` and an ETag, but no Last-Modified. `If-None-Match`
  returns 304. Each warm navigation therefore makes **18-20 conditional revalidation requests**: 20 on /servers (49 KB
  transferred), 18 on /certificates (82 KB).
- A cold login page transfers 692 KB (5 resources). The first page after login transfers 765 KB (22 resources, 7 of
  them revalidated).

### 2.7 Other runtime confirmations relevant to performance and memory

- **NOTIFY-1, end to end.** Harness JVM with `-Xmx1g` and without `-XX:+ExitOnOutOfMemoryError`, demo administrator
  session. A preview of `<p>hello</p>` returned 200 in 0.070 s. A preview of the reviewer's 1,465-byte template returned
  HTTP 500 in 0.788 s, and the log showed `OutOfMemoryError: Java heap space`. With the shipped
  `-XX:+ExitOnOutOfMemoryError`, the JVM would have terminated. (Homed in [SECURITY_REPORT.md](SECURITY_REPORT.md).)
- **OUT-1.** The lead re-ran the reviewer's crash harness: a 288-byte certificate made a `-Xmx1g
  -XX:+ExitOnOutOfMemoryError` JVM terminate ("Requested array size exceeds VM limit"). (Homed in
  [SECURITY_REPORT.md](SECURITY_REPORT.md).)
- **SYNC-11.** Refuted on PostgreSQL. The V43 `lower(dn)` indexes exist in the harness database (section 3.2).

### 2.8 Measurements not performed

The following were **not measured**. Each entry gives a procedure that reproduces it on the same harness (application
on :18080, management and Prometheus on :18081, PostgreSQL local), or on the container image where the question is
about the shipped JVM settings. `<pid>` is the application JVM (`jcmd -l` lists it; under the harness it is the Gradle
test worker).

| Not measured | Why it matters | How to obtain it |
|---|---|---|
| CPU profile | Shows where the time goes in the HTML ceiling (about 330-340 rps), the `/pqc` TTFB and the WEB-2 duplicate-column cost | JFR: `jcmd <pid> JFR.start name=load duration=120s filename=run.jfr settings=profile` at the start of a load run. Or start the JVM with `-XX:StartFlightRecording=duration=120s,filename=run.jfr,settings=profile`, then `jfr view hot-methods run.jfr`. async-profiler: `asprof -d 60 -e cpu -f cpu.html <pid>`, and `-e wall` to see threads blocked on JDBC or LDAP |
| Allocation profile | Allocation rate per request type (DataTables DTO mapping, Thymeleaf, JSON) | Same JFR recording: `jfr view allocation-by-class run.jfr`. Or `asprof -d 60 -e alloc -f alloc.html <pid>` |
| GC logs and pause times | OPS-3 predicts SerialGC at the default 1536Mi limit, with stop-the-world pauses of a heap of about 1.1 GiB | Run the image with the shipped flags under a memory limit: `docker run --memory=1536m -e JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError -Xlog:gc*,safepoint:file=/tmp/gc.log:time,uptime,level,tags" <image>`. Drive load, then read pause durations from `gc.log`. `jstat -gcutil <pid> 1000` during the run. `java -XX:MaxRAMPercentage=75.0 -XX:+PrintFlagsFinal -version \| grep -E 'Use(Serial\|G1)GC\|MaxHeapSize'` inside the same cgroup confirms the ergonomics |
| Heap utilisation under load | Headroom for PQX-5 listings, exports and the CRL cache (OUT-2) | `jcmd <pid> GC.heap_info` before, during and after a run. `jcmd <pid> GC.class_histogram \| head -40` at peak. For RSS against the container limit (OPS-3): start with `-XX:NativeMemoryTracking=summary`, then `jcmd <pid> VM.native_memory summary`, and compare with `docker stats` / `kubectl top pod` |
| Hikari pool utilisation | Confirms or refutes the pool-saturation arithmetic in section 4 (rare-term searches, WEB-2, SEC-2, NOTIFY-3) | Sample once a second during each load run: `curl -s localhost:18081/actuator/prometheus \| grep -E '^hikaricp_connections_(active\|idle\|pending\|timeout_total)'`, plus the `hikaricp_connections_acquire_seconds` and `hikaricp_connections_usage_seconds` histograms. Single value: `curl -s localhost:18081/actuator/metrics/hikaricp.connections.active` |
| Thread utilisation | Tomcat thread saturation versus pool waits | `jvm_threads_states_threads` from `/actuator/prometheus`. For `tomcat_threads_busy_threads`, set `server.tomcat.mbeanregistry.enabled=true` in the harness. `jcmd <pid> Thread.print` three times, 5 s apart, at peak |
| p99 under sustained load (more than 12 s) | 12 s runs hide GC pauses, pool-wait tails and autovacuum | `node load2.js http://localhost:18080 scen-users_search.json 50 600` (10 minutes), and the same for `users_default` and `page_users_html`. Record JFR and Hikari metrics alongside. The script keeps every latency in memory, which is fine at these rates |
| Multi-instance runs | Session store, ShedLock and pool behaviour with replicas sharing one database | Two application instances with distinct `server.port` and `management.server.port`, the `postgres` profile (JDBC sessions) and one PostgreSQL, behind a round-robin proxy (HAProxy or an nginx upstream). Run the load through the proxy and sample Hikari metrics on both. Watch `select name, lock_until, locked_by from shedlock` while a sweep runs |
| Slow-LDAP fault injection | SEC-2 predicts pool exhaustion when the directory accepts connections but stops answering | Put toxiproxy in front of the directory: `toxiproxy-cli create -l 127.0.0.1:28390 -u 127.0.0.1:18390 ldap`. Point `spring.ldap.urls` at `ldap://127.0.0.1:28390`. Configure group mapping (`cert-alert.security.groups.admin` non-empty) so `DirectoryGroups` reads on a cache miss. Add `toxiproxy-cli toxic add -t latency -a latency=20000 ldap`, or a black hole with `-t timeout -a timeout=0`. Sign in more distinct users than the pool size and sample `hikaricp_connections_pending` and `/actuator/health/readiness`. A plain black hole without toxiproxy: `iptables -I INPUT -p tcp --dport 18390 -j DROP`. `tc netem` on `lo` would also delay PostgreSQL, so avoid it |
| DB-outage fault injection | OPS-1 (database in readiness), SYNC-6 (lock renewal) and outbox behaviour during a failover | toxiproxy in front of PostgreSQL (`toxiproxy-cli create -l 127.0.0.1:25432 -u 127.0.0.1:5432 pg`; point the JDBC URL at 25432), then `toxiproxy-cli toggle pg` for 5-30 s during a sweep. Or `pg_ctl -D <datadir> stop -m fast`, then `start`. Record readiness, `JobLocks` log lines and job outcomes |
| Browser INP/LCP on throttled devices | Desktop loopback figures (section 2.1) hide the cost of the 18-20 revalidations and 436 KB of unminified JS on slow links | Playwright with a CDP session: `Network.emulateNetworkConditions` (for example `latency: 150`, download and upload throughput set) and `Emulation.setCPUThrottlingRate {rate: 4}`. Use `browser.newContext({bypassCSP: true})`, so that `page.addInitScript` can inject `web-vitals` (`onLCP`, `onINP`) despite `script-src 'self'`. Drive typing in the table search and row expansion for INP |
| Lighthouse | A standard, comparable page score | `npx lighthouse http://localhost:18080/users --only-categories=performance --preset=desktop --extra-headers=./cookie.json --output=json --output=html --output-path=./lh-users`. `cookie.json` holds a test session cookie; do not commit it. Repeat without `--preset=desktop` for mobile throttling |
| Trigram write overhead | DB-6's remediation adds 8 GIN indexes to a table the sweep rewrites (DB-2) | On the `scale` database, with and without the trigram indexes: note `select pg_current_wal_lsn()`, then run `update directory_user set last_synced_at = now() where id in (select id from directory_user order by id limit 20000)` with `\timing on`, then `select pg_wal_lsn_diff(pg_current_wal_lsn(), '<before>')` |
| Sweep write volume (DB-2) | Every certificate and entry row is rewritten on every sweep, even when nothing changed | Before and after a second sweep of an unchanged directory: `select relname, n_tup_upd, n_tup_hot_upd from pg_stat_user_tables where relname in ('cached_certificate','directory_user','directory_server')`, with the `pg_current_wal_lsn()` difference. The Hibernate statistics already enabled in the harness give the UPDATE count per session |
| Per-request SQL for other endpoints | Section 2.2 has measured counts only for the users draws | `alter database <db> set log_statement = 'all'` (new connections), one request per endpoint, then reset. Or read the per-session JDBC statement counts that Hibernate statistics log in the harness. Under load: `pg_stat_statements` (needs `shared_preload_libraries`) |
| Query plans for the other suspected queries | DB-7, SYNC-13, AUD-6, NOTIFY-11, the DB-6 contact filter | See section 5 for each statement and the data needed |

---

## 3. Findings

This report is the home document for the findings below. Each is written in the full 20-field format. Within each
subsection, findings are ordered by severity, then by ID. Where the lead auditor's register changed a rating, the
register's rating is used.

| ID | Title (short) | Severity | Confidence | Section |
|---|---|---|---|---|
| PQX-8 | Project page aggregates every project; server page computes its PQC section twice | Low | High confidence | 3.1 |
| WEB-13 | Adding or removing one project member, admin or server loads the whole collection | Low | High confidence | 3.1 |
| DB-6 | Non-sargable 8-column `'%term%'` search with no trigram index; `lower()` on pre-lowercased contact columns | Medium | Confirmed (contact-filter part: Potential) | 3.2 |
| AUD-6 | Audit queries scale poorly on a large trail (also reported as WEB-6) | Low | High confidence | 3.2 |
| DB-7 | Export keyset predicate is OR-shaped; chunked exports can be quadratic | Low | Potential | 3.2 |
| DB-10 | Outbox status transitions rewrite multi-megabyte rows in full | Low | High confidence | 3.2 |
| GEN-7 | Every DataTables draw also counts the whole table | Low | Confirmed | 3.2 |
| NOTIFY-11 | Every visit to the notifications page runs two unindexed full-table counts | Low | High confidence | 3.2 |
| SYNC-13 | `status <>` in the hourly refresh query re-scans all expired certificates | Low | Potential | 3.2 |
| SYNC-11 | Case-insensitive DN fallback on ignored changelog changes (refuted on PostgreSQL) | Informational | Refuted on PostgreSQL; applies to H2 only | 3.2 |
| SEC-2 | LDAP reads on the request thread inside a DB transaction; a directory brown-out can exhaust the pool (also reported as DB-4) | Medium | High confidence | 3.3 |
| GEN-6 | `/users` loads its stats twice; every layout page calls unread-count and changelog | Low | Confirmed | 3.3 |
| NOTIFY-3 | Alert delivery holds the committed transaction's connection while each channel opens a second one | Medium | Potential | 3.4 |
| OPS-3 | Default Helm memory limit selects SerialGC and leaves about 384 MiB outside the heap; no heap dump or JFR | Medium | Confirmed (GC and heap figures); Potential (OOMKill) | 3.4 |
| PQX-5 | PQC entity listings load every server, person, project and organisation profile, unpaged | Medium | High confidence | 3.4 |
| AUD-9 | Chain-head lock has no lock timeout, and the whole persistence context is flushed while holding it | Low | Potential | 3.4 |
| AUD-13 | One-time chaining of pre-V18 history runs in one transaction under the lock and keeps every line in memory | Low | Potential | 3.4 |

## 3.1 Backend performance findings

### PQX-8: Each project page aggregates every project, and each server page computes the server section twice

| Field | Value |
|---|---|
| 1. ID | PQX-8 |
| 2. Title | Each project page aggregates every project, and each server page computes the server section twice |
| 3. Category | Performance (backend / database) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/pqc/PqcReportService.java:568-576, 591-595`; `src/main/java/com/winllc/certalert/pqc/web/PqcViews.java:33-34, 41-42`; `src/main/resources/templates/fragments/pqc.html:130, 149, 226`; `src/main/resources/templates/server-detail.html:52, 110` |
| 7. Class / method / plugin | `PqcReportService.project(Long)`, `PqcReportService.server(Long)`; `PqcViews` (the `@pqcViews` bean Thymeleaf calls); fragments `serverReadiness` and `serverEndpointTest` |
| 8. Description | `project(projectId)` runs `projectServerProfiles()` and `projectMemberProfiles()`, which are grouped over **all** projects. It combines them and then filters the result to the one requested id. `server(serverId)` loads every certificate the server holds (`findForServer`) plus counts and endpoint tests. Two fragments on the same server page call it (`serverReadiness` at `pqc.html:130` and `serverEndpointTest` at `pqc.html:149`), and nothing caches the result for the request, so the work is done twice. |
| 9. Root cause | Fleet-wide grouped queries are reused for single-entity views. `PqcViews` is a singleton that templates call directly, and it does not memoise per request. |
| 10. Conditions to reproduce | Open `/projects/{id}` on an installation with many projects, or `/servers/{id}`, with the PQC (`risky-names`) feature licensed. Watch the SQL log: the grouped profile queries span every project, and the server queries run twice. |
| 11. Affected execution path | `GET /projects/{id}` → template → `@pqcViews.project(id)` → `PqcReportService.project` → `projectServerProfiles()` + `projectMemberProfiles()` → `combine` → filter to one id. `GET /servers/{id}` → `server-detail.html` → `fragments/pqc.html` `serverReadiness` and `serverEndpointTest` → `@pqcViews.server(serverId)` twice → `findForServer`, `countForServer`, `tests.findForServer`, twice. |
| 12. User-facing / operational impact | Project-page latency and database load grow with the whole fleet, not with the project shown. Server pages do their PQC work twice. |
| 13. Behaviour under increased load | The project page's cost scales with total project membership across all projects, times project-page views. The server page's cost is twice the server's certificate read, times server-page views. Neither was measured. |
| 17. Estimated effort | M (the server-page part alone is S) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A Hibernate statistics or query-count assertion on the project and server detail pages: the server section's queries run once per request, and the project queries are filtered by project id. |
| 20. Supporting evidence | Reviewer code reading (PQX.md), excerpts below. The detail pages were not in the lead's Playwright page set, so there is no runtime measurement. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/pqc/PqcReportService.java:591-595
public Section project(Long projectId) {
    List<EntityRow> profile = combine(
certificates.projectServerProfiles(), certificates.projectMemberProfiles(),
            p -> String.valueOf(p.getId()), p -> row("project", p, null, null))
            .stream().filter(row -> projectId.equals(row.id())).toList();

// src/main/resources/templates/fragments/pqc.html:130 and :149
// th:with="pqc=${@pqcViews.server(serverId)}"
// th:with="pqc=${@pqcViews.server(serverId)}, tests=${pqc != null} ? ${pqc.endpointTests()} : null"
```

**15. Recommended remediation** - Add repository variants of the project profile queries that filter by project id
in SQL (`... where p.id = :projectId group by ...`), and use them in `project(projectId)`. Compute the server section
once per request: either put it in the controller's model and pass it to both fragments, or memoise it in `PqcViews`
for the current request, as sketched below.

**16. Proposed code change**
```java
// PqcViews: memoise the server section for the current request (sketch).
public PqcReportService.Section server(Long serverId) {
    if (!licensing.shows("risky-names")) {
        return null;
    }
    RequestAttributes request = RequestContextHolder.getRequestAttributes();
    String key = PqcViews.class.getName() + ".server." + serverId;
    if (request != null && request.getAttribute(key, RequestAttributes.SCOPE_REQUEST)
            instanceof PqcReportService.Section held) {
        return held;
    }
    PqcReportService.Section section = reports.server(serverId);
    if (request != null) {
        request.setAttribute(key, section, RequestAttributes.SCOPE_REQUEST);
    }
    return section;
}
```

### WEB-13: Adding or removing a project member, admin or server loads the whole collection

| Field | Value |
|---|---|
| 1. ID | WEB-13 |
| 2. Title | Adding or removing a project member, admin or server loads the whole collection |
| 3. Category | Performance (backend / ORM) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/domain/Project.java:60-87, 105-135`; `src/main/java/com/winllc/certalert/service/ProjectService.java:137-149, 160, 180-194` |
| 7. Class / method / plugin | `Project.add` / `remove` / `promote` / `demote` and the server equivalents; `ProjectService.addMember`, `removeMember` and the admin and server methods |
| 8. Description | `members`, `admins` and `servers` are LAZY `@ManyToMany` sets. `project.add(user)` and `project.remove(user)` change the collection in memory, so Hibernate first loads every entity in it, only to add or remove one join-table row. Bulk UI operations repeat this once per call. |
| 9. Root cause | Join-table rows are changed by manipulating entity collections instead of by writing the row. |
| 10. Conditions to reproduce | A project with thousands of servers or members. Add or remove one, or run a bulk add, and count the statements. |
| 11. Affected execution path | `POST/DELETE /api/v1/projects/{id}/members/...` (and admins, servers) → `ProjectService.addMember` / `removeMember` → `Project.add` / `remove` → Hibernate initialises the collection (`SELECT` of every member) → `INSERT` or `DELETE` of one row in `project_user` (or `project_admin` / `project_server`). |
| 12. User-facing / operational impact | Each add or remove costs a load proportional to the project's size. Bulk changes to large projects are slow and hold a connection while they run. |
| 13. Behaviour under increased load | O(n) per add or remove in the project's collection size, and O(n x k) for a bulk change of k entries. Not load-dependent beyond that. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium. The audit decision (record only when a row was really added or removed) must move to the affected-row count. `remove(user)` also drops the user from `admins`, and the replacement must keep that. |
| 19. Validation / regression test | A Hibernate statistics test that asserts a constant query count for an add to a project of, for example, 5,000 members. Keep the existing behaviour tests: no duplicate rows, removal also demotes, audit only on change. |
| 20. Supporting evidence | Reviewer code reading (WEB.md); excerpt below. Not measured. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/domain/Project.java:59-65
@ManyToMany(fetch = FetchType.LAZY, cascade = {CascadeType.PERSIST, CascadeType.MERGE})
@JoinTable(
        name = "project_user", ...)
private Set<DirectoryUser> members = new LinkedHashSet<>();

// src/main/java/com/winllc/certalert/service/ProjectService.java:136-143
@Transactional
public void addMember(Long projectId, Long userId) {
    Project project = get(projectId);
    DirectoryUser user = users.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
    if (project.add(user)) {
        record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_JOINED, project);
    }
}
```

**15. Recommended remediation** - Write the join row directly with repository-level statements. Decide whether to
audit from the affected-row count. Use a portable "insert if absent" form, so the same statement works on PostgreSQL
and on H2 (tests, demo).

**16. Proposed code change**
```java
// ProjectRepository (sketch; same pattern for project_admin and project_server)
@Modifying
@Query(value = """
        insert into project_user (project_id, user_id)
        select :project, :user
        where not exists (select 1 from project_user where project_id = :project and user_id = :user)
        """, nativeQuery = true)
int addMember(@Param("project") long projectId, @Param("user") long userId);

@Modifying
@Query(value = "delete from project_user where project_id = :project and user_id = :user", nativeQuery = true)
int removeMember(@Param("project") long projectId, @Param("user") long userId);

// ProjectService.addMember
if (projects.addMember(projectId, userId) > 0) {
    record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_JOINED, project);
}
// removeMember must also delete from project_admin, as Project.remove does today.
```

## 3.2 Database performance findings

### DB-6: The contact filter wraps already-lowercased columns in lower(), so its indexes cannot be used; free-text searches use '%term%' with no trigram index

| Field | Value |
|---|---|
| 1. ID | DB-6 |
| 2. Title | The contact filter wraps already-lowercased columns in lower(), so its indexes cannot be used; free-text searches use '%term%' with no trigram index |
| 3. Category | Performance (database) |
| 4. Severity | Medium (register; the reviewer rated it Low) |
| 5. Confidence | Confirmed for the global search (lead EXPLAIN and load test). Potential for the contact-filter `lower()` part, which was not EXPLAINed. |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/repository/DirectorySpecifications.java:216-225, 228-241, 304`; `src/main/java/com/winllc/certalert/domain/ServerContact.java:92, 136`; `src/main/java/com/winllc/certalert/domain/DirectoryServer.java:204`; `src/main/java/com/winllc/certalert/web/DirectoryDataTablesController.java:156-168`; `src/main/java/com/winllc/certalert/web/DataTablesRequests.java:27, 32`; `src/main/java/com/winllc/certalert/inventory/CertificateSpecifications.java:102, 112, 136, 173` |
| 7. Class / method / plugin | DataTables global search (spring-data-jpa-datatables `SpecificationBuilder`) through `DirectoryDataTablesController.users` / `servers`; `DirectorySpecifications.scrapedContactIn`, `managedContactIn`, `pointOfContactLike`, `namedAsPointOfContactBy`; `CertificateSpecifications` (`q` filter and algorithm filters) |
| 8. Description | (a) **Global table search.** A DataTables search value becomes 8 OR'd `lower(col) like '%term%'` predicates on the users table (display_name, uid, email, title, employee_type, duty_organization, country_of_affiliation, dn). It goes into the page query and the count query, and none of the columns has a trigram index. (b) The certificate `q` filter (12 `lower(x) like '%t%'` columns, including joined owners) and `namedAsPointOfContactBy` are non-sargable in the same way. (c) **Contact filter.** "Servers this person is a contact for" (`pocUserId`, and `InventoryApiController:131`) uses `builder.lower(contacts).in(values)` and `builder.lower(contact.get("email")).in(values)`. Both columns are already stored lowercased, and the function call stops `idx_server_poc_value` and the `server_contact` email index from serving the lookup. It runs as EXISTS OR EXISTS in each of a draw's statements. (d) `lower(keyAlgorithm\|hashAlgorithm\|pqcKey) in (...)` bypasses the algorithm and PQC indexes. No `pg_trgm` or GIN index exists anywhere in the schema. |
| 9. Root cause | Defensive `lower()` on values that are normalised on write, and no trigram indexes for substring search. The trigram trade-off is documented only for `searchByIdentifier` (`DirectoryUserRepository.java:75-79`). |
| 10. Conditions to reproduce | Type a term into the users or servers table search, on a large table. Measured at 201,268 synthetic rows: a rare term (`'%smi%'`, 0 matches) gives the slowest page query. Even at 3,000 rows a search draw costs about twice a default draw at c=1, and about three times at c=50. |
| 11. Affected execution path | Search box → 400 ms debounce / `searchDelay` (one request per typing burst) → `POST /api/v1/datatables/users` → `DataTablesRequests.bounded` → `DataTablesRepositoryImpl.findAll` → `select count(*)` (GEN-7) → page `SELECT ... where (lower(display_name) like ? or ... 8 columns) and (certificate_status is null or certificate_status <> ?) order by earliest_expiry offset ? fetch first ?` → count query (when the first page is full) → row DTO → JSON. |
| 12. User-facing / operational impact | Measured at 201,268 rows: the rare-term page query takes 490.2 ms and its filtered count 181.5 ms, against 4.9 ms and 21.6 ms for a default draw. The lead's total is ~680 ms of database time per rare-term draw against ~40 ms (section 2.5 explains why it may be about 502 ms when the count is skipped). Each draw holds a pooled connection for that time. At 3,000 rows under load, search p50 is 127.9 ms against 41.5 ms for a default draw at c=50, at 360 rps against 944. Users see slow tables, and concurrent searches add pool pressure (section 4.1). Not a correctness issue. |
| 13. Behaviour under increased load | The rare-term page query walks the `earliest_expiry` index over every row, so its cost scales with table size. The counts are parallel sequential scans that scale with table size and use the leader plus two workers each. Every draw holds one pooled connection for its database time, so concurrent rare-term searches turn directly into pool occupancy and CPU contention. With `searchDelay`, typing adds one draw per burst, not one per key. |
| 17. Estimated effort | M (S for removing `lower()` from the contact filter; M for the trigram migration) |
| 18. Regression risk | Low for the `lower()` removal, after checking that older rows are lowercase. Medium for trigram indexes: measured 50 MB of indexes on a 58 MB table and a 6.0 s build; the write overhead on sweep UPDATEs is unmeasured (section 4.3); PostgreSQL-only migration. |
| 19. Validation / regression test | A PostgreSQL EXPLAIN test next to `PostgresMigrationTest` that asserts a BitmapOr of trigram index scans for a rare-term search, and an index scan for `pointOfContactOf`. Re-run the scaled EXPLAIN (section 2.5) and the `users_search` load scenario. Measure sweep duration and WAL volume with and without the indexes (section 2.8). |
| 20. Supporting evidence | Also reported as: the lead's search SQL capture (merged into DB-6). **Lead verification (register):** "EXPLAIN ANALYZE at 201,268 synthetic rows: rare-term search page 490 ms + filtered count 181 ms + unfiltered count 12 ms = ~680 ms DB time per draw vs ~40 ms default draw; 8 pg_trgm GIN indexes cut rare-term page/count to 0.3/0.2 ms and selective-term count 158 -> 7 ms, no help for unselective terms, cost 50 MB index on a 58 MB table. Load test at 3,000 rows: search draw p50 128 ms vs 41.5 ms default at c=50. The contact-filter lower() part of DB-6 remains Potential (not EXPLAINed)." Plan D: `Index Scan using idx_directory_user_earliest_expiry ... (actual rows=0 loops=1) Buffers: shared hit=182391 read=1359`. The search draw issues 5 statements (section 2.2). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/repository/DirectorySpecifications.java:221-224 (contact filter)
return builder.exists(subquery
        .select(builder.literal(1))
        .where(builder.equal(server, root), builder.lower(contacts).in(values)));
// :239-240
if (!values.isEmpty()) {
    matches.add(builder.lower(contact.get("email")).in(values));
```
```sql
-- Global search on the users table, as captured from the PostgreSQL statement log (column list elided)
select du1_0.id, ... from directory_user du1_0
where (lower(du1_0.display_name) like $1 escape '~' or lower(du1_0.uid) like $2 escape '~'
    or lower(du1_0.email) like $3 escape '~' or lower(du1_0.title) like $4 escape '~'
    or lower(du1_0.employee_type) like $5 escape '~' or lower(du1_0.duty_organization) like $6 escape '~'
    or lower(du1_0.country_of_affiliation) like $7 escape '~' or lower(du1_0.dn) like $8 escape '~')
  and (du1_0.certificate_status is null or du1_0.certificate_status<>$9)
order by du1_0.earliest_expiry offset $10 rows fetch first $11 rows only
-- $1..$8 = '%smi%', $9 = 'EXPIRED', $10 = 0, $11 = 25
```

**15. Recommended remediation** - (1) Compare the contact columns directly, since they are stored lowercased. If you
are unsure that older rows are lowercase, first run a one-off lowercasing backfill in batches. (2) On PostgreSQL, add
`pg_trgm` GIN indexes on `lower(col)` for every column the global search ORs together. Do it with a Java migration
that builds them `CONCURRENTLY`, in the style of V42/V43, and skips H2. All columns in the OR need an index, or the
BitmapOr plan is not available. Decide the footprint first: the measured cost was 50 MB of indexes for a 58 MB table.
Repeat for the servers table's searchable columns after checking `servers-table.js`. (3) Canonicalise the algorithm
filter values instead of applying `lower()` to the column. (4) A statement timeout for web requests (section 6)
bounds whatever cost remains, for example for very unselective terms, where trigram indexes did not help (H: 110.1 to
79.0 ms, sequential scan kept).

**16. Proposed code change**
```java
// DirectorySpecifications: the stored values are already lowercased; compare them directly.
.where(builder.equal(server, root), contacts.in(values)));
// ...
matches.add(contact.get("email").in(values));
```
```java
// src/main/java/db/migration/V45__Index_directory_search_trigram.java (sketch; PostgreSQL only)
public class V45__Index_directory_search_trigram extends BaseJavaMigration {

    private static final String[] USER_COLUMNS = {
        "display_name", "uid", "email", "title", "employee_type", "duty_organization", "country_of_affiliation", "dn"};

    @Override
    public boolean canExecuteInTransaction() {
        return false;
    }

    @Override
    public void migrate(Context context) throws Exception {
        Connection connection = context.getConnection();
        if (!connection.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres")) {
            return;
        }
        // Needs the privilege to create the extension; otherwise have the DBA create it first.
        execute(connection, "CREATE EXTENSION IF NOT EXISTS pg_trgm");
        for (String column : USER_COLUMNS) {
            String name = "idx_directory_user_trgm_" + column;
            if (invalid(connection, name)) {
                execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + name);
            }
            execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + name
                    + " ON directory_user USING gin (lower(" + column + ") gin_trgm_ops)");
        }
    }
    // invalid(...) and execute(...) exactly as in V43__Index_lowercase_dn
}
```

### AUD-6: Audit queries scale poorly on a large trail (a count per page, an unindexable LIKE over 100 KB lines, a distinct-count on an unindexed column)

| Field | Value |
|---|---|
| 1. ID | AUD-6 |
| 2. Title | Audit queries scale poorly on a large trail (a count per page, an unindexable LIKE over 100 KB lines, a distinct-count on an unindexed column) |
| 3. Category | Performance (database) |
| 4. Severity | Low |
| 5. Confidence | High confidence for the mechanism. The timings at scale need runtime validation. |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditStore.java:90-91`; `src/main/java/com/winllc/certalert/audit/AuditQuery.java:65-66`; `src/main/java/com/winllc/certalert/audit/AuditAdminController.java:170`; `src/main/java/com/winllc/certalert/web/AuditController.java:154-166`; `src/main/java/com/winllc/certalert/repository/AuditEventRepository.java:34-35`; `src/main/resources/static/js/admin.js:40-41, 56-58`; `src/main/resources/application.yml:868` |
| 7. Class / method / plugin | `AuditStore.search`; `AuditQuery.toSpecification` (free-text filter); `AuditAdminController` export; `AuditController.summary`; `AuditEventRepository.countDistinctActors` |
| 8. Description | Every page of `/admin/audit` uses `findAll(spec, pageable)`, which also runs a COUNT over the filtered set. The free-text filter is `lower(line) LIKE '%x%'` over a column of up to 100,000 characters, which needs a full scan. The export also counts first. `/api/v1/audit/summary` runs on every load of a page with `#audit-total`, including `/admin` (`admin.js:41`). It issues six queries: `count(*)`, two `countByOccurredAtAfter` (indexed), `count(distinct actor)` on a column with no index (V18 indexes `actor_id`, not `actor`), `earliest` and `latest`. None of this is cached, although `MetricsService` caches its own equivalent figures for a minute. |
| 9. Root cause | Offset paging with an exact total; substring search with no full-text or trigram index; an uncached summary with an aggregate on an unindexed column. |
| 10. Conditions to reproduce | An audit trail of millions of rows. Retention is off by default (`retention-days: ${ENS_AUDIT_RETENTION_DAYS:0}`). Open `/admin` or `/admin/audit`, or search the trail for text. |
| 11. Affected execution path | `admin.js:41` → `GET /api/v1/audit/summary` → `AuditController.summary` → 6 aggregate queries. `/admin/audit` search → `AuditStore.search` → page query + count; free text → `lower(line) like '%x%'`. Export → count, then stream. |
| 12. User-facing / operational impact | Slow admin pages and database load, with two sequential scans per summary view on the largest table. These queries compete for I/O with the chain-head writers. Administrators and auditors only. |
| 13. Behaviour under increased load | The cost per view scales linearly with the audit table's size, and that table grows without bound while retention is off. AUD-5 (homed in SECURITY_REPORT.md) lets unauthenticated traffic add rows at a high rate, which speeds the growth. The number of views is small (admin roles only), so table size, not request rate, is what scales the cost. |
| 17. Estimated effort | M (S for caching the summary) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A unit test that two summary calls within the TTL hit the repository once. A PostgreSQL performance test that seeds 1 million rows, asserts latency budgets and checks the plans for the summary, a paged search and a text search. |
| 20. Supporting evidence | Also reported as: WEB-6 ("Audit summary runs uncached full-table aggregates on every page view"). Reviewer code reading (AUD.md, WEB.md). In the harness, `/admin` called `audit/summary` on load (section 2.1; TTFB 17 ms on a small trail). Not measured at millions of rows (section 5). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/web/AuditController.java:155-166
@GetMapping("/audit/summary")
public AuditSummary summary(Authentication authentication) {
    requireAdministrator(authentication);
    Instant now = Instant.now(clock);
    return new AuditSummary(
            auditRepository.count(),
            auditRepository.countByOccurredAtAfter(now.minus(Duration.ofDays(1))),
            auditRepository.countByOccurredAtAfter(now.minus(Duration.ofDays(7))),
            auditRepository.countDistinctActors(),
            auditRepository.earliest(),
            auditRepository.latest());
}
// src/main/java/com/winllc/certalert/repository/AuditEventRepository.java:34-35
@Query("select count(distinct e.actor) from AuditEvent e")
long countDistinctActors();
// src/main/java/com/winllc/certalert/audit/AuditQuery.java:66
where.add(builder.like(builder.lower(root.get("line")), like(text)));
```

**15. Recommended remediation** - Cache the summary for a minute, as `MetricsService` does, and count distinct
`actor_id` (indexed) or drop that figure. Page the trail by keyset on `seq` (`seq < :before`) and return a `Slice`, so
no count is needed, or show an approximate count. Require a time range for free-text search, or add a `pg_trgm` GIN
index on `lower(line)` on PostgreSQL after weighing its size.

**16. Proposed code change**
```java
// AuditController (sketch): keep the summary for a minute.
private static final Duration SUMMARY_KEPT_FOR = Duration.ofMinutes(1);
private record KeptSummary(AuditSummary summary, long at) {}
private volatile KeptSummary keptSummary;

@GetMapping("/audit/summary")
public AuditSummary summary(Authentication authentication) {
    requireAdministrator(authentication);
    KeptSummary kept = keptSummary;
    if (kept != null && System.nanoTime() - kept.at() < SUMMARY_KEPT_FOR.toNanos()) {
        return kept.summary();
    }
    Instant now = Instant.now(clock);
    AuditSummary fresh = new AuditSummary(
            auditRepository.count(),
            auditRepository.countByOccurredAtAfter(now.minus(Duration.ofDays(1))),
            auditRepository.countByOccurredAtAfter(now.minus(Duration.ofDays(7))),
            auditRepository.countDistinctActorIds(),
            auditRepository.earliest(),
            auditRepository.latest());
    keptSummary = new KeptSummary(fresh, System.nanoTime());
    return fresh;
}

// AuditEventRepository: idx_audit_event_actor_id serves this one.
@Query("select count(distinct e.actorId) from AuditEvent e")
long countDistinctActorIds();
```

### DB-7: The export's keyset "following" predicate is OR-shaped, so reading 200k rows in 500-row chunks can be quadratic

| Field | Value |
|---|---|
| 1. ID | DB-7 |
| 2. Title | The export's keyset "following" predicate is OR-shaped, so reading 200k rows in 500-row chunks can be quadratic |
| 3. Category | Performance (database) |
| 4. Severity | Low |
| 5. Confidence | Potential (needs EXPLAIN ANALYZE) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/inventory/CertificateInventory.java:129-151, 157, 172-207, 219-238`; `src/main/resources/db/migration/V1__create_directory_tables.sql:127, 147` |
| 7. Class / method / plugin | `CertificateInventory.forEachCertificate`, `chunk`, `following` |
| 8. Description | The export walks the inventory in chunks of 500 rows (`CHUNK = 500`), each in a short read-only transaction. That design is sound. Each chunk adds `(a > v OR a IS NULL) OR (a = v AND (id > w OR id IS NULL))`, then `ORDER BY` the sort columns and id, `LIMIT 500`. PostgreSQL cannot use this as a single index range. On the default sort (`not_after`, id) it either scans the `not_after` index from the beginning and filters, or uses a BitmapOr followed by a top-N sort of every remaining row. Sort columns with no index need a full scan plus a sort for every chunk. The limits are 200,000 rows for exports and 50,000 for reports: 400 chunks, each potentially O(N). |
| 9. Root cause | Nulls-last handling is expressed as an OR at every level of the predicate. There is no (`not_after`, id) index, and `not_after` is nullable (`V1:127`). |
| 10. Conditions to reproduce | A large export or scheduled report (up to 200,000 or 50,000 rows) on a large inventory, sorted by the default or by an unindexed column. |
| 11. Affected execution path | `POST` export (certificate or PQC) or a scheduled report run → `CertificateInventory.forEachCertificate` → per chunk: `readOnly.execute(chunk(...))` with `following(...)` → `SELECT ... WHERE <filters> AND <OR-shaped keyset> ORDER BY ... LIMIT 500`. |
| 12. User-facing / operational impact | Exports take minutes, and each chunk holds a connection longer than it should. Concurrent exports are not capped (PQX-6, homed in SECURITY_REPORT.md), which multiplies the effect. |
| 13. Behaviour under increased load | The cost per chunk grows with the rows already passed (index walk) or with the whole table (unindexed sort column), so the total grows faster than linearly with export size. With no cap on concurrent exports, each one adds a connection held for longer per chunk. Not measured. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium: ordering edge cases with nulls and descending sorts. |
| 19. Validation / regression test | An export over 3 or more chunks with ties and nulls on each sortable column, compared row for row with an OFFSET-based read. A PostgreSQL EXPLAIN of chunk 300 of a default-sort export, which should show an index range scan on (`not_after`, id). |
| 20. Supporting evidence | Reviewer code reading (DB.md). Not EXPLAINed by the lead (section 5). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/inventory/CertificateInventory.java:219-238
private static Predicate following(CriteriaBuilder builder, Root<CachedCertificate> root,
                                   List<Sort.Order> orders, Object[] last) {
    List<Predicate> any = new ArrayList<>();
    List<Predicate> equalSoFar = new ArrayList<>();
    for (int i = 0; i < orders.size(); i++) {
        ...
        if (value != null) {
            Predicate beyond = order.isAscending() ? builder.greaterThan(path, value) : builder.lessThan(path, value);
            List<Predicate> here = new ArrayList<>(equalSoFar);
            here.add(builder.or(beyond, builder.isNull(path)));
            any.add(builder.and(here.toArray(Predicate[]::new)));
            equalSoFar.add(builder.equal(path, value));
        } else {
            equalSoFar.add(builder.isNull(path));
        }
    }
    return builder.or(any.toArray(Predicate[]::new));
}
```

**15. Recommended remediation** - Split the walk into two phases: the non-null values with a sargable leading bound,
then the nulls by id. Add an index on (`not_after`, id) on PostgreSQL with a `CONCURRENTLY` Java migration. Do the
same for any other sort column that exports commonly use, or restrict export sorts to indexed columns. Mirror the
bounds for descending sorts.

**16. Proposed code change**
```java
// Default sort (not_after asc, id asc), last row = (v, w). Sketch.
// Phase 1: non-null not_after, with a leading range bound the (not_after, id) index can serve.
Predicate phase1 = builder.and(
        builder.isNotNull(notAfter),
        builder.greaterThanOrEqualTo(notAfter, v),
        builder.or(builder.greaterThan(notAfter, v), builder.greaterThan(id, w)));
// Phase 2, after the last non-null row: the nulls, by id.
Predicate phase2 = builder.and(builder.isNull(notAfter), builder.greaterThan(id, w));
```
```sql
-- PostgreSQL, via a Java migration that skips H2 (V42/V43 pattern)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cached_certificate_not_after_id ON cached_certificate (not_after, id);
```

### DB-10: Outbox status transitions rewrite multi-megabyte rows in full

| Field | Value |
|---|---|
| 1. ID | DB-10 |
| 2. Title | Outbox status transitions rewrite multi-megabyte rows in full |
| 3. Category | Performance (database write amplification) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/domain/OutboundEmail.java:35, 87-122, 180-195`; `src/main/java/com/winllc/certalert/service/MailOutbox.java:428, 465-473` |
| 7. Class / method / plugin | `OutboundEmail.sent`, `failed`, `gaveUp`; `MailOutbox.attempt`, `markSent` and the failure recording; the same pattern in `WebhookDelivery` and `JobRun` transitions |
| 8. Description | `markSent` (and the failure recording) does `outbox.findById(id)`, then `row.sent(now)`. `OutboundEmail` has no `@DynamicUpdate`, so Hibernate's UPDATE rebinds every column: `text_body` and `html_body` (up to 1,000,000 characters each, `MAX_BODY`) and the `attachment` byte array. PostgreSQL stores freshly bound large values as new TOAST data, so each state change rewrites megabytes and writes them to the WAL. `webhook_delivery` payloads and `job_run` results follow the same entity-based pattern. |
| 9. Root cause | Read-modify-write of whole entities for single-column state transitions, without `@DynamicUpdate` or targeted UPDATEs. Same family as DB-2 and AUD-3 (register root cause 4). |
| 10. Conditions to reproduce | Scheduled reports with attachments, or large HTML bodies, going through the outbox. Count WAL bytes (`pg_current_wal_lsn()` before and after) across one send. |
| 11. Affected execution path | `MailOutbox` pass → claim (atomic conditional update) → SMTP send outside the transaction → `markSent`: `independent.executeWithoutResult(findById → row.sent(now) → notifications.markEmailed)` → full-row `UPDATE outbound_email`. The failure and give-up paths do the same. |
| 12. User-facing / operational impact | I/O and WAL amplification on scheduled reports with attachments, and on the webhook and job tables. Not a correctness issue: the claims are atomic. |
| 13. Behaviour under increased load | Scales with outbox throughput times row size. Each retry of a failing large message writes it again. Volume follows the number of report recipients and attachments, not web traffic. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A Hibernate SQL capture asserting that `markSent` issues an UPDATE that does not bind `text_body`, `html_body` or `attachment`. On PostgreSQL, WAL bytes per `markSent` of a 5 MB message drop to a small constant. |
| 20. Supporting evidence | Reviewer code reading (DB.md). Excerpts confirmed in the source. Not measured. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/service/MailOutbox.java:465-473
private void markSent(OutboundEmail message, Instant now) {
    Long id = message.getId();
    for (int attempt = 1; ; attempt++) {
        try {
            independent.executeWithoutResult(status -> outbox.findById(id).ifPresent(row -> {
                row.sent(now);
                if (row.getNotificationId() != null) {
                    notifications.markEmailed(row.getNotificationId(), now);
                }
            }));
// src/main/java/com/winllc/certalert/domain/OutboundEmail.java:180-185
public void sent(Instant when) {
    this.state = State.SENT;
    this.attempts++;
    this.sentAt = when;
    this.lastError = null;
}
```

**15. Recommended remediation** - Use targeted JPQL updates for the state transitions, or put `@DynamicUpdate` on
`OutboundEmail`, `WebhookDelivery` and `JobRun` so that only the changed columns are written.

**16. Proposed code change**
```java
// OutboundEmailRepository
@Modifying
@Query("""
        update OutboundEmail m
           set m.state = :sent, m.attempts = m.attempts + 1, m.sentAt = :at, m.lastError = null
         where m.id = :id
        """)
int markSent(@Param("id") long id, @Param("at") Instant at, @Param("sent") OutboundEmail.State sent);

// MailOutbox.markSent
independent.executeWithoutResult(status -> {
    outbox.markSent(id, now, OutboundEmail.State.SENT);
    if (message.getNotificationId() != null) {
        notifications.markEmailed(message.getNotificationId(), now);
    }
});

// Or, with no query changes:
@Entity
@org.hibernate.annotations.DynamicUpdate
public class OutboundEmail { ... }
```

### GEN-7: Every users/servers/pqc DataTables draw runs an unfiltered count(*) of the whole table in addition to the page query and the filtered count

| Field | Value |
|---|---|
| 1. ID | GEN-7 |
| 2. Title | Every users/servers/pqc DataTables draw runs an unfiltered `select count(*)` of the whole table in addition to the page query and the filtered count |
| 3. Category | Performance (database) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/DirectoryDataTablesController.java:96, 124`; `src/main/java/com/winllc/certalert/pqc/web/PqcDataTablesController.java:102` (the reviewer cited :100; the call is at :102 at HEAD); `src/main/java/com/winllc/certalert/config/DataTablesConfig.java` (repository factory); library `org.springframework.data.jpa.datatables.repository.DataTablesRepositoryImpl.findAll` (spring-data-jpa-datatables 8.0.0) |
| 7. Class / method / plugin | spring-data-jpa-datatables 8.0.0 `DataTablesRepositoryImpl.findAll(DataTablesInput, Specification, Specification, Function)`, called from `DirectoryDataTablesController.users` / `servers` and `PqcDataTablesController.certificates` |
| 8. Description | For `recordsTotal`, the library first runs `count()`, or `count(preFilteringSpec)` when one is passed. The application passes its filters as the additional specification and `null` as the pre-filter, so this is a count of the whole table on every draw. The library then runs Spring Data's paged `findAll(spec, pageable)`: the page query, plus the count query when the first page is full. A default users draw therefore runs 6 statements, including 2 counts. At 201,268 rows the unfiltered count is 12.1 ms (an index-only scan of `idx_directory_user_last_synced`, 160 buffers). |
| 9. Root cause | Library behaviour: `recordsTotal` is recomputed with its own unconditional count on every draw, and nothing in the application caches it. |
| 10. Conditions to reproduce | Any draw of the users, servers or PQC tables, by any signed-in user: page load, paging, sorting, each search burst. Enable `log_statement` and count the statements. |
| 11. Affected execution path | `POST /api/v1/datatables/{users,servers,pqc/certificates}` → `DataTablesRequests.bounded` → `DataTablesRepositoryImpl.findAll` → `count()` → `setRecordsTotal` → `SpecificationBuilder.build()` / `createPageable()` → `findAll(spec, pageable)` → `setRecordsFiltered(page.getTotalElements())` → `DataTablesRequests.checked`. |
| 12. User-facing / operational impact | One extra statement and round trip on every table interaction: 12.1 ms of database time per draw at 201,268 rows, against a default-draw total of about 40 ms. It is not the dominant cost of a search draw (the page query is, DB-6), but it is a floor under every draw. |
| 13. Behaviour under increased load | One extra whole-table count per draw. It scales linearly with draw rate and with table size (index-only scan over every row). |
| 17. Estimated effort | S |
| 18. Regression risk | Low. Low to Medium if the library's draw flow is replaced, as sketched below, because its error handling (`DataTablesOutput.error`) then becomes an exception. |
| 19. Validation / regression test | The statement count per default draw falls from 6 to 5 (statement log or Hibernate statistics). DataTables still shows correct "of N total" figures. Two draws within the TTL issue one total count. |
| 20. Supporting evidence | Lead finding. **Lead verification:** PostgreSQL `log_statement` capture: `users_default` = 6 statements per draw, including 2 counts. Scaled EXPLAIN A: `Index Only Scan using idx_directory_user_last_synced ... Buffers: shared hit=160`, 12.133 ms. Library bytecode: `count()` / `count(Specification)` → `setRecordsTotal` → `findAll(Specification, Pageable)` → `setRecordsFiltered(getTotalElements())`. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/web/DirectoryDataTablesController.java:96
return DataTablesRequests.checked(userRepository.findAll(input, filter, null, DirectoryUserRow::from));
```
```text
// DataTablesRepositoryImpl.findAll (spring-data-jpa-datatables 8.0.0, javap -c, abridged)
invokevirtual count:()J                              // or count(Specification) for a pre-filter
invokevirtual DataTablesOutput.setRecordsTotal:(J)V
invokevirtual SpecificationBuilder.build / createPageable
invokevirtual findAll:(Specification;Pageable;)Page; // page query (+ count query when the page is full)
invokevirtual DataTablesOutput.setRecordsFiltered:(J)V
```

**15. Recommended remediation** - The default users and servers draws carry `hideExpired=true`, so their filtered
count differs from the total. Skipping the total "when no filter is applied" therefore only helps the PQC table's
default draw and users who choose to show expired entries. Keeping `recordsTotal` per table for about 60 s covers
every draw. The "of N total" figure may then lag a sweep by up to the TTL, which is acceptable for a figure the stats
cards already show for the whole directory. Implement it with a small draw helper that uses the library's public
`SpecificationBuilder`. Where the draw has no search and no filter, set `recordsTotal` from the page's total instead.

**16. Proposed code change**
```java
// Sketch: a draw that keeps recordsTotal per table for a minute instead of counting it every time.
// SpecificationBuilder(DataTablesInput), build() and createPageable() are public in 8.0.0.
public final class DataTablesDraws {
    private static final long KEPT_FOR = Duration.ofMinutes(1).toNanos();
    private record Kept(long total, long at) {}
    private final ConcurrentHashMap<String, Kept> totals = new ConcurrentHashMap<>();

    public <T, R> DataTablesOutput<R> draw(String table, JpaSpecificationExecutor<T> repository, LongSupplier count,
            DataTablesInput input, Specification<T> filter, Function<T, R> converter) {
        SpecificationBuilder<T> builder = new SpecificationBuilder<>(input);
        Specification<T> search = builder.build();
        Specification<T> spec = search == null ? filter : search.and(filter);
        Page<R> page = repository.findAll(spec, builder.createPageable()).map(converter);
        DataTablesOutput<R> output = new DataTablesOutput<>();
        output.setDraw(input.getDraw());
        output.setData(page.getContent());
        output.setRecordsFiltered(page.getTotalElements());
        output.setRecordsTotal(total(table, count));
        return output;
    }

    private long total(String table, LongSupplier count) {
        long now = System.nanoTime();
        Kept kept = totals.get(table);
        if (kept != null && now - kept.at() < KEPT_FOR) {
            return kept.total();
        }
        long total = count.getAsLong();
        totals.put(table, new Kept(total, now));
        return total;
    }
}
// DirectoryDataTablesController.users:
// return draws.draw("users", userRepository, userRepository::count, input, filter, DirectoryUserRow::from);
```

### NOTIFY-11: Every visit to the notifications page runs two unindexed full-table counts

| Field | Value |
|---|---|
| 1. ID | NOTIFY-11 |
| 2. Title | Every visit to the notifications page runs two unindexed full-table counts |
| 3. Category | Performance (database) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/AllowedBaseDnService.java:228-231, 239-258`; `src/main/java/com/winllc/certalert/web/NotificationController.java:155-158`; `src/main/resources/static/js/notifications.js:206` |
| 7. Class / method / plugin | `AllowedBaseDnService.outside`, `countOutside`; `NotificationController.allowedDns` |
| 8. Description | Opening `/notifications` calls `GET /api/v1/notifications/allowed-dns`. That computes how many servers and people fall outside the allowed base DNs, with `select count(e) ... where not (replace(lower(e.dn), ', ', ',') = :base or ... like '%,' \|\| base ...)` over `directory_server` and then `directory_user`, once per base. Every row goes through string functions, and the LIKE has a leading wildcard. Any signed-in user can trigger it, and the result is not cached. |
| 9. Root cause | The "outside" figure, which the code itself calls an indication, is recomputed on every read with a predicate no index can serve. The V43 `lower(dn)` index does not match the `replace(lower(dn), ...)` expression, and the pattern starts with a wildcard. |
| 10. Conditions to reproduce | Any signed-in user opens `/notifications` on an installation with 100K+ cached entries. |
| 11. Affected execution path | `notifications.js:206` → `GET /api/v1/notifications/allowed-dns` → `NotificationController.allowedDns` → `AllowedBaseDnService.outside()` → `findAllNormalised()` → `countOutside("DirectoryServer", bases)` + `countOutside("DirectoryUser", bases)`. |
| 12. User-facing / operational impact | Two full-table scans per page view by any user. Cheap at harness size; costly at 100K+ entries. |
| 13. Behaviour under increased load | The cost per view scales with `directory_user` + `directory_server` rows times the number of bases, times page views. No caching, so concurrent viewers each pay the full cost. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A unit test that two `outside()` calls within the TTL run one count per table, and that changing the base list recomputes immediately. |
| 20. Supporting evidence | Reviewer code reading (NOTIFY.md). In the harness, `/notifications` called `allowed-dns` on load (section 2.1). Not EXPLAINed (section 5). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/service/AllowedBaseDnService.java:228-231
public Outside outside() {
    List<String> bases = repository.findAllNormalised();
    return new Outside(countOutside("DirectoryServer", bases), countOutside("DirectoryUser", bases));
}
// :244-255 (abridged)
String spelled = "replace(lower(e.dn), ', ', ',')";
...
inside.append(spelled).append(" = :base").append(i)
        .append(" or ").append(spelled).append(" like :under").append(i).append(" escape '!'");
TypedQuery<Long> query = entityManager.createQuery(
        "select count(e) from " + entity + " e where not (" + inside + ")", Long.class);
```

**15. Recommended remediation** - Cache the `Outside` result for a minute or two, keyed on the current base list so
that an edit takes effect at once. Alternatively, compute it only for administrators, who are the ones able to act on
it.

**16. Proposed code change**
```java
private static final Duration OUTSIDE_KEPT_FOR = Duration.ofMinutes(1);
private record KeptOutside(Outside value, List<String> bases, long at) {}
private volatile KeptOutside keptOutside;

public Outside outside() {
    List<String> bases = repository.findAllNormalised();
    KeptOutside kept = keptOutside;
    if (kept != null && kept.bases().equals(bases)
            && System.nanoTime() - kept.at() < OUTSIDE_KEPT_FOR.toNanos()) {
        return kept.value();
    }
    Outside fresh = new Outside(countOutside("DirectoryServer", bases), countOutside("DirectoryUser", bases));
    keptOutside = new KeptOutside(fresh, List.copyOf(bases), System.nanoTime());
    return fresh;
}
```

### SYNC-13: The refresh query's `status <>` predicate cannot use the (status, not_after) index, so every page re-scans all expired certificates

| Field | Value |
|---|---|
| 1. ID | SYNC-13 |
| 2. Title | The refresh query's `status <>` predicate cannot use the (status, not_after) index, so every page re-scans all expired certificates |
| 3. Category | Performance (database) |
| 4. Severity | Low |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/repository/CachedCertificateRepository.java:22-34`; `src/main/resources/db/migration/V1__create_directory_tables.sql:147, 151`; caller `src/main/java/com/winllc/certalert/service/CertificateRefreshPageProcessor.java:71` |
| 7. Class / method / plugin | `CachedCertificateRepository.findStale`; `CertificateRefreshService.refresh` → `CertificateRefreshPageProcessor.refreshPage` |
| 8. Description | `findStale` selects `c.status <> :expired and c.notAfter is not null and c.notAfter <= :horizon and c.id > :afterId order by c.id`. With an inequality on the leading column, `idx_cached_certificate_status_expiry (status, not_after)` cannot give a single range. The planner either walks in id order and filters out rows, or takes a `not_after` range that includes every expired certificate. Expired certificates accumulate, because directories keep old certificates after renewal, and each of the roughly (stale count / page size) pages per hour scans them again. |
| 9. Root cause | An inequality on the leading index column, and no index that excludes EXPIRED rows. |
| 10. Conditions to reproduce | Many EXPIRED rows in `cached_certificate`. Run `EXPLAIN (ANALYZE, BUFFERS)` of the `findStale` SQL for a mid-run `afterId`. |
| 11. Affected execution path | Hourly (`refresh-cron "0 15 * * * *"`) `CertificateRefreshService.refresh` → per page `CertificateRefreshPageProcessor.refreshPage` → `findStale(EXPIRED, horizon, afterId, page)`. |
| 12. User-facing / operational impact | Hourly database load that grows with certificate history, not with the work to be done. |
| 13. Behaviour under increased load | Not driven by user traffic. The cost per hourly run is about pages x (rows scanned per page). Rows scanned include the accumulated EXPIRED rows, so the cost grows as history accumulates. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A PostgreSQL EXPLAIN-based test with many EXPIRED rows, asserting a plan that does not visit them, or a query-count and timing check with 100k expired rows. |
| 20. Supporting evidence | Reviewer code reading (SYNC.md). The DB reviewer found the id-keyset paging of `findStale` sound; the concern here is only the predicate. Not EXPLAINed (section 5). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/repository/CachedCertificateRepository.java:22-34
@Query("""
        select c from CachedCertificate c
        where c.status <> :expired
          and c.notAfter is not null
          and c.notAfter <= :horizon
          and c.id > :afterId
        order by c.id
        """)
List<CachedCertificate> findStale(
        @Param("expired") CertificateStatus expired,
        @Param("horizon") Instant horizon,
        @Param("afterId") long afterId,
        Pageable pageable);
```

**15. Recommended remediation** - The simplest plan-friendly shape is a partial index that leaves EXPIRED rows out and
is ordered by id, matching the keyset walk. PostgreSQL can only use a partial index when it can prove the query
implies the index predicate. That proof is not available for a bound parameter under a generic plan, so write the
excluded status as a JPQL enum literal. Alternatively, use `status in (:open)` with the complement of EXPIRED, which at
least lets the planner use the (status, not_after) index ranges.

**16. Proposed code change**
```java
// The constant lets PostgreSQL match the partial index below even under a generic plan.
@Query("""
        select c from CachedCertificate c
        where c.status <> com.winllc.certalert.domain.CertificateStatus.EXPIRED
          and c.notAfter is not null
          and c.notAfter <= :horizon
          and c.id > :afterId
        order by c.id
        """)
List<CachedCertificate> findStale(@Param("horizon") Instant horizon, @Param("afterId") long afterId, Pageable pageable);
```
```sql
-- PostgreSQL only, in a Java migration that skips H2 (V42/V43 pattern)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cached_certificate_open_id
    ON cached_certificate (id) WHERE status <> 'EXPIRED';
```

### SYNC-11: Every changelog change to something not tracked runs two lower(dn) lookups of the user and server tables (refuted on PostgreSQL: index-backed by V43)

| Field | Value |
|---|---|
| 1. ID | SYNC-11 |
| 2. Title | Every changelog change to something not tracked runs two full-table scans of the user and server tables. Refuted on PostgreSQL, where V43 indexes `lower(dn)`; applies to H2 only. |
| 3. Category | Performance (database) |
| 4. Severity | Informational (register; the reviewer rated it Low) |
| 5. Confidence | Refuted on PostgreSQL (lead verification). Confirmed only on H2 (default/dev profile), which cannot index an expression. |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java:141, 145-167, 170-181`; `src/main/java/db/migration/V43__Index_lowercase_dn.java` |
| 7. Class / method / plugin | `DirectoryChangeApplier.reread` → `removed` → `storedIgnoringCase` |
| 8. Description | `reread` falls through to `removed(dn)` for every change that is not a tracked person or server: groups, service accounts, anything outside the base, and deletes of untracked entries. When the exact-match deletes find nothing, `storedIgnoringCase` runs `lower(u.dn) = :dn` on `directory_user` and then on `directory_server`. The reviewer read this as two sequential scans. On PostgreSQL, however, V43 creates `idx_directory_user_lower_dn` and `idx_directory_server_lower_dn`, so both lookups are index-backed in production. On H2 (the default and dev profile), V43 does nothing, so the lookups scan tables that are small. |
| 9. Root cause | The case-insensitive fallback sits on the hot "ignored change" path. This matters only where no `lower(dn)` expression index exists (H2). |
| 10. Conditions to reproduce | H2 profile with the changelog connector following a directory that changes untracked entries often, and large cached tables. That combination is unlikely, because production uses PostgreSQL. |
| 11. Affected execution path | `ChangelogConnector.pollOnce` → `applyAndAdvance` → `apply(MODIFY)` → `reread` → both reads empty → `removed` → 4 indexed deletes → `storedIgnoringCase` (2 `lower(dn)` lookups). |
| 12. User-facing / operational impact | PostgreSQL: none beyond two index lookups per ignored change. H2: scans of small tables. |
| 13. Behaviour under increased load | PostgreSQL: two index probes per ignored change, which hardly grow with table size. H2: linear in cached rows per ignored change. |
| 17. Estimated effort | S (no change needed for PostgreSQL) |
| 18. Regression risk | Low |
| 19. Validation / regression test | `PostgresMigrationTest` already verifies that the V43 indexes are valid, but CI never runs it (GEN-4, homed in BUG_REPORT.md). An EXPLAIN test of `select dn from directory_user where lower(dn) = ?` should show an index scan on `idx_directory_user_lower_dn`. |
| 20. Supporting evidence | **Lead verification (register):** "V43__Index_lowercase_dn.java creates idx_directory_user_lower_dn and idx_directory_server_lower_dn CONCURRENTLY on PostgreSQL; both present in harness pg_indexes. The two `lower(dn)=` lookups are index-backed in production. Applies only to H2 (dev/default profile). Keep only as a note." |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java:170-181
private List<String> storedIgnoringCase(String dn) {
    String lower = dn.toLowerCase(Locale.ROOT);
    List<String> found = new java.util.ArrayList<>(entityManager
            .createQuery("select u.dn from DirectoryUser u where lower(u.dn) = :dn", String.class)
            .setParameter("dn", lower)
            .getResultList());
    found.addAll(entityManager
            .createQuery("select s.dn from DirectoryServer s where lower(s.dn) = :dn", String.class)
            .setParameter("dn", lower)
            .getResultList());
    return found;
}
// src/main/java/db/migration/V43__Index_lowercase_dn.java
private static final String[][] INDEXES = {
    {"idx_directory_user_lower_dn", "directory_user"},
    {"idx_directory_server_lower_dn", "directory_server"},
};
```

**15. Recommended remediation** - None needed for PostgreSQL. Fix GEN-4 so that `PostgresMigrationTest`, which
guards these indexes, runs in CI. If H2 deployments with a busy changelog matter, the reviewer's optional change
applies: skip the fallback when the DN is outside both sweep bases.

**16. Proposed code change**
```text
None required. Keep as a note; see GEN-4 (BUG_REPORT.md) for the CI change that protects the V43 indexes.
```
