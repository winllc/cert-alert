# Executive summary

**Scope.** Full-stack audit of cert-alert at commit `6c83737` (tag `v0.0.8`):
- Spring Boot 4.1.1 on Java 21, about 60,700 lines of application Java plus a 2,100-line vendored licence library;
- PostgreSQL in production (H2 for development); LDAP, X.509, OIDC and SAML sign-in;
- a server-rendered UI built on Tabler, jQuery 4 and DataTables 3;
- Docker and Helm deployment.

All application code was reviewed in ten slices. The significant claims were then checked against the code and, where
possible, in an isolated runtime harness using synthetic data.

**Remediation status.** The plan was approved and has been implemented on branch `claude/wonderful-euler-10my1m`:
every work item, each change with a regression check. Two things were not done: the license library's code fix
(W3.5; it is maintained in another repository) and Gradle dependency verification (part of W4.6, which the
maintainers declined). [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md#implementation-status) lists each item's commits and how each change
differs from what was proposed. [TESTING_AND_BENCHMARK_PLAN.md §7](TESTING_AND_BENCHMARK_PLAN.md#7-after-remediation)
gives the final test runs and the before-and-after measurements. The findings below describe the audited commit.

| Document | Content |
|---|---|
| [ARCHITECTURE_REVIEW.md](ARCHITECTURE_REVIEW.md) | Stack, component inventory, critical paths, Mermaid diagrams, architectural risks |
| [SECURITY_REPORT.md](SECURITY_REPORT.md) | Confirmed and potential vulnerabilities; category-by-category results |
| [BUG_REPORT.md](BUG_REPORT.md) | Functional correctness findings |
| [PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md) | Backend, database, network, memory and concurrency findings, with measurements |
| [FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md) | Plugin inventory, lifecycle measurements, frontend findings |
| [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md) | Five-phase plan (43 work items), each with acceptance criteria |
| [TESTING_AND_BENCHMARK_PLAN.md](TESTING_AND_BENCHMARK_PLAN.md) | Baseline, scenarios, profiling, before/after method |
| [AUDIT_COVERAGE.md](AUDIT_COVERAGE.md) | What was reviewed and run, limitations, open validations |

## 1. Overall health

**The application is well engineered, with a small number of serious defects.** Most come from a few shared
root causes rather than from general neglect.

Strengths found in review:
- **Tests.**
  - 1,255 tests pass on H2 and 1,256 on PostgreSQL. CI on the audited commit is green, including an accessibility scan, Helm checks and a Trivy image scan.
  - Gap: CI never runs the PostgreSQL migration test (GEN-4).
- **Security basics are sound.** There is no SQL or LDAP injection, no IDOR, no open redirect and no unsafe deserialisation. Session handling and cookie flags are correct, and there is no CORS exposure. The CSP has no script `unsafe-inline` or `unsafe-eval`. The webhook SSRF guard is careful. The audit trail is a hash chain that prevents forks and duplicate sequence numbers, and the licence check fails closed.
- **Clustering primitives.** ShedLock job locks, outboxes for mail and webhooks, and JDBC sessions exist and are mostly used correctly.
- **Interactive performance is healthy at the tested scale.** On a shared 4-vCPU container with 3,000 users, a table draw takes 5.8 ms p50 for a single user and 41.5 ms p50 at 50 concurrent clients, with 0 errors in 27 load runs.

The serious problems sit at trust boundaries the code treats as safe (directory content, template authors, DataTables
parameters) and in what happens to the JVM when an allocation is unbounded.

**Findings.** 121 distinct findings (8 more merged into them by root cause):

| Severity | Count | Confirmed at runtime or by reproduction |
|---|---|---|
| Critical | 1 | 1 |
| High | 6 | 4 |
| Medium | 33 | — |
| Low | 73 | — |
| Informational | 8 | — |

Findings rated Potential, and those confirmed only for their mechanism, are listed with what would settle them in AUDIT_COVERAGE.md §9.

## 2. Most significant findings

| ID | Severity | What happens | Evidence |
|---|---|---|---|
| **OUT-1** | Critical | A 288-byte certificate published in the directory overflows a length check in the hand-written DER parser (`revocation/Der.java`). The JVM exits through `-XX:+ExitOnOutOfMemoryError` on the next sweep or changelog apply that reads it, on whichever replica runs the job. After a restart the same entry is read again, so a crash loop is likely. | Reproduced: "Requested array size exceeds VM limit", process terminated. Crash-loop inferred, not run. |
| **NOTIFY-1** | High | The email-template sandbox blocks code execution but not memory. A 1.5 KB template preview, open to the read-only AUDITOR role, exhausts the heap. In the shipped container that exits the JVM. | Reproduced end to end: HTTP 500 after 0.79 s with "Java heap space". |
| **WEB-2** | High | DataTables request parameters are not bounded. Duplicated columns make one draw cost about 27 s (20,000 columns) for any signed-in user. Bad order indexes, directions and extreme day counts return 500. | Measured: 71 ms → 1,361 → 7,038 → 26,861 ms at 0 / 1,000 / 5,000 / 20,000 columns. |
| **SEC-1** | High | Certificate and SSO sign-in never re-check the directory. Deleted, disabled or locked accounts keep signing in, and admin identifiers keep admin rights, contrary to README.md:1045-1046. | Code: the standing check is called only from API tokens and scheduled reports. |
| **SYNC-1** | High | DNs are passed to Spring LDAP as strings and parsed as JNDI composite names. Every changelog change to an entry whose DN contains `/` or `\` deletes it from the cache, with its hand-entered data and no audit record. | Reproduced by the reviewer against an in-memory directory. |
| **OUT-2** | High | CRLs are cached and parsed without a heap-weighted bound. A large CRL retains about 14× its size on the heap. | Heap ratio measured; an OOM at the chart limit is not yet demonstrated. |
| **FE-1** | High | jQuery 4 removed `$.trim`. The "Add a base DN" form throws, so the documented way to re-enable notifications after an upgrade does nothing. | Reproduced: page error and zero requests. |

Notable Medium findings:
- **OPS-1.** A merge silently put the database back into the readiness group. A saturated connection pool therefore takes every replica out of the load balancer at once.
- **SEC-2.** LDAP lookups run while a database transaction holds a pooled connection.
- **DB-1 and DB-2.**
  - The nightly sweep can undo status changes the hourly refresh made during the run.
  - `cached_certificate` has lost updates because it has no `@Version` and is written with full-row updates.
- **AUD-1 and AUD-3.**
  - An unbounded failed-login username can poison audit forwarding.
  - A revoked audit token can become valid again through a race.
- **FE-2.** Directory attributes are rendered as HTML in tables. Only the CSP prevents script execution.
- **SYNC-3, SYNC-4 and SYNC-5.** Changelog cursor errors leave the cache silently divergent while the UI shows "Live".

## 3. Primary performance bottlenecks (measured)

1. **Free-text table search (DB-6).**
   - Measured at 201,268 synthetic users: a rare search term with no matches costs about 500 ms of database time per draw (page query 490 ms, total count 12 ms). A term that fills a page costs about 177 ms. A default draw costs about 40 ms.
   - At 3,000 users, under load at 50 clients, search draws run at 128 ms p50 against 41.5 ms for default draws.
   - Cause: an 8-column, non-sargable `LIKE '%term%'`.
   - With trigram GIN indexes the rare-term query fell to under 1 ms. Common terms gained little, and the indexes cost 50 MB on a 58 MB table.
2. **Redundant per-draw work (GEN-7).** Every users, servers and PQC draw runs an unfiltered `count(*)` of the whole table: 6 SQL statements per draw where 5 would do.
3. **Static assets (FE-10).**
   - No response is compressed. `tabler.min.css` is 635 KB raw and 80 KB gzipped.
   - The unminified `dataTables.js` (436 KB) is served although the minified file ships in the same webjar.
   - All assets are `no-cache`, which costs 18–20 conditional requests per navigation. The cold login page is 692 KB; the first page after login is 765 KB.
4. **Server-rendered pages saturate first.** `/users` HTML plateaus at about 330 requests/s in the test container (p50 132 ms at 50 clients), against 944 requests/s for its table draw.

No memory leak was found in the browser. Over 40 table redraws, 480 row toggles and 10 navigations, listeners and DOM
nodes stayed flat once the first expansion had taken place. JVM heap, GC and pool utilisation under load were **not
profiled** (see §6).

## 4. Security and reliability risks

- **Process-exit amplifier.** `-XX:+ExitOnOutOfMemoryError` is a sound fail-fast choice. It also turns every unbounded allocation into an outage: OUT-1, NOTIFY-1, OUT-2, AUD-13, PQX-5 and PQX-6. The fix is to bound the allocations, not to remove the flag.
- **Directory content is trusted.** It is treated as trusted input by the DER parser (OUT-1), fetch targets (OUT-5), logs (OUT-6, NOTIFY-10), chat markup (OUT-7), table HTML (FE-2) and column lengths (DB-3). Anyone who can write to the directory can reach these paths.
- **Access control gaps.**
  - SEC-1: stale identities.
  - SEC-4: `HEAD` bypasses three GET-only admin rules.
  - PQX-2: the demo role can change log levels through the actuator.
  - The demo profile's LDAP listener accepts unauthenticated writes on every interface (PQX-1, demo only).
- **Silent data divergence.** The changelog cursor faults (SYNC-3, SYNC-4, SYNC-5) and the sweep/refresh race (DB-1) produce no error. The UI keeps reporting healthy state.

## 5. Scalability limitations

- **Directory I/O inside database transactions.** SEC-2 and NOTIFY-3 link LDAP latency to Hikari pool exhaustion. Combined with OPS-1, one slow directory can make every replica unready at once.
- **Multi-instance gaps.** The chart defaults to one replica.
  - Email-template snapshots are per replica (NOTIFY-2).
  - The concurrent-session limit is checked in memory (SEC-9).
  - The audit file sink on a ReadWriteOnce volume blocks a second replica (OPS-7).
  - Lock renewal has no query timeout (SYNC-6).
- **JVM sizing.** Under the chart's 1536Mi limit the JVM's ergonomics select the Serial collector, and there is no heap dump on OOM (OPS-3). GC behaviour under the real workload has not been measured, so no tuning values are recommended yet.
- **Growth.**
  - Audit search and the summary are unpaged aggregates over the whole table (AUD-6).
  - CRL size drives heap use (OUT-2).
  - Table search cost grows linearly with the directory (DB-6).

## 6. Highest-value remediation

From [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md). Each item is small and independently testable. Suggested order:

1. **W1.1 (OUT-1).** Overflow-safe DER bounds, a recursion limit, and per-certificate exception isolation. A few lines; removes the Critical.
2. **W1.2 (NOTIFY-1).** Cap SpEL operations and produced output in the template sandbox, and serialise previews.
3. **W1.5 (WEB-2, WEB-1, WEB-10).** Bound DataTables parameters, and map client errors to 400 instead of 500.
4. **W1.3 (SEC-1).** Check live directory standing at certificate and SSO sign-in.
5. **W1.4 (SYNC-1 and related).** Use `LdapName` for every DN that comes from data.
6. **W1.6 (OPS-1).** Take the database out of the readiness group again. One line.
7. **W1.7 (FE-1) and W1.8 (FE-2).** Replace `$.trim`, and escape table cells by default.
8. **W3.8 / W4.1 (GEN-4).** Make CI actually run the PostgreSQL migration test. One line, and a prerequisite for the index work.
9. **Phase 2 performance.**
   - W2.1: cache the redundant total count.
   - W2.5: compression, a content-hashed asset chain and the minified DataTables.
   - W2.2: trigram indexes, only after measuring their cost to the sweep.
   - W2.3: move LDAP lookups out of database transactions.

## 7. Areas requiring further investigation

- **JVM profiling under sustained load.** JFR, GC logs, heap and Hikari pool utilisation inside a 1536Mi container. This must come before any GC or heap change (OPS-3); scenario B2 in the testing plan.
- **Production-sized data.** A real CRL (OUT-2), the sweep and round-up benchmark (`./gradlew benchmark`, not run), and EXPLAIN on a production-sized copy for the queries still rated Potential (DB-5, DB-7, DB-8, SYNC-13).
- **Multi-instance runs.** Two replicas against one database: NOTIFY-2, SEC-9, SYNC-6, OPS-7.
- **Real directories.** 389 Directory Server and Active Directory for SYNC-1, SYNC-9 and SEC-1. Only an embedded directory was used.
- **Whether a production ingress compresses responses.** This changes the priority of FE-10.
- **Browsers and devices.** Firefox and WebKit, plus throttled CPU and network (Lighthouse, LCP/INP). Only Chromium on a fast local link was used.

## 8. Before publishing these documents

The GitHub repository is **public**. SECURITY_REPORT.md, the working notes and the remediation plan describe unpatched
issues in enough detail to reproduce them, including the Critical. That covers OUT-1, NOTIFY-1, WEB-2 and SEC-1.
Consider keeping these documents private until Phase 1 ships, for example through a private branch or fork, or a GitHub
security advisory.
