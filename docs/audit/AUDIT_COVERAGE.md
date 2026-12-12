# Audit coverage

What the audit reviewed and ran, what it did not cover, and which findings still need validation. Audited commit:
`6c83737` (tag `v0.0.8`) on branch `claude/wonderful-euler-10my1m`. Nothing under `src/`, `deploy/`, `docker/`, `.github/`
or the build files was changed. The audit added only `docs/audit/`.

## 1. Progress checklist

| Stage | Status | Notes |
|---|---|---|
| 1. Discovery | Done | Stack, inventory, 9 critical paths: [ARCHITECTURE_REVIEW.md](ARCHITECTURE_REVIEW.md) |
| 2. Baseline | Done | Build and both test suites green; CI green on the commit ([TESTING_AND_BENCHMARK_PLAN.md](TESTING_AND_BENCHMARK_PLAN.md) §1) |
| 3. Static analysis | Done | 10 review slices covering every package (§2). Lead verification of key claims |
| 4. Runtime analysis | Done, with limits (§7) | Isolated harness on PostgreSQL 16.15: load, EXPLAIN at 201k rows, browser lifecycle, malformed-input and PoC probes |
| 5. Cross-layer analysis | Done | 8 shared root causes; the P6 table-draw path traced and measured end to end |
| 6. Reporting | Done | 9 documents in this folder |
| 7. Remediation approval | Done | Approved as a whole ("Apply all recommended fixes") |
| 8. Implementation | Done, with two exceptions | Every work item in small batches with regression checks; not done: W3.5's code fix and W4.6's Gradle dependency verification, declined by the maintainers ([REMEDIATION_PLAN.md](REMEDIATION_PLAN.md#implementation-status)) |
| 9. Final verification | Done, with limits (§10) | Suites, scans, CI and the before-and-after load comparison: [TESTING_AND_BENCHMARK_PLAN.md §7](TESTING_AND_BENCHMARK_PLAN.md#7-after-remediation) |

Totals: 121 distinct findings (8 more merged into them by root cause): 1 Critical, 6 High, 33 Medium, 73 Low,
8 Informational. One lead finding (GEN-6) was lowered to Informational after a runtime re-check refuted part of it.

## 2. Modules reviewed

Each slice was reviewed read-only by a dedicated reviewer who read the implementation, its callers, its configuration
and its tests. The lead auditor then checked the significant claims against the code or at runtime. The reviewer
notes are in [`working/`](working/) (§8).

| Slice (notes) | Scope | Findings |
|---|---|---|
| Security core (`SEC.md`) | `security/` (34), `security/sso/` (8), `session/` (3), `LogSafe`, `RecentlySeen`; filter-chain order in `demo/`, `api/`, `audit/`; security parts of `application*.yml` | SEC-1 to SEC-9 |
| Web and API authorisation (`WEB.md`) | `web/` (19), `web/dto/` (31), `api/` (11), `license/` (9), project, contact and alias services; authorisation of every controller; `openapi/cert-alert-v1.yaml` | WEB-1 to WEB-14 |
| Directory sync and jobs (`SYNC.md`) | `ldap/` (19), `scheduling/` (2), `cluster/` (6), sync, changelog, refresh, cleanup and certificate services, `alert/AlertDispatcher` | SYNC-1 to SYNC-14 |
| Notifications and templates (`NOTIFY.md`) | notification services, `alert/` (7), `mailtemplate/` (12), `templates/email/*`, mail outbox | NOTIFY-1 to NOTIFY-11 |
| Outbound integrations (`OUT.md`) | `webhook/` (16), `net/`, `revocation/` (12), probe and revocation services, `pqc/tls/` (4), PQC endpoint tests | OUT-1 to OUT-10 |
| Audit and licensing (`AUD.md`) | `audit/` (all 33), `observability/` (4), `com.enssolutions.license` (all 12, vendored), `license/` (9), audit domain and repositories | AUD-1 to AUD-16 |
| Persistence (`DB.md`) | `domain/` (all 32), `repository/` (all 22), all 37 SQL migrations, Java migrations V42/V43, JPA and Hikari configuration, specification and metrics queries | DB-1 to DB-11 |
| Post-quantum, exports, inventory, demo (`PQX.md`) | `pqc/` (21), `pqc/web/` (6), `pqc/standards.yml`, `export/` (11), `inventory/` (10), `demo/` (11), `application-demo.yml` | PQX-1 to PQX-11 |
| Frontend and plugins (`FE.md`) | 28 JS files (5,946 lines), 2 CSS files, all 23 page templates and fragments, email templates (escaping), webjar declarations, static-asset and header configuration, a11y scan | FE-1 to FE-11 |
| Deployment and build (`OPS.md`) | Dockerfile, compose files, `docker/389ds`, Helm chart (all 16 templates, values, 8 CI values files), release bundle scripts, `.github/workflows`, dependabot, `.trivyignore`, Gradle build, all `application*.yml` (read in full), `config/` (13) | OPS-1 to OPS-15 |
| Lead (`REGISTER.md`) | Build and dependency graph, startup ordering, CI wiring, the table-draw path end to end, CORS and path traversal (static) | GEN-1 to GEN-7 |

**File-level check.** All 425 Java files under `src/main/java` were checked against the reviewer notes:
- 410 are named in at least one slice's file list.
- 14 of the other 15 fall under statements that a reviewer read the whole package: `audit/` (9 files) and `com.enssolutions.license` (5 files).
- The last one, `CertAlertApplication`, was read by the lead during discovery.

**Resources.**
- `application*.yml` (4), `db/migration` (37), `templates` (23 plus fragments and email), `static/js` (28), `static/css`, `openapi/`, `pqc/standards.yml` and `dev-directory.ldif` are each covered by a slice.
- The lead checked `demo-accounts.ldif`. Its passwords are a `{password}` placeholder that `DemoAccountSeed` replaces with the configured demo password, so the file holds no credential.

**Tests.** The 200 test classes were read where they cover a slice, to find the coverage gaps listed in
TESTING_AND_BENCHMARK_PLAN.md §2. All of them were run (§4).

**Not reviewed as code.**
- `README.md` (about 4,400 lines) was read section by section where a slice depended on documented behaviour, but not proof-read as a document.
- `EULA`, `LICENSE` and `docs/accessibility` were not reviewed.
- The generated `build/` directory was not reviewed.

## 3. Critical execution paths reviewed

| Path | Traced through | Runtime evidence |
|---|---|---|
| P1 Nightly sweep (LDAP to cache to alert) | Scheduler, paged LDAP read, parse, upsert, after-commit alerts | Demo sweep of 4,007 entries in about 5.2 s; OUT-1 parser crash reproduced outside the app |
| P2 Changelog follow | Connector loop, apply, cursor | Static, plus reviewer reproductions of SYNC-1 against an in-memory directory |
| P3 Hourly refresh and alerting | Refresh service, page processor, status evaluator | Static |
| P4 Revocation (CRL/OCSP) | Fetcher, CRL store, checker | Reviewer heap measurements for OUT-2 |
| P5 Interactive sign-in (X.509, LDAP, OIDC, SAML) | Five filter chains, providers, revocation at sign-in | Static; form login used in every browser run |
| P6 Table draw (browser to DataTables to JPA to JSON) | Fully, including SQL per request | Measured: statements per request, load at c=1/10/50, EXPLAIN at 201k rows, 20,000-column amplification |
| P7 Notifications and template preview | Round-up, digest, sandbox renderer | NOTIFY-1 reproduced end to end against the running app |
| P8 Audit write and forwarding | `beforeCommit` record, chain, delivery sinks | Static, plus a reviewer UDP size experiment |
| P9 Readiness and liveness | Health groups, Helm probes | Static |

## 4. Tests executed

| Run | Result |
|---|---|
| `./gradlew test` on H2 | 1,255 passed, 0 failed, 2 skipped |
| `./gradlew test` on PostgreSQL 16.15 (`CERT_ALERT_TEST_POSTGRES_URL` set) | 1,256 passed, 0 failed, 1 skipped |
| GitHub Actions on the audited commit (read, not re-run) | All jobs green |
| CodeQL results | Not available: the code-scanning API returned 403 |

There were no failures before any change, so the baseline has no known failures that could be mistaken for
regressions.

## 5. Tools executed

| Tool | Used for |
|---|---|
| Gradle 9.8.1, JDK 21.0.13 | Build, test suites, dependency graph (`dependencies --configuration runtimeClasspath`), compiler warnings |
| Throwaway PostgreSQL 16.15 (local, port-isolated) | Test suite, runtime harness, statement logging, EXPLAIN (ANALYZE, BUFFERS) at 201,268 synthetic rows, trigram index trial |
| Runtime harness ([`tools/RuntimeHarnessTest.java.txt`](tools/RuntimeHarnessTest.java.txt)) | The app at the audited commit on fixed ports with a generated 4,007-entry directory (synthetic data only) |
| Node `load2.js` | Closed-loop load at concurrency 1, 10 and 50 (27 runs, 0 errors) |
| Playwright with Chromium (CDP metrics) | Page survey, transfer sizes, 40-draw redraws, up to 480 row toggles, navigation, debounce, FE-1 and FE-2 probes, duplicated-column amplification, GEN-6 re-check of API calls per page |
| curl | Malformed-input probes (WEB-1, WEB-2, WEB-10), static-asset headers and gzip sizes, NOTIFY-1 end to end |
| `javap` | Library behaviour without source: spring-data-jpa-datatables 8.0.0, Spring Security 7.1.1, Spring MVC 7.0.9, spring-ldap 4.1.1, ShedLock 7.10.1, H2, Flyway |
| Small JDK programs (reviewers and lead, outside the repository) | DER parser overflow (OUT-1), CRL heap ratio (OUT-2), CRLF in CDP URIs, template sandbox memory (NOTIFY-1), UnboundID listener behaviour (PQX-1), LDAP composite-name parsing (SYNC-1), UDP payload limit (AUD-1) |
| A cgroup v2 memory limit (created, then removed) | JVM ergonomics under the chart's 1536Mi limit (OPS-3) |

## 6. Category coverage

Every category in the audit brief was covered by at least one slice. Two categories had no reviewer and were
assessed by the lead: CORS and path traversal (statically; no finding; see SECURITY_REPORT.md, category table).

Areas that were not covered, or only partly:
- **Frontend lifecycle.**
  - Not measured at runtime: modal open/close, login/logout cycles and a long-open idle tab. Each was reviewed statically ([FRONTEND_PLUGIN_AUDIT.md](FRONTEND_PLUGIN_AUDIT.md) §5.6).
  - Only Chromium was used. Firefox and WebKit were not run.
- **Throttled devices and networks, Lighthouse, LCP/INP under throttling.** Not run (F3 in the testing plan).
- **JVM profiling.** No JFR, async-profiler, GC logs, heap dumps or allocation profiles (see §7).
- **Multi-instance behaviour.** Reasoned from code and charts only. Two replicas were never run (B8).
- **Real directories.** Only the embedded UnboundID directory was used. 389 Directory Server and Active Directory were not.

## 7. Environmental limitations

- **Shared hardware.** One shared 4 vCPU / 16 GB container ran the app, the database and the load generator. The load numbers are relative baselines, not capacity figures.
- **No production access.** No production configuration, data, logs or traffic were available. Production-sized behaviour was approximated with synthetic data: 201k rows for EXPLAIN, 4k directory entries for the app.
- **No profiling.** JFR, async-profiler and GC logs were not collected. Heap, GC, allocation, thread and pool utilisation under load are therefore unmeasured, and the instructions for collecting them are in TESTING_AND_BENCHMARK_PLAN.md §4.
- **Benchmark not run.** The repository's `./gradlew benchmark` (`DigestBenchmarkTest`) was not run.
- **CodeQL.** Results could not be read: the API returned 403.
- **Dependency vulnerability scan.** Not run locally during the audit. The CI image scan (Trivy) passed on the audited commit, and `.trivyignore` was reviewed. Trivy was run locally during remediation (§10).
- **Webjars.** The frontend reviewer could not find them in the Gradle cache. The lead measured the library sizes and behaviour at runtime instead.
- **Maven Central.** It throttled the first dependency downloads (HTTP 429). A retry succeeded.
- **OUT-1 crash loop.** Only the JVM exit was reproduced. Deploying the crafted certificate to a directory and watching an application crash-loop was not.
- **PQX-2.** Not reproducible in the harness: the harness moved the actuator to a separate management port, where the session cookie is not accepted.
- **SYNC-1.** Reproduced by the reviewer against an in-memory directory with spring-ldap. Not run through the full application.

## 8. Working notes

[`working/`](working/) holds the inputs the reports were written from. The reports quote them as "RUNTIME.md",
"FE.md", "the register" and so on. Scratch paths in them have been replaced with `<scratch>`, and they hold no
credentials. Where a working note and a report disagree, the report wins: severity and confidence changes are listed
in `working/REGISTER.md`.

| File | Content |
|---|---|
| `REGISTER.md` | Lead's consolidated register: merges, GEN findings, severity and confidence changes, cross-cutting root causes |
| `RUNTIME.md` | Lead's runtime notes: environment, page and asset measurements, lifecycle, load table, scaled EXPLAIN, amplification, end-to-end checks |
| `SEC.md`, `WEB.md`, `SYNC.md`, `NOTIFY.md`, `OUT.md`, `AUD.md`, `DB.md`, `PQX.md`, `FE.md`, `OPS.md` | The ten reviewers' reports |
| `load-results.txt`, `explain.txt`, `lifecycle.json`, `pages-pg.json`, `toggle.out`, `toggle-long.out`, `stats-check.out`, `asset-headers.txt` | Raw measurement output (audit) |
| `ab-load-before.txt`, `ab-load-after.txt`, `ab-load-gen7.txt` | Raw output of the final before-and-after load comparison |

The reproduction scripts are in [`tools/`](tools/). Proof-of-concept inputs for the Critical and High denial-of-service
findings (the crafted certificate generator and the template) are **not** committed. The reports describe them in
enough detail to rebuild them in a test environment.

## 9. Findings requiring further validation

These are rated Potential, or are confirmed only for their mechanism. Each says what would settle it.

| ID | Open question | How to settle it |
|---|---|---|
| OUT-2 | Does a production-sized CRL cause an OOM at the chart's memory limit? (The heap ratio was measured; the OOM was not.) | Revocation run against a 300k-entry CRL inside a 1536Mi container |
| OPS-3 | Does the chart's GC and heap choice lead to OOMKill? (The GC and heap figures were measured.) | Run B2 inside a 1536Mi container and watch RSS |
| NOTIFY-3 | Round-up cost at scale | B6 (`./gradlew benchmark`) |
| DB-2 | How often do the consequential lost-update cases occur? (The mechanism is confirmed.) | Concurrency test in TESTING_AND_BENCHMARK_PLAN.md §2 |
| DB-5, DB-7, DB-8, SYNC-13 | Query cost at production size | B3-style EXPLAIN on a production-sized copy |
| AUD-13 | Memory use of the legacy-row migration | 200k-row test |
| SEC-9, NOTIFY-5, AUD-9 | Narrow races | Concurrency tests (§2 of the testing plan) |
| SYNC-10, AUD-15, OUT-8, PQX-6, PQX-7, DB-11 | Low-impact behaviour that depends on environment or configuration | See each finding's field 10 |
| PQX-4 (merged into DB-2) | — | Covered by DB-2 |
| FE-10 | Whether a production ingress compresses responses | Check the deployed ingress or proxy configuration |
| OPS-5, OPS-7, OPS-9 | Configuration confirmed; runtime consequence not seen | Two-replica run (B8) and a Helm install test |
| PQX-2 | Actuator loggers reachable with a session on the main port | Re-test with the management port not separated |

## 10. Remediation and final verification

Stages 8 and 9, on branch `claude/wonderful-euler-10my1m`. Each work item was implemented as its own batch: by the
lead, or by an agent working in a separate git worktree whose commits the lead reviewed before merging them. Every
batch was tested on its own before it was merged.

| Run | Result |
|---|---|
| `./gradlew test` on H2, final commit `7c4545b` | 1,543 tests, 0 failed, 10 skipped |
| `./gradlew test` on PostgreSQL 16.15, set up as CI does, fresh database | 1,543 tests, 0 failed, 2 skipped |
| `AuditHealthIndicatorTest` with `CERT_ALERT_TEST_FULL_VOLUME` on a 2 MB tmpfs | 6 tests, 0 failed, 0 skipped |
| `./gradlew a11yTest` (root and `/ca` context path) | 82 page checks, 0 violations, 0 page errors |
| GitHub Actions, manual runs on the branch | 49006440838 (at `9bf8f80`): all jobs green except the new PostgreSQL image scan step, which was fixed in `1e0a4bd`. 49009416829 (at `7c4545b`): all green on attempt 2; attempt 1's build failed resolving a dependency from Maven Central. 49017175533 (at `efe03e1`): one H2 test failed on a race in the test itself, fixed in `6386beb` ([TESTING_AND_BENCHMARK_PLAN.md §7.1](TESTING_AND_BENCHMARK_PLAN.md#71-test-suites)). 49018279081 (at `6386beb`): all green, 1,543 tests on H2 and on PostgreSQL with 0 failed |
| Load, before and after (B1), and GEN-7 at its production default | No regression; [TESTING_AND_BENCHMARK_PLAN.md §7.3-7.4](TESTING_AND_BENCHMARK_PLAN.md#73-load-before-and-after-b1) |

Tools added in these stages:

| Tool | Used for |
|---|---|
| Trivy 0.75.0 (the version CI pins, checksum-verified) | The old and new UBI runtime bases, the application jar (`trivy rootfs`), PostgreSQL 17.11 and 17.12 images |
| shellcheck | Release scripts |
| Helm 3 (`lint --strict`, `template` over every CI values file) | Chart changes (OPS-11, OPS-12, OPS-10) |
| kubeconform v0.6.7 (the version CI pins, checksum-verified) | Every chart CI values file against the pinned CRD catalog (OPS-10) |
| H2 2.4.240 and PostgreSQL 16 by hand | AUD-4's reset statement; DB-11's runbook (an interrupted V42); AUD-13 at 200,000 legacy rows in a 320 MB heap |

Findings from §9 settled during remediation:
- **AUD-13.** At 200,000 legacy rows in a 320 MB heap, the new code's old generation stays flat at 89 MB. The old
  code peaked at 262 MB old generation and 304 of 320 MB in use.
- **AUD-9.** The deadlock was reproduced on both databases, then fixed.
- **SYNC-10.** Reproduced with a fake server that drops the paged-results control.
- **DB-7 and SYNC-13.** Plans checked at 253,000 certificates.
- **PQX-6 and PQX-7.** Reproduced by tests.

The other §9 items are still open as written.

Limits of the final verification:
- **Release bundle and Podman.** A manual CI run does not build the release bundle, install it with Podman, or
  publish. Those steps run on a pull request or a release tag.
- **Container images.** No container engine here, so no image was built or run locally; the CI image job did both.
- **Not re-run at the end.** B2 and B5 to B8, and the frontend runs F1 to F3. The F1 figures for FE-10 are from its
  own commit.
