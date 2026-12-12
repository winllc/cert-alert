# Architecture review

Scope: the whole repository at commit `6c83737` (tag `v0.0.8`). Facts below come from the build files, source tree,
configuration, a migrated PostgreSQL schema and a running instance of the application in an isolated harness
(synthetic data, see [AUDIT_COVERAGE.md](AUDIT_COVERAGE.md)). Finding IDs refer to the other reports in this folder.

## 1. What the application is

cert-alert watches X.509 certificates published in an LDAP directory, both on people and on server entries. It keeps
a local cache of the directory, works out when each certificate expires, whether it is revoked and whether it is ready
for post-quantum cryptography, and then:

- tells owners and administrators by e-mail, in-app notifications and webhooks (Slack, Teams, generic JSON);
- serves a web UI and a token-protected REST API for browsing, searching and exporting the inventory;
- keeps a hash-chained audit trail and forwards it to syslog, Splunk HEC, a JSONL file, stdout or a pull API;
- checks that a licence is present (vendored ENS licence library) and goes read-only or unlicensed when it is not.

It is a single deployable Spring Boot application (a modular monolith). It can run as several replicas that share one
PostgreSQL database. Database locks coordinate the replicas: ShedLock, `job_run` claims and outbox leases.

## 2. Technology stack

| Layer | Technology (version from build / resolved classpath) |
|---|---|
| Language / runtime | Java 21 (Gradle toolchain); container base UBI9 OpenJDK 21, digest-pinned |
| Build | Gradle 9.8.1, Kotlin DSL; tasks `test` (1 GB heap), `a11yTest`, `benchmark`; layered jar |
| Framework | Spring Boot 4.1.1, Spring Framework 7.0.9, Spring MVC on Tomcat 11.0.27 (version override) |
| Security | Spring Security 7.1.1: X.509 client certificates (native TLS or forwarded header), LDAP bind, OIDC (PKCE), SAML 2 (OpenSAML 5.2.3), API bearer tokens, audit-pull tokens |
| Persistence | Spring Data JPA, Hibernate 7.4.5 (`ddl-auto: validate`, `open-in-view: false`, batch size 50), Flyway 12.4.0 (37 SQL + 2 Java migrations), H2 file database by default, PostgreSQL in the `postgres` profile (HikariCP, pool 10) |
| Sessions | Spring Session JDBC (postgres profile) with an allow-listed deserialisation filter; in-memory otherwise |
| Directory | Spring LDAP (paged searches, `LdapTemplate`); UnboundID LDAP SDK for the embedded demo directory |
| Clustering | ShedLock 7.10.1 (JDBC) with renewal (`JobLocks`); database outboxes for mail and webhooks; `job_run` table for manual jobs |
| Crypto / parsing | JDK `CertificateFactory`, Bouncy Castle 1.86, a hand-written DER reader (`revocation/Der.java`), JDK PKIX revocation checker |
| JSON | Jackson 3.1.7 (Boot 4) plus Jackson 2.21.8 on the classpath (GEN-2) |
| Templates | Thymeleaf (pages and e-mail); e-mail templates edited by admins and rendered in a SpEL `SimpleEvaluationContext` sandbox with a `RenderBudget` |
| Frontend | Server-rendered pages; Tabler 1.6.1 (bundles Bootstrap 5 JS), jQuery 4.0.0, DataTables 3.0.4 (server-side mode), 28 application scripts; webjars resolved by webjars-locator-lite |
| Observability | Spring Boot Actuator, Micrometer Prometheus registry on the management port; health groups `liveness` and `readiness` |
| Deployment | Dockerfile (non-root UID 185, `-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError`, HEALTHCHECK `/livez`); Helm chart (1 replica, 768Mi request / 1536Mi limit, 45 s grace); release bundle with docker-compose and PostgreSQL |
| CI | GitHub Actions jobs build, test-postgres (PostgreSQL 17.11), a11y, helm, release-bundle, image (Trivy scan), release; actions pinned by SHA; CodeQL and Dependabot configured |

## 3. Component inventory

Main source: 23 packages under `com.winllc.certalert`, about 60,700 lines, plus the vendored licence library
`com.enssolutions.license` (12 files, 2,103 lines). There are 200 test classes, which ran 1,255 tests on H2.

| Package | Files | Lines | Responsibility |
|---|---:|---:|---|
| service | 51 | 10,048 | Directory sweep and persistence, changelog connector, refresh, revocation, cleanup, prune, probes, notifications, mail outbox |
| security | 42 | 7,318 | Filter chains, X.509 and SSO sign-in, principal resolution, directory groups and standing, consent, session policy, headers |
| pqc | 31 | 5,571 | Post-quantum classification, policy, reports, TLS key-share probe |
| audit | 33 | 5,139 | Hash-chained audit log, forwarders (syslog, Splunk, file, stdout), pull API, retention, verification |
| domain | 32 | 4,568 | JPA entities |
| web | 50 | 4,065 | MVC/REST controllers, DataTables adapters, DTOs, global exception handler |
| webhook | 16 | 2,944 | Endpoint admin, outbox, SSRF guard, HMAC signing, AES-GCM secret storage |
| ldap | 19 | 2,730 | Directory and changelog clients, entry mapping, certificate store, server attributes |
| revocation | 12 | 2,492 | CRL/OCSP fetch policy, CRL cache, DER parsing, issuer certificates, sign-in revocation |
| mailtemplate | 12 | 2,280 | Versioned e-mail templates, sandboxed rendering, preview |
| export | 11 | 2,243 | CSV/XLSX/PDF exports, scheduled reports |
| demo | 11 | 1,981 | Demo profile: embedded LDAP, generated directory, demo security chain |
| repository | 22 | 1,763 | Spring Data repositories and specifications |
| api | 11 | 1,565 | API tokens, scopes, rate limiter, OpenAPI |
| config | 13 | 1,345 | Typed configuration properties |
| inventory | 10 | 1,314 | Certificate inventory API, saved views, bulk contacts |
| cluster | 6 | 861 | `JobLocks` (ShedLock with renewal), `JobRuns` (manual job queue) |
| license | 9 | 769 | Licence state, interceptor, feature gates |
| session | 3 | 490 | JDBC session store configuration, attribute serialisation, sweeper |
| alert | 7 | 476 | Alert dispatch after commit to channels |
| observability | 4 | 324 | Gauges, metrics, management endpoints, audited logger changes |
| scheduling | 2 | 283 | `DirectoryJobScheduler` |
| net | 1 | 136 | Address ranges |

Schema: 42 tables in the migrated PostgreSQL schema, including `flyway_schema_history`, `shedlock` and the Spring
Session tables. Migrations V1 to V44 have documented gaps (V33-V36 and V38 reserved). V42 and V43 are Java migrations
that build indexes with `CREATE INDEX CONCURRENTLY` on PostgreSQL only.

Scheduled work: 14 `@Scheduled` methods.
- 8 cron jobs: users sweep, servers sweep, hourly refresh, digest, revocation, certificate cleanup, prune, audit retention.
- 3 configurable fixed-delay pollers: mail outbox, webhook outbox, scheduled reports.
- 3 fixed pollers: audit flush (5 s), and the session sweeper and audit housekeeping (1 min).

Every cron job runs under a ShedLock name through `JobLocks`. Long-lived threads include the changelog connector
(SmartLifecycle), the audit delivery workers, the outbox workers, the probe and webhook watchdogs, the revocation pool,
the job-lock renewal thread and the `JobRuns` workers. All of them have `@PreDestroy` or SmartLifecycle shutdown.

Security filter chains, in order:

| Order | Chain | Matches | Notes |
|---|---|---|---|
| HIGHEST_PRECEDENCE | `AuditApiSecurityConfig` | `/api/audit/**` | Bearer audit-pull tokens only, stateless |
| +10 | `ApiSecurityConfig` | `/api/v1/**` with a Bearer header | API tokens; only listed method+path pairs; everything else `denyAll` |
| +20 | `StaticAssetsConfig` | `/css`, `/js`, `/img`, `/webjars`, favicon (GET/HEAD) | `ShallowEtagHeaderFilter`, `no-cache` |
| default | `SecurityConfig` | everything else | Form/LDAP, X.509, OIDC, SAML; CSRF on; consent, session policy and read-only-role filters |
| replaces default in demo | `DemoSecurityConfig` | everything | Read-only demo with published accounts |

## 4. Dependency relationships

```mermaid
flowchart LR
  subgraph web[Web tier]
    UI[Thymeleaf pages + jQuery/DataTables/Tabler]
    MVC[web, api, inventory, pqc.web, export, mailtemplate.web, audit admin controllers]
  end
  subgraph core[Domain services]
    SYNC[service: DirectorySyncService / DirectoryPersistenceService]
    CL[service: ChangelogConnector / DirectoryChangeApplier]
    REF[service: CertificateRefresh*]
    REV[revocation + service.RevocationService]
    NOTIF[service: NotificationService / MailOutbox]
    ALERT[alert: AlertDispatcher]
    PQC[pqc]
    AUD[audit: AuditLog + forwarders]
    LIC[license + com.enssolutions.license]
  end
  subgraph infra[Infrastructure]
    REPO[repository + domain JPA]
    LDAPC[ldap clients]
    LOCK[cluster: JobLocks / JobRuns]
    SEC[security]
    WH[webhook]
  end
  UI --> MVC --> core
  SEC --> REPO
  SEC --> LDAPC
  SYNC --> LDAPC
  CL --> LDAPC
  SYNC --> REPO
  CL --> REPO
  REF --> REPO
  REV --> REPO
  SYNC --> ALERT
  REF --> ALERT
  ALERT --> NOTIF
  ALERT --> WH
  core --> AUD --> REPO
  MVC --> LIC
  SYNC --> LOCK
  REF --> LOCK
  REV --> LOCK
  CL --> LOCK
  REPO --> DB[(PostgreSQL / H2)]
  LDAPC --> DIR[(LDAP directory)]
  NOTIF --> SMTP[(SMTP)]
  WH --> HOOKS[(Webhook endpoints)]
  REV --> CA[(CRL / OCSP responders)]
  AUD --> SIEM[(Syslog / Splunk / file)]
```

## 5. Critical execution paths

| # | Path | Where it starts | Findings on the path |
|---|---|---|---|
| P1 | Nightly sweep: paged LDAP read, then parse every certificate, then upsert, then alert after commit | `DirectoryJobScheduler` cron, then `DirectorySyncService.run` | OUT-1 (parser exits the JVM), DB-1 (status regression), DB-2 (lost updates, full rewrite), DB-3 (column overflow), SYNC-10 (paging guard), SYNC-6 (lock renewal) |
| P2 | Changelog follow: poll, apply, advance cursor | `ChangelogConnector` loop | SYNC-1 ('/' DNs deleted), SYNC-3/4/5 (silent divergence), SYNC-7 (no audit), SYNC-9, OUT-1 |
| P3 | Hourly refresh and alerting | `CertificateRefreshService` | DB-1, DB-5, SYNC-13, NOTIFY-3 |
| P4 | Revocation run: fetch CRL/OCSP and record | `RevocationService` cron | OUT-2 (CRL heap), OUT-5 (SSRF oracle), OUT-6, DB-2 |
| P5 | Interactive sign-in (X.509, LDAP, OIDC, SAML) | Security filter chain | SEC-1 (stale entries), SEC-2 (LDAP inside DB transaction), SEC-5, SEC-8, AUD-1, AUD-5 |
| P6 | Table draw: browser, then POST `/api/v1/datatables/*`, then JPA specification, then JSON | DataTables `ajax` | WEB-2, GEN-7, DB-6, FE-2 |
| P7 | Notifications, round-up and e-mail template preview | `NotificationService`, `EmailTemplateAdminController` | NOTIFY-1 (sandbox exits the JVM), NOTIFY-2, FE-1 |
| P8 | Audit write and forwarding | `AuditLog.record` (beforeCommit), `AuditDeliveryService` | AUD-1, AUD-5, AUD-9, AUD-13 |
| P9 | Readiness and liveness | kubelet probes `/actuator/health/{readiness,liveness}` | OPS-1 |

### P6: table draw, traced across layers (measured)

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (DataTables 3, searchDelay 400 ms)
  participant F as Filter chain (CSRF, session, read-only)
  participant C as DirectoryDataTablesController
  participant R as DataTablesRequests.bounded
  participant L as spring-data-jpa-datatables findAll
  participant DB as PostgreSQL
  B->>F: POST /api/v1/datatables/users (JSON, x-csrf-token)
  F->>C: authenticated
  C->>R: cap length, map column names (no column-count / order checks: WEB-2)
  R->>L: specification + pageable
  L->>DB: select count(*) from directory_user  (unfiltered, every draw: GEN-7)
  L->>DB: page select ... where 8 x lower(col) like '%term%' order by earliest_expiry offset/fetch (DB-6)
  L->>DB: filtered count with the same predicate
  DB-->>L: rows
  L-->>C: DataTablesOutput (error string on failure, which becomes a 500: WEB-1, WEB-2)
  C-->>B: JSON rows (about 16 KB per 25 rows)
  B->>B: render; columns without render() are inserted as HTML (FE-2)
```

Measured on the harness (about 3,000 users and 1,000 servers, PostgreSQL 16):
- A default users draw runs 6 SQL statements; a search draw runs 5.
- A search draw takes about twice the median time of a default draw at concurrency 1, and about three times at concurrency 50.

At 200,000 rows the search predicate runs as a sequential scan. A trigram index changes that plan (see
[PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md)).

### P1 and P2: directory to alert

```mermaid
sequenceDiagram
  autonumber
  participant S as Scheduler / ChangelogConnector
  participant K as JobLocks (ShedLock + renewal)
  participant D as LDAP directory
  participant P as DirectoryPersistenceService
  participant X as CertificateParser + Der
  participant DB as Database
  participant A as AlertDispatcher (afterCommit)
  S->>K: runExclusively("users")
  K-->>S: lock (renewed every atMost/2: SYNC-6)
  loop each page (paged search, cookie trusted: SYNC-10)
    S->>D: search page
    D-->>S: entries + userCertificate values
    S->>P: upsert batch (now = sweep start time: DB-1)
    P->>X: parse each DER value
    Note over X: crafted length leads to new byte[~2^31] and OOM, then the JVM exits (OUT-1)
    P->>DB: load entities, full-row UPDATE of every certificate (DB-2)
    P-->>A: alertable transitions
    A->>DB: REQUIRES_NEW per channel while holding the first connection (NOTIFY-3)
  end
  Note over S,D: Changelog path re-reads a DN as a String (JNDI composite name): '/' DNs read as missing, then deleted without audit (SYNC-1, SYNC-7)
```

### P5: certificate sign-in

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (client certificate)
  participant X as X509AuthenticationFilter
  participant S as X509DirectoryUserDetailsService
  participant R as SignInRevocation (OCSP/CRL)
  participant DB as Database (Hikari)
  participant G as DirectoryGroups (LDAP)
  B->>X: request (every request, nothing stored in the session)
  X->>S: loadUserDetails
  S->>R: revocation check, outside the transaction
  S->>DB: open read-only transaction (connection held)
  S->>DB: fingerprint lookup in cached_certificate (no live directory standing check: SEC-1)
  S->>G: memberOf read when the 5 min cache has expired (inside the transaction, no single-flight: SEC-2)
  G-->>S: groups (up to the 60 s read timeout)
  S-->>X: principal
```

## 6. Data flow and deployment

```mermaid
flowchart TB
  user((Users / admins / auditors)) -->|HTTPS, optional client cert| ingress[Ingress / reverse proxy]
  ingress -->|X-ENS client-cert header + proxy secret, or TLS passthrough| app
  subgraph pod[Pod: cert-alert container, UID 185, 1536Mi limit]
    app[Spring Boot app :8080]
    mgmt[Management port: health, prometheus]
  end
  kubelet[kubelet probes] --> mgmt
  prom[Prometheus] --> mgmt
  app <-->|JDBC, Hikari 10| pg[(PostgreSQL: cache, sessions, outboxes, audit, locks, licence)]
  app -->|paged search, changelog, writes| ldap[(LDAP / 389DS / AD)]
  app -->|SMTP| smtp[(Mail relay)]
  app -->|HTTPS, SSRF-guarded| hooks[(Slack / Teams / webhooks)]
  app -->|HTTP/LDAP from certificate CDP/AIA| pki[(CRL / OCSP)]
  app -->|TLS probe| servers[(Monitored servers)]
  app -->|UDP/TCP/TLS syslog, HEC, file| siem[(SIEM)]
```

Multi-instance behaviour:
- Cron jobs, the changelog connector and audit delivery each run on one replica at a time under a ShedLock name.
- Outboxes are claimed with leases. Sessions are in JDBC.
- Some caches are per replica: e-mail template snapshot (NOTIFY-2), group cache, licence state cache, and the audit sink cursor for stdout and file (AUD-11).
- The audit JSONL file on a ReadWriteOnce PVC does not suit several replicas (OPS-7).
- Readiness currently includes the shared database (OPS-1). A slow database therefore removes every replica at once.

## 7. Architectural risks

| Risk | Why it matters | Findings |
|---|---|---|
| Unbounded allocation plus `-XX:+ExitOnOutOfMemoryError` | Any parser or renderer that can be pushed into a huge allocation ends the process. Directory content and admin-edited templates are such inputs. | OUT-1, NOTIFY-1, OUT-2, AUD-13, PQX-5, PQX-6, OPS-3 |
| Directory content trusted as well-formed | Values flow into the DER parser, fetch targets, logs, chat markup, HTML cells and fixed-width columns | OUT-1, OUT-5, OUT-6, OUT-7, FE-2, DB-3, NOTIFY-10 |
| Directory I/O tied to database connections | An LDAP brown-out drains the Hikari pool and the whole replica stalls. With `db` in readiness, every replica leaves the load balancer. | SEC-2, NOTIFY-3, SYNC-6, OPS-1 |
| Whole-entity read-modify-write without versioning | Concurrent jobs overwrite each other's columns (revocation status, alert state, token revocation) | DB-2, AUD-3, DB-10, NOTIFY-2 |
| Changelog cursor semantics | Several paths advance or keep the cursor without the matching work. The UI still shows "Live". | SYNC-3, SYNC-4, SYNC-5 |
| DNs handled as strings | JNDI composite-name parsing and naive comma splitting corrupt identity | SYNC-1, SYNC-8, SYNC-9 |
| Error-handling contract | Client errors become 500s and ERROR logs; ResponseStatusException reasons are dropped | WEB-1, WEB-2, WEB-10, WEB-8, PQX-11 |
| Sign-in trusts the cache | Deleted or disabled people keep access until a prune | SEC-1 |
| Duplicated policy lists | Lists maintained twice drift apart | WEB-3 (read-only POSTs), OUT-8 (three address guards), SEC-7 (consent exemptions) |

Strengths observed:
- **Clear layering.** Network I/O is deliberately kept out of transactions for revocation, mail and webhooks, and `NoTransactionAcrossNetworkTest` enforces it.
- **Fail-closed audit chain.** The audit log serialises writes and fails the caller's transaction when the audit write fails.
- **Bounded caches.** Most in-memory maps are bounded.
- **SSRF protection for webhooks.** The webhook guard is thorough.
- **Hardened container and chart.** The image runs as non-root and is digest-pinned, and the chart sets a strict securityContext.
- **Supply-chain controls.** GitHub Actions are pinned by SHA.
- **Strong test base.** 1,255 tests passed on the audited commit.

## 8. Dependency and build findings

### GEN-1: QueryDSL code-generation tooling is shipped in the production runtime
| Field | Value |
|---|---|
| 1. ID | GEN-1 |
| 2. Title | spring-data-jpa-datatables 8.0.0 brings QueryDSL code generation (querydsl-apt, codegen, Eclipse compiler, classgraph) into the runtime classpath |
| 3. Category | Dependency / Build |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `build.gradle.kts` (the `com.github.darrachequesne:spring-data-jpa-datatables` dependency) |
| 7. Class / method / plugin | Gradle `implementation` configuration |
| 8. Description | The resolved runtime classpath contains `querydsl-apt`, `querydsl-codegen`, `codegen-utils`, `ecj` 3.26.0 (about 3.1 MB) and `classgraph` (about 557 KB): about 4.4 MB in all. These are annotation-processing tools. The application has no QueryDSL code: `grep -r com.querydsl src` finds nothing. |
| 9. Root cause | The library declares QueryDSL as a regular dependency for its optional QueryDSL repositories |
| 10. Conditions to reproduce | `./gradlew dependencies --configuration runtimeClasspath` |
| 11. Affected execution path | Image size, class-path scanning at startup, attack surface (a Java compiler in production) |
| 12. User-facing / operational impact | Larger image and jar; more components to track in vulnerability scans |
| 13. Behaviour under increased load | Not load-dependent |
| 17. Estimated effort | S |
| 18. Regression risk | Low. Spring Data only activates QueryDSL support when QueryDSL types are present and used; confirm with the full test suite. |
| 19. Validation / regression test | Full `./gradlew test`. Check that `runtimeClasspath` no longer lists `com.querydsl` or `ecj`. Optional guard test: the bootJar contains no `ecj-*.jar`. |
| 20. Supporting evidence | Lead-resolved runtime classpath (`gradle dependencies`), grep of `src/` for QueryDSL |

**14. Existing code excerpt**
```kotlin
implementation("com.github.darrachequesne:spring-data-jpa-datatables:8.0.0")
```
**15. Recommended remediation.** Exclude the QueryDSL group from this dependency.
**16. Proposed code change**
```kotlin
implementation("com.github.darrachequesne:spring-data-jpa-datatables:8.0.0") {
    exclude(group = "com.querydsl")
}
```

### GEN-2: Two Jackson major lines on the runtime classpath
| Field | Value |
|---|---|
| 1. ID | GEN-2 |
| 2. Title | Jackson 2.21.8 and Jackson 3.1.7 are both on the runtime classpath |
| 3. Category | Dependency |
| 4. Severity | Informational |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `build.gradle.kts` (BOM overrides `jackson-bom` 3.1.7 and `jackson-2-bom` 2.21.8) |
| 7. Class / method / plugin | spring-data-jpa-datatables, OpenSAML (Jackson 2); Spring Boot 4 (Jackson 3) |
| 8. Description | Boot 4 uses Jackson 3 (`tools.jackson`). The DataTables library and OpenSAML still need Jackson 2 (`com.fasterxml.jackson`). Both lines are present and both are explicitly version-managed. |
| 9. Root cause | Third-party libraries have not yet moved to Jackson 3 |
| 10. Conditions to reproduce | Inspect the runtime classpath |
| 11. Affected execution path | DataTables request binding uses whichever ObjectMapper the library uses |
| 12. User-facing / operational impact | Two sets of JSON CVEs to track; small footprint cost. No defect observed. |
| 13. Behaviour under increased load | Not load-dependent |
| 17. Estimated effort | n/a (track only) |
| 18. Regression risk | n/a |
| 19. Validation / regression test | Keep both BOM overrides under Dependabot; nothing to change now |
| 20. Supporting evidence | Lead-resolved runtime classpath |

**14. Existing code excerpt** - BOM overrides in `build.gradle.kts`. **15. Recommended remediation** - no change; keep both
lines patched and drop Jackson 2 when the libraries support Jackson 3. **16. Proposed code change** - none.

### GEN-5: Removal-deprecated API use and Gradle deprecations
| Field | Value |
|---|---|
| 1. ID | GEN-5 |
| 2. Title | javac `[removal]` warnings in SecurityConfig and Gradle `registering` deprecations |
| 3. Category | Maintainability / Build |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/SecurityConfig.java:317-318`; `build.gradle.kts:165,177` |
| 7. Class / method / plugin | `DelegatingAuthenticationEntryPoint` constructor and `setDefaultEntryPoint`; Gradle task registration delegate |
| 8. Description | The compiler reports APIs marked for removal in Spring Security 7. Gradle reports deprecated delegate usage that a later Gradle major will reject. |
| 9. Root cause | Upgrades left older API styles in place |
| 10. Conditions to reproduce | `./gradlew compileJava` |
| 11. Affected execution path | Authentication entry point selection (API 401 versus login redirect) |
| 12. User-facing / operational impact | None today. A future framework or Gradle upgrade will fail to compile. |
| 13. Behaviour under increased load | Not load-dependent |
| 17. Estimated effort | S |
| 18. Regression risk | Low. Behaviour of the entry point must be kept: `/api/**` returns 401, pages redirect to login. |
| 19. Validation / regression test | Existing tests asserting a 401 for `/api/**` and a redirect for pages; build with `-Werror` for removal warnings |
| 20. Supporting evidence | Baseline compile output |

**14-16.** Replace the deprecated constructor with the builder form Spring Security 7 provides for
`DelegatingAuthenticationEntryPoint`. Replace `val x by tasks.registering` with `tasks.register("x") { ... }`.
Check exact signatures against the Spring Security 7.1 API before changing them. No code is proposed here
without compiling it.

Other dependency observations are in [SECURITY_REPORT.md](SECURITY_REPORT.md) (OPS-10: images pinned by tag only, no
Gradle dependency verification) and [BUG_REPORT.md](BUG_REPORT.md) (OPS-15: expired `.trivyignore` entries). No
dependency is recommended for upgrade only because it is old. The versions in use are current patch releases, and
Tomcat, Jackson, Guava and Bouncy Castle are already pinned to patched versions on purpose.
