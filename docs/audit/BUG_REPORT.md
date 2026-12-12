# cert-alert: Bug Report

## Scope

This report covers the functional defects, reliability defects and deployment/configuration defects found in the audit of cert-alert at commit `6c83737` (tag `v0.0.8`). It is the home document for the 69 findings listed in the summary table. Each one is written in full below.

Findings that live in other documents are referred to by ID and home document only:
- `SECURITY_REPORT.md`
- `PERFORMANCE_REPORT.md`
- `FRONTEND_PLUGIN_AUDIT.md`
- `ARCHITECTURE_REVIEW.md`

The baseline was taken before any change:
- **H2:** 1255 tests passed, 0 failed, 2 skipped.
- **PostgreSQL 16.15:** 1256 tests passed, 0 failed, 1 skipped.
- **CI:** run 47578165122 on that commit passed every job: build, test-postgres, a11y, helm, release-bundle, image and release.

Where it says so, a finding includes evidence the lead auditor gathered against a running instance of HEAD. That instance used profiles test+demo on PostgreSQL 16.15 with a generated directory of 4,007 entries. These items are marked "Lead verification".

Conventions:
- **Severity:** Critical, High, Medium, Low, Informational.
- **Confidence:** Confirmed, High confidence, Potential.
- **Effort:** S, M, L.
- **Paths:** relative to the repository root.
- **Field 13:** describes how the defect behaves as load grows, worked out from the mechanism. It contains no measured numbers unless the inputs had them.

## Summary table

| ID | Title | Category | Severity | Confidence | Area |
|---|---|---|---|---|---|
| FE-1 | "Add a base DN" form throws under jQuery 4 (`$.trim` removed); the documented way to turn notifications back on does nothing | Bug | High | Confirmed | Frontend |
| SYNC-1 | String DNs parsed as JNDI composite names: entries with "/" or "\\" are deleted on every changelog change; cleanup and attribute edits never reach them | Bug | High | Confirmed | Directory sync & changelog |
| DB-1 | Sweep evaluates every certificate as of its start time and moves statuses backwards that the hourly refresh already advanced | Bug / data correctness | Medium | High confidence | Directory sync & changelog |
| DB-2 | Lost updates on cached_certificate: no @Version, full-row UPDATEs, every sweep rewrites every certificate row | Concurrency / data integrity | Medium | High confidence | Persistence |
| FE-3 | Project editing controls shown to users who may not use them; the 403 is treated as an expired session and sends the user to /login | Bug | Medium | High confidence | Frontend |
| FE-4 | Contact and project pickers cannot be used from the keyboard | Bug (accessibility) | Medium | High confidence | Frontend |
| FE-5 | Search and paging requests have no stale-response guard (mainly the audit-log search) | Reliability | Medium | High confidence | Frontend |
| GEN-4 | CI test-postgres job never sets CERT_ALERT_TEST_POSTGRES_URL, so PostgresMigrationTest never runs in CI | Test | Medium | Confirmed | Deployment & CI |
| NOTIFY-2 | Template editor on another replica shows old text under the new version number; saving from it silently overwrites the newer edit | Concurrency / Bug | Medium | High confidence | Notifications & templates |
| OPS-1 | Database is back in the readiness group; a lost merge hunk reverted a deliberate fix | Reliability / availability | Medium | Confirmed | Deployment & CI |
| OPS-2 | Images and release bundle published without waiting for test-postgres, Helm validation or bundle checks | CI/CD gating | Medium | Confirmed | Deployment & CI |
| OPS-4 | Audit JSONL file has no total size cap; `keep` counts days; disk-full fails silently | Logging / reliability | Medium | High confidence | Deployment & CI |
| OUT-3 | A changed or missing webhook secret key locks administrators out of all webhook management | Correctness / availability | Medium | High confidence | Outbound integrations |
| PQX-3 | Classifier calls a certificate "quantum-safe" without checking that the policy accepts its signature | Bug (compliance) | Medium | Confirmed | PQC |
| SYNC-3 | Gap recovery moves the cursor past the gap before the recovery sweep runs | Reliability | Medium | High confidence | Directory sync & changelog |
| SYNC-4 | A cursor ahead of the directory's lastChangeNumber is never detected; connector stalls silently and reports "Live" | Reliability | Medium | High confidence | Directory sync & changelog |
| SYNC-5 | Any failure to read changelog bounds is treated as "none published"; first start positions at 0 and can stall permanently | Reliability | Medium | High confidence | Directory sync & changelog |
| SYNC-6 | JobLocks renewal retries only when the lock expires, and a hung renewal is never detected | Concurrency | Medium | High confidence | Directory sync & changelog |
| WEB-1 | GlobalExceptionHandler turns ordinary client errors into 500s and drops ResponseStatusException reasons | Bug / Reliability | Medium | Confirmed | Web & API |
| AUD-8 | Integrity verification running during retention reports a false "broken" at ALERT severity | Correctness / false alarm | Low | High confidence | Audit & licensing |
| AUD-10 | License installed before it is audited; an audit-write failure tells the admin it was not saved | Correctness / audit completeness | Low | High confidence | Audit & licensing |
| AUD-11 | Delivery panel backlog for stdout and file outputs is wrong after a restart or with several replicas | Observability correctness | Low | Confirmed | Audit & licensing |
| AUD-14 | ShedLock contention logged at INFO on every poll on replicas that do not hold the lock | Operability (log noise) | Low | Confirmed | Audit & licensing |
| AUD-15 | AuditLog.origin() caches a failed installation-id lookup for the life of the JVM | Audit accuracy | Low | Potential | Audit & licensing |
| DB-3 | Certificate-derived values not clipped to their columns; audit summaries embed the subject DN in VARCHAR(1000) | Bug / reliability | Low | High confidence | Persistence |
| DB-5 | An optimistic-lock collision on an owner summary aborts the whole hourly refresh run | Reliability / concurrency | Low | Potential | Persistence |
| DB-8 | TIMESTAMP-without-time-zone columns are correct only when the postgres profile's connection-init-sql is active | Data correctness / configuration | Low | Potential | Persistence |
| FE-6 | Column-search inputs for columns hidden at startup are never wired; one shared debounce drops a second column | Bug | Low | High confidence | Frontend |
| FE-7 | Create forms have no double-submit protection | Reliability | Low | High confidence | Frontend |
| FE-8 | Copying a one-time secret ignores clipboard failure and always says "Copied" | Reliability | Low | High confidence | Frontend |
| FE-9 | Scripts ignore the context path (~65 hard-coded root URLs, including both login redirects) | Bug | Low | High confidence | Frontend |
| FE-11 | Audit log rows open the event detail only with a mouse | Bug (accessibility) | Low | High confidence | Frontend |
| GEN-3 | Startup ordering: demo round-up runs before the allowed base DN list is seeded | Bug | Low | Confirmed (demo profile) | Notifications & templates |
| NOTIFY-4 | A template change is committed before, and separately from, its audit record | Reliability (audit integrity) | Low | High confidence | Notifications & templates |
| NOTIFY-5 | Template cache can keep serving the old template after an edit | Concurrency | Low | Potential | Notifications & templates |
| NOTIFY-6 | Previewing against a real entry shows certificates the round-up would never send | Bug | Low | High confidence | Notifications & templates |
| NOTIFY-7 | `trim()` removes read notifications inside `repeat-after`, and removes unchanged round-ups | Bug | Low | High confidence | Notifications & templates |
| NOTIFY-8 | The round-up reports deferred messages as emailed | Bug (reporting) | Low | High confidence | Notifications & templates |
| NOTIFY-9 | Rehearsals increment the truncation metric meant for real runs | Bug (observability) | Low | High confidence | Notifications & templates |
| OPS-5 | Release bundle compose file sets no memory limit and no stop grace period | Reliability / runtime configuration | Low | High confidence | Deployment & CI |
| OPS-6 | docker-compose.yml calls itself "Postgres-backed" but runs on H2 in the container's writable layer | Runtime configuration | Low | Confirmed | Deployment & CI |
| OPS-7 | Audit file on a PVC with more than one replica: every pod mounts the same RWO claim and writes the same file | Multi-instance / deployment | Low | High confidence | Deployment & CI |
| OPS-9 | Dev profile and its sample directory ship in the production jar | Misconfiguration hazard | Low | Confirmed | Deployment & CI |
| OPS-11 | Embedded-database password regenerated on every render without cluster access (helm template, Argo CD) | Deployment correctness | Low | High confidence | Deployment & CI |
| OPS-13 | Image HEALTHCHECK is HTTP-only; bundle installer's wait is shorter than a long first migration | Runtime configuration | Low | Confirmed | Deployment & CI |
| OPS-14 | 389ds stand-in breaks on service passwords containing `\|`, `&` or `\` | Dev/demo tooling | Low | Confirmed | Deployment & CI |
| OUT-9 | Probe reports a false NAME_MISMATCH for IPv6-literal endpoints | Correctness | Low | High confidence | Outbound integrations |
| OUT-10 | PQC test checks truncated to 4000 characters of JSON, after which every check silently disappears | Correctness | Low | High confidence | Outbound integrations |
| PQX-9 | Endpoint-test outcome counts silently stop at 1000 servers | Bug | Low | High confidence | PQC |
| PQX-10 | A policy change during a running walk is refused, and the walk keeps writing the old policy | Concurrency | Low | High confidence | PQC |
| PQX-11 | Input length and range checks do not match the database (500s, reports that fail every run) | Reliability / validation | Low | High confidence | Web & API |
| SEC-3 | Flash attributes are silently dropped with the JDBC session store | Bug | Low | Confirmed | Security & sessions |
| SEC-6 | Identifier fallback never matches emailAddress or mail in the certificate subject | Bug | Low | Confirmed | Security & sessions |
| SEC-7 | Consent banner blocks machine endpoints: SAML SP metadata, the OpenAPI document and /actuator/info | Bug | Low | High confidence | Security & sessions |
| SEC-8 | Repeated-failure counter not reset on a successful sign-in (keys differ), raising false ALERTs | Bug | Low | High confidence | Security & sessions |
| SEC-9 | Concurrent-session limit can be exceeded through races; in-memory bookkeeping is O(users) per event | Concurrency / Performance | Low | Potential | Security & sessions |
| SYNC-8 | Refreshing a server after an attribute edit stores the directory's spelling of the base DN, creating a duplicate row | Bug | Low | Confirmed | Directory sync & changelog |
| SYNC-9 | A modrdn of an RDN with an escaped comma computes an invalid new DN; the entry vanishes until the next sweep | Bug | Low | Confirmed | Directory sync & changelog |
| SYNC-10 | Paged search has no guard against a server that omits the paged response control or repeats the cookie | Reliability | Low | Potential | Directory sync & changelog |
| WEB-3 | License read-only mode refuses reading POSTs (PQC exports, template preview) | Bug | Low | High confidence | Web & API |
| WEB-7 | Check-then-insert uniqueness gives 500s under concurrency; names unique case-insensitively in code, case-sensitively in the DB | Reliability / Database | Low | High confidence | Web & API |
| WEB-8 | Server attribute definition input not validated; bad input gives 500s | Bug | Low | Confirmed | Web & API |
| WEB-9 | Bulk contact add reports a missing user as every server "not found" | Bug | Low | Confirmed | Web & API |
| WEB-10 | Page numbers unbounded on the inventory API and audit event search (500 on overflow, deep OFFSET scans) | Bug / Performance | Low | Confirmed | Web & API |
| WEB-12 | Implementation and OpenAPI contract disagree; the rename response reports zero counts | Bug | Low | Confirmed | Web & API |
| DB-11 | A failed non-transactional V42/V43 migration needs `flyway repair`, which is not documented; README names the wrong file | Operability / documentation | Informational | Potential | Persistence |
| OPS-15 | Informational deployment items: expired .trivyignore entries, unverified pinned overrides, Helm defaults | Supply chain / configuration | Informational | Confirmed (configuration) | Deployment & CI |
| SYNC-14 | The lock-at-least-for countdown is wrong under ShedLock's database-time unlock (no effect with defaults) | Concurrency | Informational | High confidence | Directory sync & changelog |
| WEB-14 | Small inaccuracies in the authorization UI (token state, auditor edit controls) | Bug | Informational | Confirmed | Web & API |

---

## Directory sync & changelog

### SYNC-1: DNs are passed to LdapTemplate as Strings and parsed as JNDI composite names; entries whose DN contains "/" or "\\" are deleted from the cache on every changelog change, and cleanup and attribute edits never reach them
| Field | Value |
|---|---|
| 1. ID | SYNC-1 |
| 2. Title | DNs are passed to LdapTemplate as Strings and parsed as JNDI composite names; entries whose DN contains "/" or "\\" are deleted on every changelog change, and cleanup and attribute edits never reach them |
| 3. Category | Bug |
| 4. Severity | High |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/LdapEntryReader.java:84-91`<br>`src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java:120-142, 145-167`<br>`src/main/java/com/winllc/certalert/ldap/ChangelogConnection.java:48-49`<br>`src/main/java/com/winllc/certalert/ldap/LdapCertificateStore.java:53, 88` (used by `src/main/java/com/winllc/certalert/service/CertificateCleanupProcessor.java:154-160`)<br>`src/main/java/com/winllc/certalert/ldap/LdapServerAttributes.java:64-65, 94, 104-105` |
| 7. Class / method / plugin | `LdapEntryReader.readOne` (via `readUser`/`readServer`); `DirectoryChangeApplier.reread`/`removed`; `LdapCertificateStore` read/remove; `LdapServerAttributes` read/replace/reread; spring-ldap `LdapTemplate.search(String, …)` and `modifyAttributes(String, …)` |
| 8. Description | The String overloads parse the DN as a JNDI composite name, where "/" separates components and "\\" is an escape character. The sweep stores the correct DN (from `getNameInNamespace()`). Re-reading that DN as a String breaks it apart: `cn=web/01,ou=servers,…` becomes a lookup of base `cn=web`. The changelog connection ignores NameNotFound, so the read comes back empty. DirectoryChangeApplier then treats the entry as gone and deletes the row. ON DELETE CASCADE also removes the row's certificates and its hand-entered contacts, aliases and project memberships. Certificate cleanup gets NameNotFoundException ("no longer in the directory"). The server-attribute page cannot read or write these entries. |
| 9. Root cause | String DN overloads are used instead of the `Name` (LdapName) overloads on a base-less context source. |
| 10. Conditions to reproduce | Any person or server whose DN contains "/" (for example `ou=R&D/Eng`, or `cn=HTTP/web01,…` named after a service principal) or an escaped backslash in an RDN. The deletion path needs the changelog connector; the other paths need certificate cleanup or an attribute edit. |
| 11. Affected execution path | Changelog: `ChangelogConnector.run` → `pollOnce` → `applyAndAdvance` → `DirectoryChangeApplier.apply` (ADD/MODIFY) → `reread` → `LdapEntryReader.readUser/readServer` → `readOne` → `ldapTemplate.search(dn, …)` → empty → `removed(dn)` → `deleteByDn`.<br>Cleanup: `CertificateCleanupProcessor` → `LdapCertificateStore.read` → NameNotFoundException. |
| 12. User-facing / operational impact | Every modify of such an entry deletes it from the cache with no audit record (SYNC-7, see SECURITY_REPORT.md). The next sweep re-adds it as new, so alert transitions in between are lost. Hand-entered contacts, aliases and project memberships are lost permanently. Revoked or expired certificates on these entries are never cleaned up. The server-attribute page does not work for them. |
| 13. Behaviour under increased load | Not load-dependent: one changelog ADD/MODIFY of an affected entry is enough. Total damage scales with the number of affected entries and how often they change. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ChangelogConnectorTest** (in-memory directory): add `uid=alice,ou=R&D/Eng,…` and a server `cn=HTTP/web01,…`; sweep; modify each through LDAP; poll; assert both rows (and a contact added to the server) still exist.<br>**CertificateCleanupTest**: run cleanup against the "/" DN and assert the certificate is removed from the entry. |
| 20. Supporting evidence | Reviewer reproduction in `SYNC/repro/LdapRepro.java` (reviewer harness, not committed) and `LdapRepro2.java` (UnboundID in-memory directory with spring-ldap-core 4.1.1). Output:<br>`sweep stores: [cn=web/01,ou=servers,dc=example,dc=test]`<br>`re-read by string DN … FAILED: NameNotFoundException: … base entry 'cn=web' does not exist`<br>`re-read by LdapName 'cn=web/01,…': [cn=web/01,…]`<br>`changelog-style re-read 'uid=alice,ou=R&D/Eng,dc=example,dc=test': EMPTY -> applier would delete it from the cache`<br>`changelog-style re-read 'cn=back\\slash,…': EMPTY`<br>**Lead verification:** confirmed the String-DN calls at LdapEntryReader.java:84 (`ldapTemplate.search(dn, …)`) and LdapCertificateStore.java:53 and :88. Not re-run end to end, because the demo profile has no changelog.<br>Outside this slice, `security/CertificateMapping.java`, `security/sso/SsoIdentityResolver.java` and `demo/DemoAccounts.java` also use LdapTemplate; they were not checked for this pattern. |

**14. Existing code excerpt**
```java
// LdapEntryReader.java:84, :91
List<T> found = ldapTemplate.search(dn, filter, controls, (ContextMapper<T>) ctx -> {
return found.isEmpty() ? Optional.empty() : Optional.ofNullable(found.getFirst());
// ChangelogConnection.java:49
this.template.setIgnoreNameNotFoundException(true);
// DirectoryChangeApplier.java:141, :150
return removed(dn);
count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
// LdapCertificateStore.java:88
template.modifyAttributes(dn, modifications);
```
**15. Recommended remediation** - Wherever a DN comes from data, use the `Name` overloads: build an `LdapName` with `LdapUtils.newLdapName(dn)`. This applies in LdapEntryReader, LdapCertificateStore (read and modify) and LdapServerAttributes (read, replace, reread).

**16. Proposed code change**
```java
import org.springframework.ldap.support.LdapUtils;

// LdapEntryReader.readOne
List<T> found = ldapTemplate.search(LdapUtils.newLdapName(dn), filter, controls, mapper);
// LdapCertificateStore / LdapServerAttributes
template.search(LdapUtils.newLdapName(dn), "(objectClass=*)", controls, mapper);
template.modifyAttributes(LdapUtils.newLdapName(dn), modifications);
```

### DB-1: A sweep evaluates every certificate as of the moment it started, so it moves statuses backwards that the hourly refresh has already advanced; alerts are duplicated and the history is false
| Field | Value |
|---|---|
| 1. ID | DB-1 |
| 2. Title | A sweep evaluates every certificate as of its start time, so it moves statuses backwards that the hourly refresh already advanced (duplicate alerts, false history) |
| 3. Category | Bug / data correctness (concurrency) |
| 4. Severity | Medium |
| 5. Confidence | High confidence (the code path is confirmed; how often it happens depends on sweep duration) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/DirectorySyncService.java:75, 80, 83, 185-189`<br>`src/main/java/com/winllc/certalert/service/DirectoryPersistenceService.java:474-503, 501-513`<br>`src/main/java/com/winllc/certalert/domain/CachedCertificate.java:297-303`<br>`src/main/java/com/winllc/certalert/service/CertificateRefreshService.java:54`<br>`src/main/java/com/winllc/certalert/service/CertificateRefreshPageProcessor.java:70-100`<br>`src/main/java/com/winllc/certalert/scheduling/DirectoryJobScheduler.java:109-131`<br>`src/main/resources/application.yml:279-282` |
| 7. Class / method / plugin | `DirectorySyncService.run` / `BatchCollector.write`; `DirectoryPersistenceService.reconcileCertificates`; `CachedCertificate.updateStatus`; `CertificateRefreshPageProcessor.refreshPage` |
| 8. Description | Every batch of a sweep uses the sweep's start time as `now`, however long the run takes. The hourly refresh (`refresh-cron: "0 15 * * * *"`) runs under its own lock, "refresh", so it runs during sweeps and uses the real current time. Suppose a certificate crosses a threshold after the sweep started. The refresh moves it forward (VALID→EXPIRING_SOON or EXPIRING_SOON→EXPIRED), alerts, and sets lastAlertSeverity. When the sweep later reaches the owner, it re-evaluates the certificate at the older instant and moves it back. EXPIRED→EXPIRING_SOON is an alertable transition, so the sweep sends an "expiring" alert (0 days, CRITICAL) for a certificate that has already expired. EXPIRING_SOON→VALID clears lastAlertSeverity. The next refresh moves the status forward again and alerts again. |
| 9. Root cause | The sweep's start time serves two purposes: "seen at" (needed by markSynced and the prune) and "evaluated at" (status and alerts). Nothing stops a re-evaluation at an instant older than `cachedAt`. CachedCertificate has no `@Version`, so the concurrent update is not detected (see DB-2). |
| 10. Conditions to reproduce | Any sweep that runs past :15. Users start at 02:00, servers at 04:00, and application.yml:52-54 plans for "a two-hour sweep". Example: a certificate with notAfter 02:10.<br>1. The 02:15 refresh marks it EXPIRED and sends a CRITICAL alert.<br>2. The users sweep reaches its owner at 02:40 and evaluates as of 02:00, giving EXPIRING_SOON plus an alert.<br>3. At 03:15 `findStale` (status <> EXPIRED) picks it up and alerts a third time.<br>The same happens at the warning and critical thresholds. |
| 11. Affected execution path | `DirectoryJobScheduler.syncUsers` → `DirectorySyncService.run` (startedAt) → `BatchCollector.flush` → `write(now=startedAt)` → `DirectoryPersistenceService.upsertUsers/upsertServers` → `reconcileCertificates` → `evaluator.evaluate(notAfter, now)` → `updateStatus` → `alertDispatcher.dispatch`. Then `CertificateRefreshPageProcessor.refreshPage` → `findStale` → `updateStatus` → `raiseAlert`. |
| 12. User-facing / operational impact | Contradictory and duplicate alerts to owners and every alert channel, including a misleading "expires in 0 days" alert for an expired certificate. Spurious backward CERTIFICATE_STATUS_CHANGED audit entries (EXPIRED→EXPIRING_SOON→EXPIRED) stamped with the sweep's start time. Roll-up counts flicker. NotificationService's 7-day repeat-after covers owner notifications. Whether webhooks and the ALERT_SENT record are deduplicated was not verified (Potential). |
| 13. Behaviour under increased load | Grows with sweep duration: the window is every hour the sweep spans. Also grows with estate size. Reviewer estimate: about 3 certificates cross each threshold per 15 minutes at about 100k certificates with one-year lifetimes, so a handful are affected per long sweep, every night. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (the prune cutoff uses last_synced_at, not the evaluation time) |
| 19. Validation / regression test | **DirectorySyncServiceTest** (extend), with a mutable clock:<br>1. Start a sweep at T and pause it after the first batch.<br>2. Advance the clock past a certificate's notAfter and run the refresh, which marks it EXPIRED and alerts.<br>3. Resume the sweep.<br>Assert the status is still EXPIRED, there is no second alert, and there is no EXPIRED→EXPIRING_SOON audit event. |
| 20. Supporting evidence | **Also reported as: SYNC-2** (merged by the register; this finding uses SYNC-2's remediation and test). Code excerpts below. CertificateStatusEvaluator.java:25-35: the status depends only on notAfter and now. CertificateRefreshService.java:54: `Instant now = Instant.now(clock);`. CachedCertificate.java:300-301 clears lastAlertSeverity for non-alertable statuses. |

**14. Existing code excerpt**
```java
// DirectorySyncService.java:75, :80, :187
Instant startedAt = Instant.now(clock);
BatchCollector<T> collector = new BatchCollector<>(job, startedAt);
? persistenceService.upsertUsers((List<LdapUserEntry>) entries, now, actor)
// DirectoryPersistenceService.java:475, :489
CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), now);
if (!isNew && current != previous && current.isAlertable()) {
// application.yml:282
refresh-cron: "0 15 * * * *"
```
**15. Recommended remediation** - Keep `startedAt` for `markSynced` (seen-at, used by the prune). Evaluate status with a fresh instant per batch. Never move a status back in time: if the stored `cachedAt` is later than the batch's evaluation instant, evaluate at `cachedAt`.

**16. Proposed code change**
```java
// DirectorySyncService.BatchCollector.write
Instant evaluatedAt = Instant.now(clock);
persistenceService.upsertUsers(entries, now /* seenAt */, evaluatedAt, actor);

// DirectoryPersistenceService.reconcileCertificates
Instant at = certificate.getCachedAt() != null && certificate.getCachedAt().isAfter(evaluatedAt)
        ? certificate.getCachedAt() : evaluatedAt;
CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), at);
```

### SYNC-3: Gap recovery moves the cursor past the gap before the recovery sweep runs; if the sweep fails or is interrupted, the gap is forgotten and the cache stays quietly wrong
| Field | Value |
|---|---|
| 1. ID | SYNC-3 |
| 2. Title | Gap recovery moves the cursor past the gap before the recovery sweep runs; a failed or interrupted sweep leaves the cache quietly wrong |
| 3. Category | Reliability |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/ChangelogConnector.java:341-355` (handleGap), `367-376` (fullSweep)<br>`src/main/java/com/winllc/certalert/service/ChangelogCursorStore.java:74-78` (recordGap, REQUIRES_NEW)<br>`src/main/java/com/winllc/certalert/domain/ChangelogCursor.java:119-122` |
| 7. Class / method / plugin | `ChangelogConnector.handleGap` / `fullSweep`; `ChangelogCursorStore.recordGap`; `ChangelogCursor` |
| 8. Description | `recordGap` commits `lastChangeNumber = first - 1` in its own transaction before `fullSweep` runs. If either sweep throws, the next poll finds the cursor contiguous with the changelog, so `hasGap` is false and nothing triggers another recovery. Possible throws: a directory error, LockLostException, a size limit, an interruption between the sweeps, or shutdown during a multi-hour sweep. The changes lost in the gap stay lost until the next scheduled sweep, or for ever where schedules are off. README.md:3851-3854 promises a gap "triggers a full sweep rather than carrying on quietly wrong". |
| 9. Root cause | The cursor is written before the work it represents. `startFresh` does it the right way round (lines 413-424: "the cursor is written after the import"). |
| 10. Conditions to reproduce | Trim the changelog past the cursor. Make the server sweep fail (for example with a directory timeout), or restart the pod during the recovery. After restart the connector carries on from first-1 with no sweep. |
| 11. Affected execution path | `pollOnce` → `hasGap` true → `handleGap` → `cursorStore.recordGap` (committed) → `fullSweep` → sweep → `JobAudit.run` rethrows → run-loop catch → backoff → `pollOnce` → `hasGap` false. |
| 12. User-facing / operational impact | Silent cache divergence: missed deletes, certificate changes and alerts, while `gapsDetected` says the gap was handled. |
| 13. Behaviour under increased load | Not load-dependent; one failed recovery sweep is enough. Larger directories make the recovery sweep longer, which widens the window for a failure or interruption. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ChangelogGapTest**: make `syncServers` throw once during recovery. Assert the cursor is unchanged and that the next poll runs the sweep again before advancing. |
| 20. Supporting evidence | ChangelogGapTest has only the success paths `aTrimmedChangelogIsNoticedAndRecoveredWithASweep` and `theRecoverySweepWaitsForASweepAlreadyRunning`. Register root cause 8 (changelog cursor correctness). |

**14. Existing code excerpt**
```java
// ChangelogConnector.java:347, :351, :373
cursorStore.recordGap(cursor.getId(), bounds.first());
fullSweep("Running a full sweep to recover from the changelog gap");
throw new IllegalStateException("Interrupted between sweeps");
// ChangelogCursor.java:121
this.lastChangeNumber = firstAvailableNumber - 1;
```
**15. Recommended remediation** - Run the sweep first and record the gap only after it succeeds. A throw then leaves the cursor untouched, and the next poll retries the recovery.

**16. Proposed code change**
```java
private void handleGap(ChangelogCursor cursor, ChangelogBounds bounds, Instant now) {
    log.error(...);
    if (properties.isFullSyncOnGap()) {
        fullSweep("Running a full sweep to recover from the changelog gap"); // throws -> cursor untouched, retried next poll
    } else {
        log.warn(...);
    }
    cursorStore.recordGap(cursor.getId(), bounds.first());
}
```

### SYNC-4: A cursor ahead of the directory's lastChangeNumber is never detected; after a reset or replaced changelog, or a failover to a server with its own numbering, the connector stalls silently and reports itself as live
| Field | Value |
|---|---|
| 1. ID | SYNC-4 |
| 2. Title | A cursor ahead of the directory's lastChangeNumber is never detected; the connector stalls silently and reports "Live" |
| 3. Category | Reliability |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/LdapChangelogClient.java:109-111`<br>`src/main/java/com/winllc/certalert/service/ChangelogConnector.java:335-339` (hasGap)<br>`src/main/java/com/winllc/certalert/domain/ChangelogCursor.java:103-108` (recordPoll clears lastError), `125-127` (lag)<br>`src/main/java/com/winllc/certalert/ldap/ChangelogConnection.java:33` |
| 7. Class / method / plugin | `LdapChangelogClient.readChanges`; `ChangelogConnector.pollOnce` / `hasGap`; `ChangelogCursor.recordPoll` / `lag` |
| 8. Description | When `lastAvailable <= afterChangeNumber`, `readChanges` returns an empty batch, and `hasGap` only checks `cursor < first - 1`. If the directory's numbering restarts or is lower, the connector reads nothing until the new numbering catches up with the old cursor. It then silently skips everything in between. This happens when a retro changelog is re-initialised or restored from backup, or when the connector moves to a different 389DS supplier (retro changelog numbers are local to each server). `lag()` clamps to 0 and every poll clears `lastError`, so the badge shows "Live". With several `spring.ldap.urls` and unpooled connections, a connect failure on the first URL can move a poll to another server. |
| 9. Root cause | No check for `cursor > bounds.last()`, and no notion of changelog identity. |
| 10. Conditions to reproduce | Cursor at 1,000,000. Point the connection at a server whose lastChangeNumber is 400,000, or re-initialise the changelog. |
| 11. Affected execution path | `pollOnce` → `hasGap` false → `readChanges` → `lastAvailable <= afterChangeNumber` → empty batch → `recordPoll` (error cleared, lag 0). |
| 12. User-facing / operational impact | The cache stops following the directory for an unbounded time with no signal. Once the numbering passes the old cursor, the intervening changes are skipped for good. |
| 13. Behaviour under increased load | Not load-dependent; triggered by one numbering reset. The more changes the directory makes while stalled, the more are skipped. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ChangelogGapTest** (or ChangelogConnectorTest): store a cursor at N and make the in-memory changelog report a lastChangeNumber below N. Assert that a gap or reset is recorded and a sweep runs. |
| 20. Supporting evidence | Code excerpts below. Register root cause 8. |

**14. Existing code excerpt**
```java
// LdapChangelogClient.java:109-110
if (lastAvailable != null && lastAvailable <= afterChangeNumber) {
    return new Batch(List.of(), afterChangeNumber);
// ChangelogCursor.java:126
return lastAvailableNumber == null ? null : Math.max(0, lastAvailableNumber - lastChangeNumber);
```
**15. Recommended remediation** - Detect a cursor ahead of `bounds.last()` before `hasGap`, and treat it as a reset: sweep, then reposition to `bounds.first()-1`, or to `last` under LATEST. Expose a negative or "ahead" lag rather than clamping it to 0.

**16. Proposed code change**
```java
private boolean changelogReset(ChangelogCursor c, ChangelogBounds b) {
    return b.last() != null && c.getLastChangeNumber() > b.last();
}
// in pollOnce, before hasGap:
if (changelogReset(cursor, bounds)) { log.error(...); handleGap(cursor, bounds, now); return 0; }
```

### SYNC-5: Every failure to read the changelog bounds is treated as "the directory publishes none"; the first start then positions at 0, and without bounds the connector stalls permanently on an empty window
| Field | Value |
|---|---|
| 1. ID | SYNC-5 |
| 2. Title | Every failure to read changelog bounds is treated as "none published"; first start positions at 0, and without bounds the connector stalls permanently on an empty window |
| 3. Category | Reliability |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/LdapChangelogClient.java:48-68` (readBounds), `115-122` (null-bounds branch)<br>`src/main/java/com/winllc/certalert/service/ChangelogConnector.java:420-425` (startFresh), `434-439` (startingPoint), `335-339` (hasGap requires cursor > 0) |
| 7. Class / method / plugin | `LdapChangelogClient.readBounds` / `readChanges`; `ChangelogConnector.startFresh` / `startingPoint` / `hasGap` |
| 8. Description | `readBounds` catches every RuntimeException (connection, timeout and authorisation failures included), logs it at DEBUG only, and returns UNKNOWN.<br>On a first start, UNKNOWN writes a cursor of 0, even under `start-from: LATEST`. The next poll that does see bounds then either replays the whole retained changelog, or jumps to 500 and trips a gap, which runs a second full sweep. hasGap is disabled while the cursor is 0.<br>Where bounds are not published at all, or the account cannot read them on the root DSE, an empty 500-number window never advances the cursor. That happens when numbering starts above `batch-size` after trimming, or when the filter matches nothing in 500 consecutive numbers. The connector re-reads the same window for ever with no error. |
| 9. Root cause | A transient failure is not distinguished from "not published", and without bounds there is no way to step over an empty window. |
| 10. Conditions to reproduce | A directory whose changelog has been trimmed past 500 and whose root DSE omits or denies `lastChangeNumber`. Or a root-DSE read that times out on the very first poll. |
| 11. Affected execution path | `pollOnce` → `readBounds` → catch → UNKNOWN → `startFresh` → `loadOrCreate(startingPoint = 0)` → `readChanges(0, 500, null)` → empty window → `Batch(empty, 0)` → no advance. |
| 12. User-facing / operational impact | A permanent silent stall (lag null, no error), or a needless replay of the whole retained changelog, or an extra multi-hour sweep. |
| 13. Behaviour under increased load | Not load-dependent. The replay variant costs more the longer the retained changelog; the extra-sweep variant costs more the larger the directory. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium |
| 19. Validation / regression test | **ChangelogFirstRunTest**: (a) a root DSE without bounds and numbering starting at 10,000: assert the cursor advances; (b) a bounds read that throws on the first poll: assert no cursor is created at 0 and the loop backs off. |
| 20. Supporting evidence | ChangelogFirstRunTest has no such case. Register root cause 8. |

**14. Existing code excerpt**
```java
// LdapChangelogClient.java:64-66, :121
} catch (RuntimeException e) {
    log.debug("Directory published no change number bounds on the root DSE", e);
    return ChangelogBounds.UNKNOWN;
return new Batch(window, window.isEmpty() ? afterChangeNumber : window.getLast().changeNumber());
// ChangelogConnector.java:438
return bounds.last() == null ? 0 : bounds.last();
```
**15. Recommended remediation** - Three changes:
- In `readBounds`, catch only "attribute absent". Let communication and authorisation errors propagate so the loop backs off.
- In `startFresh` under LATEST with `bounds.last() == null`, throw rather than create a cursor at 0, or find the highest number with a search.
- In the null-bounds branch, when the window is empty, probe for the next existing number and step over the gap.

The probe relies on integer ordering. Log a WARN while the bounds stay UNKNOWN.

**16. Proposed code change**
```java
if (lastAvailable == null && window.isEmpty()) {
    List<ChangelogEntry> next = search("(changeNumber>=" + from + ")", 1); // count-limited probe
    if (!next.isEmpty() && next.getFirst().changeNumber() > to)
        return new Batch(List.of(), next.getFirst().changeNumber() - 1);
}
```

### SYNC-6: JobLocks renewal retries only when the lock expires, and a hung renewal is never detected; one failed renewal usually aborts a multi-hour sweep, while a hung one lets two replicas run the same job
| Field | Value |
|---|---|
| 1. ID | SYNC-6 |
| 2. Title | JobLocks renewal retries only when the lock expires, and a hung renewal is never detected |
| 3. Category | Concurrency |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/cluster/JobLocks.java:60-64` (one renewal thread for all locks), `78-82` (JdbcTemplate with no query timeout), `100-106` (ensureHeld), `186-222` (Held / renew)<br>`src/main/resources/application-postgres.yml:8-29` (no socketTimeout) |
| 7. Class / method / plugin | `JobLocks.Held.renew`, `JobLocks.ensureHeld`; ShedLock JdbcTemplateLockProvider 7.10.1 (`extend`) |
| 8. Description | Renewal runs every `atMost/2`. After a renewal throws, the only retry comes one period later, which is exactly when the DB `lock_until` runs out. ShedLock's extend SQL requires `lock_until > now()`, so that retry is close to a coin flip even when the database is back. If it fails, the lock is declared lost and the sweep stops at its next batch.<br>Separately, only the single renewal thread can detect loss. If an extend call hangs (PostgreSQL JDBC socketTimeout defaults to 0 and no query timeout is set), `lost` is never set, and every other lock's renewals queue behind it. `ensureHeld()` keeps passing after the lock has expired in the database, another replica takes the lock, and both run the job. |
| 9. Root cause | The retry cadence equals the lock's remaining life. Liveness is checked only through the renewal thread's flag, never against the local deadline. |
| 10. Conditions to reproduce | Case 1: a database failover or blip of a few seconds that coincides with a renewal during a long sweep. Case 2: a network partition that black-holes the renewal connection. |
| 11. Affected execution path | `runScheduled` → `Held(period = atMost/2)` → `renew` throws → warn → next renew at `until` → extend updates 0 rows or throws → lose.<br>Or: `renew` blocks for ever → `ensureHeld` checks only `held.lost`. |
| 12. User-facing / operational impact | Aborted sweeps that have to be re-run; with the changelog lock, failed polls. In the hang case, two replicas run the same sweep or changelog poll, which gives duplicate inserts and duplicate alerts, the very thing the lock exists to prevent. Register root cause 3 notes that renewal without a query timeout ties LDAP and DB health together. |
| 13. Behaviour under increased load | Longer jobs (larger directories) hold locks through more renewals, so they are more exposed to a blip. Under DB pool or network pressure, renewals are more likely to fail or hang, and every lock's renewals queue behind the single renewal thread. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ClusterJobsTest**: (a) a LockProvider whose `extend` throws once and then succeeds: assert the lock is not lost; (b) an `extend` that blocks: assert `ensureHeld()` throws once `until` has passed. |
| 20. Supporting evidence | Library bytecode inspected with javap: ShedLock JdbcTemplateLockProvider 7.10.1 extend/unlock SQL. The existing test `aJobWhoseLockIsLostIsToldSo` covers only a database refusal. |

**14. Existing code excerpt**
```java
// JobLocks.java:60, :79, :102, :192, :215-219
private final ScheduledExecutorService renewals = Executors.newSingleThreadScheduledExecutor(runnable -> {
.withJdbcTemplate(new JdbcTemplate(dataSource))
if (held.lost) {
this.period = atMost.dividedBy(2);
if (!now.isBefore(until)) { lose(...) } else { log.warn("... trying again in {}s ...", name, period.toSeconds(), ...
```
**15. Recommended remediation** - Four changes:
- Give the lock provider's JdbcTemplate a query timeout.
- Renew more often (atMost/4).
- After a failed renewal with time left, retry within seconds rather than a full period later.
- Make `ensureHeld()` also check the local deadline, with a margin for clock skew.

**16. Proposed code change**
```java
JdbcTemplate jdbc = new JdbcTemplate(dataSource);
jdbc.setQueryTimeout(15);                       // seconds; bounds a hung extend
this.period = atMost.dividedBy(4);
private volatile Instant until;
// renew(): on RuntimeException, if there is time left, retry soon instead of a full period
renewals.schedule(this::renew, 5, TimeUnit.SECONDS);
// ensureHeld(): also check the local deadline, with a margin for clock skew
if (held.lost || !Instant.now().isBefore(held.until.minusSeconds(30))) throw new LockLostException(held.name);
```

### SYNC-8: Refreshing a server after an attribute edit stores the directory's spelling of the base DN, creating a duplicate server row
| Field | Value |
|---|---|
| 1. ID | SYNC-8 |
| 2. Title | Refreshing a server after an attribute edit stores the directory's spelling of the base DN, creating a duplicate server row |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/LdapServerAttributes.java:101-113` (reread)<br>`src/main/java/com/winllc/certalert/ldap/DirectoryEntryMapper.java:147`<br>`src/main/java/com/winllc/certalert/service/ServerAttributeService.java:262-267` (refreshCachedEntry)<br>`src/main/resources/db/migration/V1__create_directory_tables.sql:98` (exact-match unique constraint) |
| 7. Class / method / plugin | `ServerAttributeService.refreshCachedEntry`; `LdapServerAttributes.reread`; `DirectoryEntryMapper.toServer`; `DirectoryPersistenceService.upsertServers` |
| 8. Description | The sweep stores DNs under `spring.ldap.base` as configured. `reread` goes through the base-less DirectoryEntryConnection, where `getNameInNamespace()` returns the directory's own spelling. ServerAttributeService passes that straight to `upsertServers`. `findAllByDnIn` matches exactly, so a second DirectoryServer row is inserted whenever the two spellings differ in case or spacing. DirectoryChangeApplier.asTheSweepNamesIt exists to prevent exactly this, and the README describes the same bug fixed for the changelog. |
| 9. Root cause | The reread result is not normalised to the sweep's naming. |
| 10. Conditions to reproduce | Set `spring.ldap.base=DC=Example,DC=Test` against a directory spelled `dc=example,dc=test`, then edit a managed server attribute. |
| 11. Affected execution path | ServerAttributeService (attribute write) → `refreshCachedEntry` → `LdapServerAttributes.reread` → `mapper.toServer` (`getNameInNamespace`) → `persistence.upsertServers` → insert. |
| 12. User-facing / operational impact | A duplicate server in lists and searches. Its certificates are alerted twice by the refresh until the prune removes the row. |
| 13. Behaviour under increased load | Not load-dependent: one attribute edit is enough. Each edited server under a differently spelled base adds a duplicate. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ServerAttributeApiTest** (or a ServerAttributeService test with the in-memory directory): configure a base spelled differently from the in-memory directory, edit an attribute, and assert the `directory_server` row count is unchanged. |
| 20. Supporting evidence | Reviewer reproduction `SYNC/repro/LdapRepro3.java` (reviewer harness, not committed): `sweep stores: [cn=web01,ou=servers,DC=Example,DC=Test]`; `base-less re-read names: [cn=web01,ou=servers,dc=example,dc=test]  equal=false`. Register root cause 7 (DNs handled as strings). |

**14. Existing code excerpt**
```java
// ServerAttributeService.java:264, :266
LdapServerEntry entry = directory.reread(server.getDn());
persistence.upsertServers(List.of(entry), Instant.now(clock), actor);
// DirectoryEntryMapper.java:147
String dn = ctx.getNameInNamespace();
```
**15. Recommended remediation** - Re-key the re-read entry to the DN the row already has. Alternatively, move `asTheSweepNamesIt` into a shared helper and use it here.

**16. Proposed code change**
```java
LdapServerEntry e = directory.reread(server.getDn());
if (e != null) persistence.upsertServers(
        List.of(new LdapServerEntry(server.getDn(), e.values(), e.serverPocs(), e.certificates())), ...);
```

### SYNC-9: A modrdn on an entry whose RDN contains an escaped comma computes an invalid new DN, and the renamed entry vanishes until the next sweep
| Field | Value |
|---|---|
| 1. ID | SYNC-9 |
| 2. Title | A modrdn on an entry whose RDN contains an escaped comma computes an invalid new DN; the renamed entry vanishes until the next sweep |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/ChangelogEntry.java:43-52` (effectiveDn)<br>`src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java:99-103` |
| 7. Class / method / plugin | `ChangelogEntry.effectiveDn`; `DirectoryChangeApplier.apply` (MODRDN) |
| 8. Description | `effectiveDn` splits `targetDn` at the first raw comma, including an escaped `\,`. The result is not a valid DN, so `within()` rejects it and the new name is never read. The old row has already been deleted. |
| 9. Root cause | String splitting instead of LdapName parsing. |
| 10. Conditions to reproduce | Rename `cn=Smith\, John,ou=people,…` to `cn=Smith\, Jane` without a newSuperior. |
| 11. Affected execution path | `DirectoryChangeApplier.apply(MODRDN)` → `removed(old)` → `reread(effectiveDn())` → `LdapEntryReader.within` → InvalidNameException → ignored. |
| 12. User-facing / operational impact | The renamed person or server is missing until the next sweep, and alerts for it are missed in between. |
| 13. Behaviour under increased load | Not load-dependent; one rename of an affected entry is enough. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ChangelogEntryTest** (create, unit): `effectiveDn` for `cn=Smith\, John,ou=people,dc=example,dc=test` renamed to `cn=Smith\, Jane` returns `cn=Smith\, Jane,ou=people,dc=example,dc=test`. Add cases with plus signs (multi-valued RDN). |
| 20. Supporting evidence | Reviewer harness `SYNC/Modrdn.java` (reviewer harness, not committed) output: `effective = cn=Smith\, Jane, John,ou=people,dc=example,dc=test`; `parse failed: javax.naming.InvalidNameException: Invalid name: …`. Register root cause 7. |

**14. Existing code excerpt**
```java
// ChangelogEntry.java:50-51
int comma = targetDn.indexOf(',');
return comma < 0 ? newRdn : newRdn + targetDn.substring(comma);
```
**15. Recommended remediation** - Parse `targetDn` as an `LdapName`, take its parent and append the new RDN. Catch InvalidNameException and fall back to `targetDn`.

**16. Proposed code change**
```java
LdapName old = new LdapName(targetDn);
LdapName parent = (LdapName) old.getPrefix(old.size() - 1);
return parent.add(new Rdn(newRdn)).toString();
```

### SYNC-10: Paged search has no guard against a server that omits the paged response control or keeps returning a cookie
| Field | Value |
|---|---|
| 1. ID | SYNC-10 |
| 2. Title | Paged search has no guard against a server that omits the paged response control or keeps returning a cookie |
| 3. Category | Reliability |
| 4. Severity | Low |
| 5. Confidence | Potential (not reproduced; needs a server or proxy that drops the response control) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/ldap/LdapDirectoryClient.java:114-136` (searchPaged) |
| 7. Class / method / plugin | `LdapDirectoryClient.searchPaged`; spring-ldap-core 4.1.1 `PagedResultsDirContextProcessor` |
| 8. Description | The loop runs `while (processor.hasMore())`. In spring-ldap-core 4.1.1 (verified with javap), `PagedResultsDirContextProcessor` starts with `more = true` and clears it only when a response control carries a null or empty cookie. If no response control comes back, `postProcess` only logs, so `more` stays true. The next request then goes out with a null cookie, which restarts from page 1. Some proxies and virtual-directory front-ends strip response controls; against those the sweep re-reads page 1 for ever. The default critical=true handles servers that do not support paging at all, not this case. |
| 9. Root cause | The termination condition trusts the server or proxy. |
| 10. Conditions to reproduce | A directory proxy or virtual directory that drops the paged-results response control, or that keeps returning the same cookie. |
| 11. Affected execution path | `DirectorySyncService.syncUsers` → `LdapDirectoryClient.forEachUser` → `search` → `searchPaged` loop. |
| 12. User-facing / operational impact | A sweep that never ends. The "users" lock is held indefinitely (and keeps renewing), and the same entries are rewritten over and over. |
| 13. Behaviour under increased load | Not load-dependent; triggered by server or proxy behaviour. Each loop iteration re-reads and re-writes one page, so database writes continue for as long as the loop runs. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **LdapDirectoryClientTest** (create, or extend DirectorySyncServiceTest): wrap the DirContextProcessor so the response control is dropped (and, separately, so the same cookie is returned twice). Assert the sweep fails with DirectoryReadException instead of looping. |
| 20. Supporting evidence | javap of spring-ldap-core 4.1.1 `PagedResultsDirContextProcessor` (reviewer). |

**14. Existing code excerpt**
```java
// LdapDirectoryClient.java:124-131
do { total += operations.search(base, filter, controls, mapper, processor).size(); ... } while (processor.hasMore());
```
**15. Recommended remediation** - Track the cookie between pages. Stop with an error when the cookie is missing or empty while `hasMore()` still says true, or when the same cookie comes back twice.

**16. Proposed code change**
```java
byte[] previous = null;
do {
    ...search...
    byte[] cookie = processor.getCookie() == null ? null : processor.getCookie().getCookie();
    if (cookie == null || cookie.length == 0 || Arrays.equals(cookie, previous)) {
        if (processor.hasMore()) throw new DirectoryReadException("Paged search returned no usable cookie", null);
        break;
    }
    previous = cookie;
} while (processor.hasMore());
```

### SYNC-14: The lock-at-least-for countdown is wrong under ShedLock's database-time unlock (no effect with the defaults)
| Field | Value |
|---|---|
| 1. ID | SYNC-14 |
| 2. Title | The lock-at-least-for countdown is wrong under ShedLock's database-time unlock (no effect with the defaults) |
| 3. Category | Concurrency |
| 4. Severity | Informational |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/cluster/JobLocks.java:132, 202-207` |
| 7. Class / method / plugin | `JobLocks.Held.renew` → `lock.extend(atMost, atLeastLeft)` |
| 8. Description | `atLeastLeft` is reduced by `period` at each renewal and passed to `extend`. ShedLock's PostgreSQL unlock SQL (checked with javap) measures lockAtLeastFor from the original `locked_at`, which extend does not move. If `scheduled-lock-at-least-for` is longer than the renewal period (for example 30m with `lock-at-most-for` 10m), a job that finishes between the first renewal and the intended minimum releases its lock early. With the 10m/10m defaults the error never shows. |
| 9. Root cause | The remaining time is computed against a reference point ShedLock does not use. |
| 10. Conditions to reproduce | Only with non-default settings where lock-at-least-for exceeds the renewal period. |
| 11. Affected execution path | `runScheduled` → `Held.renew` → `lock.extend(atMost, atLeastLeft)` → unlock. |
| 12. User-facing / operational impact | In theory, a scheduled firing runs twice under unusual configuration. |
| 13. Behaviour under increased load | Not load-dependent; configuration-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ClusterJobsTest**: configure atLeastFor greater than the renewal period, finish a job after the first renewal, and assert `lock_until` stays at least `locked_at + atLeastFor`. |
| 20. Supporting evidence | javap of ShedLock JdbcTemplateLockProvider 7.10.1 unlock SQL (reviewer). |

**14. Existing code excerpt**
```java
// JobLocks.java:202
atLeastLeft = atLeastLeft.minus(period);
```
**15. Recommended remediation** - Pass the original `atLeastFor` to `extend` unchanged, because ShedLock measures it from `locked_at`.

**16. Proposed code change**
```java
// JobLocks.Held.renew
lock.extend(atMost, atLeastFor);   // not atLeastLeft: ShedLock measures lockAtLeastFor from locked_at
```

---

## Persistence

### DB-2: Lost updates on cached_certificate: no @Version, full-row UPDATEs, and the sweep rewrites every certificate row on every run
| Field | Value |
|---|---|
| 1. ID | DB-2 |
| 2. Title | Lost updates on cached_certificate: no @Version, full-row UPDATEs, and the sweep rewrites every certificate row on every run |
| 3. Category | Concurrency / data integrity |
| 4. Severity | Medium |
| 5. Confidence | High confidence for the mechanism; Potential for how often the consequential interleavings happen |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/domain/CachedCertificate.java:297-302` (updateStatus), `306-307` (alerted), `474-500` (recordRevocation), `596-622` (classifyPostQuantum)<br>`src/main/java/com/winllc/certalert/service/DirectoryPersistenceService.java:476`<br>`src/main/java/com/winllc/certalert/service/RevocationPageProcessor.java:141-176`<br>`src/main/java/com/winllc/certalert/pqc/PqcClassificationPages.java:33-45`<br>`src/main/java/com/winllc/certalert/service/CertificateRefreshPageProcessor.java:94`<br>`src/main/java/com/winllc/certalert/service/ServerAttributeService.java:266` |
| 7. Class / method / plugin | `CachedCertificate` (entity, no `@Version`/`@DynamicUpdate`): `updateStatus`, `alerted`, `recordRevocation`, `classifyPostQuantum`; `DirectoryPersistenceService.reconcileCertificates`; `RevocationPageProcessor.write`; `PqcClassificationPages.classifyPage` |
| 8. Description | A repo-wide grep finds `@Version` only on DirectoryEntry.java:67 and ChangelogCursor.java:71, and `@DynamicUpdate` nowhere. Hibernate therefore writes every column whenever any column is dirty. `updateStatus` always sets `cachedAt`, so the sweep marks every certificate it loads dirty and writes it back in full, even when nothing changed. That contradicts CertificateParser.java:28-30 ("re-syncing an unchanged directory does no writes") and DirectoryPersistenceService.java:459-460.<br>The same rows have several writers, which run under different ShedLock names and so run concurrently: the users and servers sweeps, the hourly refresh, the revocation write, PQC reclassification (`PqcBackfill.LOCK`), cleanup (`cleanupAttempted`), the changelog connector, and the server-attribute re-read. Under READ COMMITTED, whichever commits second writes back the other's stale columns. |
| 9. Root cause | Read-modify-write of whole rows with no version check. The unconditional `cachedAt` write turns every sweep batch into a full overwrite of every certificate column loaded at the start of that batch. |
| 10. Conditions to reproduce | Case 1: the revocation run (05:30) overlaps the long-running servers sweep (04:00). A revocation page writes REVOKED and revocation_found_at for a certificate whose owner is in the sweep batch currently in flight. The batch then flushes the stale NOT_REVOKED values.<br>Case 2 (PQX-4): a PQC walk overlaps a revocation run over the same certificates, and the second commit reverts the first one's columns.<br>Case 3: status and lastAlertSeverity are written by a refresh and then overwritten by a sweep, or the other way round. |
| 11. Affected execution path | Sweep: batch transaction loads (DirectoryPersistenceService :103/:173) → `updateStatus` → flush (:160/:213).<br>Concurrently: `RevocationPageProcessor.write` → `ownedBy(…)` → `recordRevocation` → commit (full-row UPDATE).<br>Or: `PqcClassificationPages.classifyPage` → `findClassifiedOtherwise` → `classifyPostQuantum` → commit (full-row UPDATE). |
| 12. User-facing / operational impact | A revoked certificate is shown as not revoked for up to a day. The next night `before != RevocationStatus.REVOKED` (RevocationPageProcessor.java:155, :172-174) announces it again: a duplicate audit record and notifyRevoked, and revocation_found_at is reset, which restarts the cleanup grace period.<br>Duplicate alerts when status and alert columns are overwritten.<br>PQC classification can revert; this self-heals on the next walk.<br>Write amplification: every certificate row and every entry row is rewritten nightly. The entry rows go through `markSynced` with the indexed last_synced_at, so these are non-HOT updates, giving WAL and index bloat on 100k+ rows. |
| 13. Behaviour under increased load | Write volume scales linearly with the certificates per sweep, because every loaded row is rewritten. Collision probability scales with how much concurrent writers overlap and with the batch size. Reviewer estimate: about 1-2 certificates per revocation page fall in the batch in flight. Low-value columns (revocation_checked_at) are hit routinely, transitions rarely. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium if `@Version` is used (a new failure mode that needs retries in the sweep and the revocation write); Low with `@DynamicUpdate` plus a conditional `cachedAt` |
| 19. Validation / regression test | **CachedCertificateConcurrentWriteTest** (create; H2 or PostgreSQL integration test):<br>(1) Load a certificate in a sweep transaction, commit `recordRevocation` in a second transaction, then flush the sweep. Assert revocation_status stays REVOKED.<br>(2) Interleave the PQC classify and the revocation write of the same id with latches. Assert both columns persist.<br>(3) With Hibernate statistics, assert a sweep of an unchanged directory issues 0 UPDATEs to cached_certificate. |
| 20. Supporting evidence | **Also reported as: PQX-4** (PQC walk vs revocation writer; merged by the register). Excerpt below. Register root cause 4. PQX-4 confirmed there is no Hibernate bytecode enhancement in the build. |

**14. Existing code excerpt**
```java
// CachedCertificate.java:297-302
public void updateStatus(CertificateStatus status, Instant evaluatedAt) {
    this.status = status;
    this.cachedAt = evaluatedAt;
    if (!status.isAlertable()) { this.lastAlertSeverity = null; }
}
// PqcClassificationPages.java:33-35
@Transactional
public Page classifyPage(PqcPolicy policy, LocalDate today, String key, long afterId, int size, Instant now) {
    List<CachedCertificate> stale = certificates.findClassifiedOtherwise(key, afterId, PageRequest.of(0, size));
// RevocationPageProcessor.java:158
answer.certificate.recordRevocation(
```
**15. Recommended remediation** - Three steps:
1. Write `cachedAt` (or a separate `evaluatedAt`) only when the status changes. This alone removes most rewrites.
2. Have each writer write only its own columns: the revocation, alert, PQC and cleanup columns. Use targeted JPQL `update … where id = :id`, or put `@DynamicUpdate` on CachedCertificate.
3. Alternatively, add `@Version` with a per-entry retry in the sweep (it already falls back to one entry at a time) and in the revocation write.

**16. Proposed code change**
```java
@Entity
@DynamicUpdate                       // each writer's UPDATE carries only the columns it changed
public class CachedCertificate {
    public void updateStatus(CertificateStatus status, Instant evaluatedAt) {
        if (status != this.status) {   // no dirty row when nothing changed
            this.status = status;
            this.cachedAt = evaluatedAt;
        }
        if (!status.isAlertable()) { this.lastAlertSeverity = null; }
    }
}
// or, per writer, e.g. the PQC walk:
@Modifying
@Query("update CachedCertificate c set c.pqcReadiness = :r, c.pqcPolicy = :key where c.id = :id")
int classify(@Param("id") Long id, @Param("r") PqcReadiness r, @Param("key") String key);
```

### DB-3: Values derived from certificates are not clipped to their columns, and audit summaries embed the subject DN in VARCHAR(1000)
| Field | Value |
|---|---|
| 1. ID | DB-3 |
| 2. Title | Values derived from certificates are not clipped to their columns, and audit summaries embed the subject DN in VARCHAR(1000) |
| 3. Category | Bug / reliability |
| 4. Severity | Low |
| 5. Confidence | High confidence for the mechanism (the data is unusual) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/CertificateParser.java:56-68`<br>`src/main/java/com/winllc/certalert/domain/CachedCertificate.java:72-100`<br>`src/main/java/com/winllc/certalert/domain/AuditEvent.java:85, 161, 166-167, 207-218`<br>`src/main/resources/db/migration/V4__create_audit_event.sql:23`<br>`src/main/java/com/winllc/certalert/service/DirectoryPersistenceService.java:438-442, 466-470, 481-483`<br>`src/main/java/com/winllc/certalert/service/CertificateRefreshPageProcessor.java:135-139`<br>`src/main/java/com/winllc/certalert/domain/DirectoryEntry.java:38` |
| 7. Class / method / plugin | `CertificateParser.parse`; `AuditEvent` constructor / `about()` / `chain()`; `DirectoryPersistenceService.reconcileCertificates`; `CertificateRefreshPageProcessor` status-change audit |
| 8. Description | CertificateParser stores the subject DN, issuer DN, serial hex and algorithm names without truncation. Their columns are subject_dn/issuer_dn 1000, serial_number 100, signature_algorithm 100 and key_algorithm 50; only the SANs are clipped (MAX_SAN_LENGTH 2000).<br>The audit summary column is `summary VARCHAR(1000)` (V4; V18 only drops NOT NULL). It is filled from templates that embed the subject DN: "The directory published a certificate for %s, expiring %s", "The directory stopped publishing the certificate for %s, expiring %s" and "The certificate for %s went from %s to %s". `AuditEvent.chain()` clips the actor, target and source IP, but not the summary.<br>Swept entry DNs longer than 512 characters are not checked either: `DistinguishedNames.MAX_LENGTH` is applied only to typed base DNs. |
| 9. Root cause | The clipping policy at DirectoryPersistenceService.java:286-289 ("one entry with an over-long title would otherwise fail its whole batch on every sweep") covers LDAP attributes, but not certificate contents or audit summaries. |
| 10. Conditions to reproduce | A published certificate with a subject DN of roughly 920-1000 characters, or a serial longer than 50 bytes. In many directories users can publish their own userCertificate.<br>Case 1, existing entry: the CERTIFICATE_CACHED summary overflows.<br>Case 2, new entry with a DN of about 945-1000 characters: the certificate is cached, and the refresh's status-change audit overflows when it later crosses a threshold. |
| 11. Affected execution path | Sweep: `DirectoryPersistenceService.upsertUsers/upsertServers` → `reconcileCertificates` → audit `AuditEvent.about(…)` → insert fails → batch fails → one-at-a-time retry fails for that entry (DirectorySyncService.java:160-175 logs an error nightly).<br>Refresh: `CertificateRefreshPageProcessor.refreshPage` → status-change audit → page rollback → CertificateRefreshService.java:75-79 rethrows. |
| 12. User-facing / operational impact | Certificates of the affected entry silently stop being monitored: none of its certificates or attributes is updated again. In the narrow band of case 2, every hourly run fails at that page. Certificates with higher ids never get hourly alerts, and the stale status never clears. |
| 13. Behaviour under increased load | Not load-dependent; one crafted certificate is enough. In the refresh case, all certificates with a higher id than the poisoned one lose hourly alerting, so the blast radius grows with the estate. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (the fingerprint, not the DN, is the identity) |
| 19. Validation / regression test | **DirectorySyncServiceTest** (extend): sweep an entry whose certificate has a 990-character subject DN and a 60-byte serial. Assert the entry and certificate are cached, and that a following refresh run completes without error. |
| 20. Supporting evidence | CertificateParser.java:58-60 and CertificateRefreshPageProcessor.java:138-139 (below). Register root cause 2 (untrusted directory content in column lengths). |

**14. Existing code excerpt**
```java
// CertificateParser.java:58-60
certificate.getSerialNumber().toString(16), certificate.getSubjectX500Principal().getName(),
certificate.getIssuerX500Principal().getName(),
// CertificateRefreshPageProcessor.java:138-139
"The certificate for %s went from %s to %s".formatted(certificate.getSubjectDn(), previous, current)
```
**15. Recommended remediation** - Clip in CertificateParser, reusing the existing truncate/clip helper. Clip the summary to 1000 in AuditEvent's constructor or `about()`. Optionally widen subject_dn, issuer_dn and summary with an expand migration (on PostgreSQL, widening a VARCHAR is metadata-only). Skip entries whose DN is longer than 512 characters, with a warning.

**16. Proposed code change**
```java
// CertificateParser
clip(certificate.getSerialNumber().toString(16), 100),
clip(certificate.getSubjectX500Principal().getName(), 1000),
clip(certificate.getIssuerX500Principal().getName(), 1000),
// AuditEvent constructor
this.summary = clip(summary, 1000);
```

### DB-5: An optimistic-lock collision on an owner summary aborts the whole hourly refresh run
| Field | Value |
|---|---|
| 1. ID | DB-5 |
| 2. Title | An optimistic-lock collision on an owner summary aborts the whole hourly refresh run |
| 3. Category | Reliability / concurrency |
| 4. Severity | Low |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/CertificateRefreshPageProcessor.java:204-227`<br>`src/main/java/com/winllc/certalert/service/CertificateRefreshService.java:63-79`<br>`src/main/java/com/winllc/certalert/domain/DirectoryEntry.java:67, 83-88` |
| 7. Class / method / plugin | `CertificateRefreshPageProcessor.refreshOwnerSummaries`; `CertificateRefreshService.refresh` |
| 8. Description | `refreshOwnerSummaries` loads the owners (`select distinct u from DirectoryUser u left join fetch u.certificates …`) and calls `saveAll`. DirectoryEntry is `@Version`ed, and every sweep bumps the version of every entry, because `markSynced` always sets lastSyncedAt. If a sweep batch or a changelog upsert commits the same owner between the page's SELECT and its commit, the page throws ObjectOptimisticLockingFailureException. The run loop only does `catch (RuntimeException e) { runRecorder.failed(...); throw e; }`, so the remaining pages are skipped until the next hour. |
| 9. Root cause | Version conflicts are neither retried nor isolated per page. |
| 10. Conditions to reproduce | The refresh overlaps a sweep, which always happens for sweeps longer than 15 minutes. The window is short, so this is probably rare. |
| 11. Affected execution path | `CertificateRefreshService.refresh` → `CertificateRefreshPageProcessor.refreshPage` → `refreshOwnerSummaries` → `userRepository.saveAll` → ObjectOptimisticLockingFailureException → run marked failed and rethrown. |
| 12. User-facing / operational impact | Alerts for certificates on later pages are delayed by an hour. The refresh is recorded as failed, which could page operators. |
| 13. Behaviour under increased load | The probability grows with sweep duration and with the number of owners per refresh page touched by concurrent sweeps or changelog upserts. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **CertificateRefreshServiceTest** (create; copy the pattern at CertificateCleanupTest.java:323): stub `userRepository.saveAll` to throw ObjectOptimisticLockingFailureException once. Assert the run completes and later pages are processed. |
| 20. Supporting evidence | Excerpt below. The reviewer found no test class for the refresh page processor's optimistic-lock handling. |

**14. Existing code excerpt**
```java
// CertificateRefreshPageProcessor.java:215-216
users.forEach(DirectoryUser::refreshCertificateSummary);
userRepository.saveAll(users);
```
**15. Recommended remediation** - Catch `ObjectOptimisticLockingFailureException` around `refreshPage` and retry the page once. This is idempotent: statuses already moved are skipped, and alerts go out only after commit. Alternatively, update the summaries with a version-less JPQL update, or leave them to the sweep.

**16. Proposed code change**
```java
// CertificateRefreshService.refresh, per page
try {
    page = pages.refreshPage(afterId, now);
} catch (ObjectOptimisticLockingFailureException e) {
    log.info("Owner summary changed under the refresh; retrying page after id {}", afterId);
    page = pages.refreshPage(afterId, now);
}
```

### DB-8: TIMESTAMP-without-time-zone columns are only correct when the postgres profile's connection-init-sql is active
| Field | Value |
|---|---|
| 1. ID | DB-8 |
| 2. Title | TIMESTAMP-without-time-zone columns are only correct when the postgres profile's connection-init-sql is active |
| 3. Category | Data correctness / configuration |
| 4. Severity | Low |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/resources/application-postgres.yml:24-30`<br>`src/main/resources/application.yml:44-50`<br>Migrations V15, V30, V32 (revocation_checked_at, revoked_at, revocation_found_at, cleanup_attempted_at are plain TIMESTAMP); V21 shedlock TIMESTAMP(3)<br>`src/main/java/com/winllc/certalert/repository/MetricsRepository.java` (extract year/month) |
| 7. Class / method / plugin | Hikari `connection-init-sql`; MetricsRepository month/year bucketing; certificate cleanup revoked-after cutoff |
| 8. Description | `connection-init-sql: SET TIME ZONE 'UTC'` lives only in the postgres profile. The Flyway comment in application.yml puts transactional-lock in the base file "so that it holds wherever the datasource is PostgreSQL, profile or not", which shows that PostgreSQL without the profile is an expected setup. Without the profile, the session time zone is the JVM's. The four TIMESTAMP columns then drift by that zone's offset, as the profile's own comment explains, and the metrics' month and year buckets shift too. |
| 9. Root cause | A correctness setting is scoped to a profile. |
| 10. Conditions to reproduce | Run against PostgreSQL by setting the datasource URL directly, without the `postgres` profile, on a host whose JVM time zone is not UTC. |
| 11. Affected execution path | JDBC session (JVM zone) → write of an Instant to a TIMESTAMP column → read back as UTC → cleanup cutoff, staleness figures and metrics buckets. |
| 12. User-facing / operational impact | Wrong cleanup cutoffs and staleness figures, and shifted month/year metrics, on a non-UTC host that uses PostgreSQL without the profile. |
| 13. Behaviour under increased load | Not load-dependent; deployment-configuration dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **PostgresTimeZoneTest** (create; run like PostgresMigrationTest when `CERT_ALERT_TEST_POSTGRES_URL` is set): start without the postgres profile and with JVM default zone `America/New_York`. Write a known Instant to revocation_checked_at and read it back. Assert it is equal, or, if the startup check is chosen, assert startup fails with a clear message. |
| 20. Supporting evidence | The application-postgres.yml:24-29 comment describes the drift ("an instant written to one is converted to the session's local time, and read back as though that were UTC"). The reviewer lists no time-zone test without the profile as a coverage gap. |

**14. Existing code excerpt**
```yaml
# application-postgres.yml:24-30
      # Every session in UTC, whatever the JVM's time zone (which the driver otherwise gives
      # the session). Four columns are TIMESTAMP without a time zone (revocation_checked_at,
      # revoked_at, revocation_found_at, cleanup_attempted_at): ...
      connection-init-sql: SET TIME ZONE 'UTC'
```
**15. Recommended remediation** - A Hikari setting cannot be made conditional on the database. Instead:
- Check the session time zone at startup and fail if it is not UTC.
- *Correction during remediation:* `options=-c TimeZone=UTC` on the JDBC URL does **not** work. pgjdbc 42.7 sends the JVM's zone as its own `TimeZone` startup parameter, and PostgreSQL applies that after `options`. This was verified against PostgreSQL with a JVM in America/New_York: `SHOW TimeZone` still answered America/New_York. The remedies that work are the postgres profile, `SPRING_DATASOURCE_HIKARI_CONNECTION_INIT_SQL="SET TIME ZONE 'UTC'"`, or a JVM in UTC.
- Longer term, contract-migrate the four columns to TIMESTAMPTZ. With the session in UTC, `ALTER … TYPE timestamptz` still rewrites the table, so do it as expand/contract.

**16. Proposed code change**
```java
@Component
class SessionTimeZoneCheck implements ApplicationRunner {
    private final JdbcTemplate jdbc;
    SessionTimeZoneCheck(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    public void run(ApplicationArguments args) {
        String product = jdbc.execute((ConnectionCallback<String>) c -> c.getMetaData().getDatabaseProductName());
        if (product.toLowerCase(Locale.ROOT).contains("postgres")) {
            String zone = jdbc.queryForObject("show timezone", String.class);
            if (!"UTC".equalsIgnoreCase(zone) && !"Etc/UTC".equalsIgnoreCase(zone)) {
                throw new IllegalStateException("PostgreSQL session time zone is " + zone
                        + "; use the postgres profile or add options=-c TimeZone=UTC to the JDBC URL");
            }
        }
    }
}
```

### DB-11: A failed non-transactional V42/V43 migration needs `flyway repair`, which is not documented; the README names the wrong file for transactional-lock
| Field | Value |
|---|---|
| 1. ID | DB-11 |
| 2. Title | A failed non-transactional V42/V43 migration needs `flyway repair`, which is not documented; the README names the wrong file for transactional-lock |
| 3. Category | Operability / documentation |
| 4. Severity | Informational |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/java/db/migration/V42__Index_owner_columns_and_notification_lookups.java:43-67`<br>`src/main/java/db/migration/V43__Index_lowercase_dn.java`<br>`src/main/resources/application.yml:44-50`<br>`README.md` around 3704-3745 (the transactional-lock sentence is at README.md:3729-3730) |
| 7. Class / method / plugin | Flyway Java migrations V42/V43 (`canExecuteInTransaction() == false`); README schema-migration section |
| 8. Description | `canExecuteInTransaction()` is false, and the statements are idempotent: invalid indexes are dropped and `CREATE INDEX CONCURRENTLY IF NOT EXISTS` is used. But if a run fails partway (lock timeout, cancel), Flyway records a failed history row, and startup refuses to continue until someone runs `flyway repair`. The README never mentions "repair". It also says transactional-lock is set in `application-postgres.yml`, when it is actually in application.yml:50. |
| 9. Root cause | Missing runbook text and a stale file reference. |
| 10. Conditions to reproduce | Interrupt V42 or V43 on PostgreSQL (lock timeout or cancel) during an upgrade, then restart. |
| 11. Affected execution path | Startup → Flyway migrate → failed history row for V42/V43 → validation refuses to start. |
| 12. User-facing / operational impact | An upgrade that hits a transient failure leaves the application unable to start, with no documented recovery. |
| 13. Behaviour under increased load | A CONCURRENTLY index build waits for every older transaction, so a busy database makes a timeout or cancel more likely. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (documentation) |
| 19. Validation / regression test | **PostgresMigrationTest** (extend): make V42 fail partway in a scratch schema (for example, hold a conflicting lock), run `Flyway.repair()` and then `migrate()`, and assert the indexes are valid. This verifies the documented runbook. Separately, a README review check that the transactional-lock sentence names application.yml. |
| 20. Supporting evidence | `grep -n repair README.md` finds no match. README.md:3729-3730: "(`spring.flyway.postgresql.transactional-lock: false` in `application-postgres.yml`)". application.yml:50: `transactional-lock: false`. |

**14. Existing code excerpt**
```java
// V42__Index_owner_columns_and_notification_lookups.java
@Override
public boolean canExecuteInTransaction() {
    return false;
}
...
execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + name + " ON " + table + " (" + columns + ")");
```
**15. Recommended remediation** - Add a README runbook line: if V42 or V43 fails partway, run `flyway repair` and restart (the migration is idempotent). Correct the file reference to application.yml.

**16. Proposed code change**
```markdown
<!-- README.md, schema migrations -->
For it, Flyway's own lock is held for the session (`spring.flyway.postgresql.transactional-lock:
false` in `application.yml`) ...

If a CONCURRENTLY migration (V42, V43) is interrupted, Flyway records it as failed and the
application will not start. Run `flyway repair` against the database, then restart: the
migration drops any invalid index it left and builds it again.
```

---

## Web & API

### WEB-1: GlobalExceptionHandler turns ordinary client errors into 500s and drops ResponseStatusException reasons
| Field | Value |
|---|---|
| 1. ID | WEB-1 |
| 2. Title | GlobalExceptionHandler turns ordinary client errors into 500s and drops ResponseStatusException reasons |
| 3. Category | Bug / Reliability |
| 4. Severity | Medium |
| 5. Confidence | Confirmed (runtime) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/GlobalExceptionHandler.java:36-40` (class javadoc), `170-192` (handleUnexpected)<br>Lost reasons: `src/main/java/com/winllc/certalert/web/NotificationController.java:209-210`; `src/main/java/com/winllc/certalert/mailtemplate/web/EmailTemplateAdminController.java:107-108`; `src/main/java/com/winllc/certalert/web/ConsentController.java:83`; `src/main/java/com/winllc/certalert/cluster/JobRunController.java:35` |
| 7. Class / method / plugin | `GlobalExceptionHandler.handleUnexpected` (`@ExceptionHandler(Exception.class)`); Spring MVC 7.0.9 `HttpMessageNotReadableException`, `MethodArgumentTypeMismatchException`/`TypeMismatchException` |
| 8. Description | The handler assumes every Spring MVC exception implements `ErrorResponse`. Several do not:<br>- `HttpMessageNotReadableException`: an unparseable or missing JSON body, or an unknown enum value such as `"type":"FOO"`.<br>- `MethodArgumentTypeMismatchException`/`TypeMismatchException`: for example `/api/v1/users/abc/audit` or `?limit=x`.<br>These fall to the catch-all branch, are logged at ERROR with a stack trace, and are answered 500 "Internal server error". The OpenAPI contract documents 400 `BadRequest` for them (yaml:1581-1585).<br>For exceptions that are `ErrorResponse` (every ResponseStatusException listed), the detail is thrown away. The caller gets only the bare status title, for example 409 "Conflict" without "A rehearsal of the round-up is already running…" or "No mail server is configured…". On HTML pages the message is null. |
| 9. Root cause | The catch-all relies on a wrong assumption, and the `ErrorResponse` branch passes `null` as the detail. |
| 10. Conditions to reproduce | Any signed-in user or API token:<br>- `POST /api/v1/projects` with body `{` → 500.<br>- `GET /api/v1/users/abc/audit` → 500.<br>- `GET /api/v1/sync/runs?limit=x` (admin) → 500.<br>- Two concurrent `POST /api/v1/notifications/digest?dryRun…` → 409 with no detail. |
| 11. Affected execution path | DispatcherServlet → argument resolution or body conversion throws → ExceptionHandlerExceptionResolver → `handleUnexpected` → `log.error(…)` → 500. |
| 12. User-facing / operational impact | API clients get the wrong status, which breaks the documented contract. Any user can produce unlimited ERROR stack traces, polluting logs and 5xx alerting. Useful 409/429/404 explanations are lost. Register root cause 5: this gap makes WEB-2 (SECURITY_REPORT.md), WEB-10, PQX-11, WEB-8 and WEB-7 surface as 500 plus an ERROR log. |
| 13. Behaviour under increased load | Not load-dependent: one malformed request is enough. ERROR log volume and 5xx alert noise scale linearly with malformed requests, because there is no rate limit on them. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **GlobalExceptionHandlerTest** (create, MockMvc). Expect:<br>- malformed JSON on `POST /api/v1/projects` → 400 problem+json<br>- `GET /api/v1/users/abc/audit` → 400<br>- `GET /api/v1/sync/runs?limit=x` → 400<br>- `GET /api/v1/jobs/{unknown}` → 404 with detail "No such run"<br>- email-template test send with no mail host → 409 with its detail<br>Also assert no ERROR log for the 400 cases. |
| 20. Supporting evidence | **Lead verification** (curl against the running harness):<br>- `GET /api/v1/users/abc/audit` → 500, cause `MethodArgumentTypeMismatchException`<br>- `GET /api/v1/sync/runs?limit=x` → 500<br>- `POST /api/v1/datatables/users` with body `{` → 500, cause `HttpMessageNotReadableException`<br>7 ERROR stack traces logged.<br>javap (reviewer): `HttpMessageNotReadableException extends …HttpMessageConversionException` and `MethodArgumentTypeMismatchException extends org.springframework.beans.TypeMismatchException`; neither implements `ErrorResponse`. |

**14. Existing code excerpt**
```java
// GlobalExceptionHandler.java:38-40 (javadoc)
// every one of them implements {@link ErrorResponse} and carries its own, which {@link #handleUnexpected} reads
// :183-187
if (e instanceof ErrorResponse framework) { ...
    return respond(request, status, title != null ? title : status.getReasonPhrase(), null);
// :190-191
log.error("Unhandled exception while serving {}", request.getRequestURI(), e);
return respond(request, HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error", null);
```
**15. Recommended remediation** - Add a handler that maps unreadable bodies and type mismatches to 400, logged at DEBUG. In the `ErrorResponse` branch, pass the ResponseStatusException reason through as the detail.

**16. Proposed code change**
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

### PQX-11: Input length and range checks do not match the database, so valid-looking requests fail with 500 or reports fail every run
| Field | Value |
|---|---|
| 1. ID | PQX-11 |
| 2. Title | Input length and range checks do not match the database, so valid-looking requests fail with 500 or reports fail every run |
| 3. Category | Reliability / validation |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/inventory/CertificateFilters.java:39-46, 71`<br>`src/main/java/com/winllc/certalert/inventory/SavedViewController.java:71-73`<br>`src/main/java/com/winllc/certalert/export/ScheduledReports.java:132-133, 336-356`<br>`src/main/java/com/winllc/certalert/export/ScheduledReport.java:109`<br>`src/main/resources/db/migration/V27__create_saved_view_and_scheduled_report.sql:21, 32, 34`<br>`src/main/java/com/winllc/certalert/inventory/CertificateSpecifications.java:84-86, 88-95`<br>`src/main/java/com/winllc/certalert/pqc/PqcStandards.java:408` (vs V40 `framework VARCHAR(64)` and `CachedCertificate.java:603` `truncate(policy, 80)`) |
| 7. Class / method / plugin | `CertificateFilters.parse`; `SavedViewController` create; `ScheduledReports` / `ScheduledReport` constructor; `CertificateSpecifications` expiry predicates; `PqcStandards.read` |
| 8. Description | (a) `parse()` strips a leading `?` before enforcing MAX_LENGTH 2000, but callers store the unstripped, trimmed string. A 2001-character `?…` passes validation and fails the `VARCHAR(2000)` insert.<br>(b) Up to 20 recipients are allowed, each of unbounded length (the regex has no length cap). They are joined into `VARCHAR(2000)`, so long addresses overflow it.<br>(c) `expiresWithinDays` (any int) and `expiresFrom`/`expiresTo` (any ISO date) are unbounded. Values such as `expiresWithinDays=2000000000` or `expiresTo=+99999-01-01` produce timestamps PostgreSQL rejects. A saved view or scheduled report holding such a filter fails on every run.<br>(d) A custom standards-file framework `id` has no length check. Ids over 64 characters fail the snapshot and settings inserts. The policy key is `id@12hex/n`: it is truncated to 80 on write but compared untruncated in `findClassifiedOtherwise`, so every walk would reclassify every certificate. |
| 9. Root cause | Validation limits are not derived from the column sizes, and numeric and date ranges are not checked. |
| 10. Conditions to reproduce | (a) Save a view whose `query` is `"?" + "a=…"`, 2001 characters in total.<br>(b) 20 addresses of about 110 characters each on an allowed domain.<br>(c) `GET /api/v1/certificates?expiresWithinDays=2000000000` on PostgreSQL.<br>(d) A custom `CERT_ALERT_PQC_STANDARDS_FILE` with a 70-character id. |
| 11. Affected execution path | (a) SavedViewController → `CertificateFilters.parse` → insert. (b) ScheduledReports → `ScheduledReport` constructor → `String.join` → insert. (c) InventoryApiController or scheduled report run → `CertificateSpecifications` → `now.plus(days)` → SQL error. (d) `PqcStandards.read` → snapshot/settings insert; `findClassifiedOtherwise` key comparison. |
| 12. User-facing / operational impact | Generic 500s (surfaced through WEB-1's handler gap) and repeated `report.failed` runs. In case (d), a perpetual reclassification walk. No security impact. |
| 13. Behaviour under increased load | Not load-dependent; one request or one stored filter is enough. A stored bad filter fails every scheduled run. Case (d) makes every hourly walk rewrite the whole certificate cache, so it scales with cache size. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | One unit test per limit:<br>- **CertificateFiltersTest**: a 2001-character `?` query → rejected; `expiresWithinDays=2000000000` and `expiresTo=+99999-01-01` → rejected or clamped.<br>- **ScheduledReportTest**: 20 recipients of 110 characters → 400, not a DB error.<br>- **PqcStandardsTest**: a 65-character framework id → startup refused. |
| 20. Supporting evidence | Code excerpts below. Register root cause 5 (surfaces as 500 through WEB-1). |

**14. Existing code excerpt**
```java
// CertificateFilters.java:42-45
if (text.startsWith("?")) {
    text = text.substring(1);
if (text.length() > MAX_LENGTH) {
// SavedViewController.java:71, :73
String query = request.query() == null ? "" : request.query().trim();
CertificateFilters.parse(query);
// CertificateSpecifications.java:86
root.get("notAfter"), now, now.plus(filter.expiresWithinDays(), ChronoUnit.DAYS)));
// ScheduledReport.java:109
this.recipients = String.join(",", recipients);
```
**15. Recommended remediation** - Store the normalised (`?`-stripped) query. Cap each address at 254 characters and the joined length at 2000. Clamp `expiresWithinDays` to 1..36500 and dates to years 1900-9999 inside `CertificateFilters.parse` and the `@ModelAttribute` binding. In `PqcStandards.read`, reject ids longer than 64 characters or not matching `[a-z0-9.-]+`.

**16. Proposed code change**
```java
// CertificateFilters.parse
if (days != null && (days < 1 || days > 36_500))
    throw new IllegalArgumentException("expiresWithinDays must be between 1 and 36500");
if (date != null && (date.getYear() < 1900 || date.getYear() > 9999))
    throw new IllegalArgumentException("Dates must be between the years 1900 and 9999");
// SavedViewController
String query = CertificateFilters.normalise(request.query());   // stripped of '?', then length-checked
// ScheduledReports
if (recipients.stream().anyMatch(r -> r.length() > 254) || String.join(",", recipients).length() > 2000)
    throw new IllegalArgumentException("Too many or too long recipient addresses");
// PqcStandards.read
if (id.length() > 64 || !id.matches("[a-z0-9.-]+")) throw new IllegalStateException("Framework id " + id + " is not valid");
```

### WEB-3: License read-only mode refuses reading POSTs (PQC exports, email-template preview), though the README says exports stay available
| Field | Value |
|---|---|
| 1. ID | WEB-3 |
| 2. Title | License read-only mode refuses reading POSTs (PQC exports, email-template preview), though the README says exports stay available |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence (behaviour confirmed in code; intent judged from README:79) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/license/LicenseInterceptor.java:50-52, 80-84, 96-103`<br>`src/main/java/com/winllc/certalert/pqc/web/PqcExportController.java:32-34, 48, 72, 90`<br>`src/main/java/com/winllc/certalert/mailtemplate/web/EmailTemplateAdminController.java:43, 97` |
| 7. Class / method / plugin | `LicenseInterceptor.preHandle` / `READING_POSTS`; `ReadOnlyRoleFilter.READS_BY_POST` |
| 8. Description | In READ_ONLY mode, every non-safe method is refused unless the path is in `READING_POSTS`. That list holds only `/api/v1/datatables/**` and `/api/v1/certificates/export`. So the three PQC export POSTs, and the template preview (which "sends and saves nothing", SecurityConfig.java:185), get 403 `license_read_only`. ReadOnlyRoleFilter already treats these same paths as reads. |
| 9. Root cause | The list of read-only POSTs is kept in two places, `ReadOnlyRoleFilter.READS_BY_POST` and `LicenseInterceptor.READING_POSTS`, and the interceptor's copy is out of date. |
| 10. Conditions to reproduce | A licence expired past grace (or a release the licence does not cover), with the `risky-names` feature in the licence. `POST /api/v1/pqc/export/certificates` → 403 `license_read_only`. |
| 11. Affected execution path | Request → `LicenseInterceptor.preHandle` → mode READ_ONLY, method POST, `readingPost` false → `LicenseRequiredException.readOnly` → 403. |
| 12. User-facing / operational impact | Customers with a lapsed licence cannot export PQC data or preview templates, against README.md:79 ("read-only \| Everything readable — pages, tables, exports"). |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **LicenseModesTest** (ReadOnly group): assert `POST /api/v1/pqc/export/certificates` (and `/entities`, `/report`) → 200, and the email-template preview → 200. Assert a saved-view write is still refused. |
| 20. Supporting evidence | Code excerpts below. LicenseModesTest ReadOnly currently covers only `/api/v1/certificates/export`. |

**14. Existing code excerpt**
```java
// LicenseInterceptor.java:50-52
READING_POSTS = List.of(...parse("/api/v1/datatables/**"), ...parse("/api/v1/certificates/export"));
// :80-83
if (check.mode() == LicenseState.Mode.READ_ONLY && !SAFE.contains(request.getMethod()) && !readingPost(request)) {
    throw LicenseRequiredException.readOnly(check);
```
**15. Recommended remediation** - Add `PqcExportController.INVENTORY`, `ENTITIES`, `REPORT` and `EmailTemplateAdminController.PREVIEW` to `READING_POSTS`. Better still, derive both lists from one shared constant. That constant must not include saved-view writes, which should stay blocked.

**16. Proposed code change**
```java
// e.g. web/ReadingPosts.java, used by both ReadOnlyRoleFilter and LicenseInterceptor
public static final List<String> PATHS = List.of(
        "/api/v1/datatables/**", "/api/v1/certificates/export",
        PqcExportController.INVENTORY, PqcExportController.ENTITIES, PqcExportController.REPORT,
        EmailTemplateAdminController.PREVIEW);
```

### WEB-7: Check-then-insert uniqueness gives 500s under concurrency; project names are unique case-insensitively in code but case-sensitively in the DB
| Field | Value |
|---|---|
| 1. ID | WEB-7 |
| 2. Title | Check-then-insert uniqueness gives 500s under concurrency; project names (and attribute definitions) are unique case-insensitively in code but case-sensitively in the DB |
| 3. Category | Reliability / Database |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/ProjectService.java:87-110` (create 89-93, rename 106-110), `137-149`, `180-194`<br>`src/main/resources/db/migration/V8__create_project.sql:16` (and redundant `idx_project_name` at :19)<br>`src/main/java/com/winllc/certalert/service/ServerAttributeService.java:364-375`; `src/main/resources/db/migration/V10__create_server_attribute.sql:26`; `V11:18`<br>`src/main/java/com/winllc/certalert/service/ServerContactService.java:66-74, 96-105`<br>`src/main/java/com/winllc/certalert/service/UserEmailAliasService.java:83-84`<br>`src/main/java/com/winllc/certalert/inventory/SavedViewController.java:74-82`<br>`src/main/java/com/winllc/certalert/inventory/BulkContactController.java:89-93`<br>`src/main/java/com/winllc/certalert/web/GlobalExceptionHandler.java` (no DataIntegrityViolationException handler) |
| 7. Class / method / plugin | `ProjectService.create`/`rename`/member adds; `ServerAttributeService` definition create; `ServerContactService`; `UserEmailAliasService`; `SavedViewController`; `BulkContactController` loop; `GlobalExceptionHandler` |
| 8. Description | Uniqueness is checked with `exists…` and then the row is inserted. Concurrent requests both pass the check, the unique constraint fails, and the resulting `DataIntegrityViolationException` becomes a 500 plus an ERROR log rather than a 409.<br>For projects (and attribute definitions/LDAP attributes, DB-9), the check is case-insensitive but `UNIQUE (name)` is case-sensitive. So concurrent "Ops" and "OPS" both succeed. Afterwards `findByNameIgnoreCase` (which returns `Optional`) throws `IncorrectResultSizeDataAccessException` on rename to either name, giving a 500.<br>In the bulk contact add, a constraint failure mid-loop aborts the request with a 500 after earlier servers were already committed, without saying which ones. |
| 9. Root cause | Application-level uniqueness checks without matching DB-level enforcement, and no translation of constraint failures. |
| 10. Conditions to reproduce | Two parallel `POST /api/v1/projects` with `{"name":"Ops"}` and `{"name":"OPS"}`, or two parallel adds of the same contact. |
| 11. Affected execution path | Controller → service `existsByNameIgnoreCase` (false for both) → `save` → unique violation for one (or none, with case variants) → DataIntegrityViolationException → `handleUnexpected` → 500. |
| 12. User-facing / operational impact | Sporadic 500s. Duplicate project names or attribute definitions differing only in case, after which rename and lookup pages for those names fail with 500. Bulk adds partly applied with no report of which servers succeeded. |
| 13. Behaviour under increased load | The race window is per request, so the probability grows with concurrent create traffic, for example two admins or a script creating projects or adding contacts in parallel. |
| 17. Estimated effort | M |
| 18. Regression risk | Low (check existing data for case duplicates before adding the index) |
| 19. Validation / regression test | **ProjectApiTest** (or create ProjectConcurrencyTest):<br>- Two threads create "Ops" and "OPS" at once: assert one 200 and one 409.<br>- Rename a project to a name that differs only in case from another: assert 409.<br>**BulkContactTest**: a constraint failure mid-loop is reported in `already`, not as a 500. |
| 20. Supporting evidence | **Also reported as: DB-9** (case-insensitive check vs case-sensitive constraint on projects and attribute definitions; merged by the register). Excerpts below. Register root cause 5. |

**14. Existing code excerpt**
```java
// ProjectService.java:89
if (projects.existsByNameIgnoreCase(trimmed)) {
// BulkContactController.java:89-92
} catch (AlreadyExistsException e) { already.add(id); } catch (ResourceNotFoundException e) { notFound.add(id); }
```
```sql
-- V8__create_project.sql:16
CONSTRAINT uk_project_name UNIQUE (name)
```
**15. Recommended remediation** - Three parts:
- After de-duplicating existing data, add unique indexes on `lower(name)` / `lower(ldap_attribute)`. On PostgreSQL use a functional index; on H2 use a generated column.
- Map `DataIntegrityViolationException` to 409 "That already exists", logged at DEBUG.
- In the bulk loop, catch it into `already`.

Drop the redundant `idx_project_name`.

**16. Proposed code change**
```sql
-- new migration (PostgreSQL; H2 via a generated lower-case column)
CREATE UNIQUE INDEX uk_project_name_ci ON project (lower(name));
DROP INDEX IF EXISTS idx_project_name;
```
```java
// GlobalExceptionHandler
@ExceptionHandler(DataIntegrityViolationException.class)
public Object handleConflict(DataIntegrityViolationException e, HttpServletRequest request) {
    log.debug("Constraint violation on {}: {}", request.getRequestURI(), e.getMostSpecificCause().toString());
    return respond(request, HttpStatus.CONFLICT, "Conflict", "That already exists");
}
// BulkContactController loop
} catch (AlreadyExistsException | DataIntegrityViolationException e) { already.add(id); }
```

### WEB-8: Server attribute definition input is not validated, so bad input gives 500s
| Field | Value |
|---|---|
| 1. ID | WEB-8 |
| 2. Title | Server attribute definition input is not validated, so bad input gives 500s |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/ServerAttributeController.java:68-70, 82-84` (no `@Valid`)<br>`src/main/java/com/winllc/certalert/web/dto/ServerAttributeRequest.java:19-26` (no constraints)<br>`src/main/java/com/winllc/certalert/service/ServerAttributeService.java:111, 155`<br>`src/main/resources/db/migration/V10__create_server_attribute.sql:17-19` |
| 7. Class / method / plugin | `ServerAttributeController` create/update; `ServerAttributeRequest`; `ServerAttributeService` define/update |
| 8. Description | - `type` null with `multiValued:true` → NPE at `type.allowsMultipleValues()` → 500.<br>- `type` null with `multiValued` false → `type VARCHAR(16) NOT NULL` violation → 500.<br>- `name` over 120, `description` over 500, or option values over 200 characters → DB truncation error → 500. |
| 9. Root cause | Missing Bean Validation and service checks. |
| 10. Conditions to reproduce | As admin: `POST /api/v1/admin/server-attributes {"ldapAttribute":"foo","multiValued":true}`. |
| 11. Affected execution path | `ServerAttributeController` → `ServerAttributeService.java:111` → NPE (or insert → constraint violation) → `GlobalExceptionHandler.handleUnexpected` → 500. |
| 12. User-facing / operational impact | 500 and an ERROR log instead of a 400 that explains the problem. Admin-only. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ServerAttributeApiTest**: POST with a null `type` (both `multiValued` values) → 400; `name` of 121 and `description` of 501 characters → 400. |
| 20. Supporting evidence | Excerpt below. ServerAttributeApiTest has no null-type or over-length cases. |

**14. Existing code excerpt**
```java
// ServerAttributeService.java:111
boolean several = multiValued && type.allowsMultipleValues();
```
**15. Recommended remediation** - Add Bean Validation constraints to `ServerAttributeRequest`, and `@Valid` on both endpoints. Alternatively, throw IllegalArgumentException in the service when `type == null`.

**16. Proposed code change**
```java
public record ServerAttributeRequest(
        @NotNull ServerAttributeType type,
        @Size(max = 120) String name,
        @Size(max = 500) String description,
        @Size(max = 100) List<@Size(max = 200) String> options,
        @Size(max = 120) String ldapAttribute,
        boolean multiValued) {}
// ServerAttributeController
public ServerAttributeRow create(@Valid @RequestBody ServerAttributeRequest request, ...)
```

### WEB-9: Bulk contact add reports a missing user as every server "not found"
| Field | Value |
|---|---|
| 1. ID | WEB-9 |
| 2. Title | Bulk contact add reports a missing user as every server "not found" |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/inventory/BulkContactController.java:73-95`<br>`src/main/java/com/winllc/certalert/service/ServerContactService.java:62-64` |
| 7. Class / method / plugin | `BulkContactController` add loop; `ServerContactService.addUser` |
| 8. Description | `contacts.addUser` throws `ResourceNotFoundException.user(userId)` when the user does not exist. The loop catches it as a server-level not-found. The response is `added:0, notFound:[all server ids]` with status 200: the cause is hidden, and up to 500 servers are checked for nothing. |
| 9. Root cause | The user's existence is not checked before the loop, and the catch block assumes not-found means the server. |
| 10. Conditions to reproduce | POST the bulk-contact endpoint with `{"userId": 999999, "serverIds":[1,2,3]}` → `notFound:[1,2,3]`. |
| 11. Affected execution path | `BulkContactController` → for each server `ServerContactService.addUser` → `userRepository.findById(userId).orElseThrow` → caught → `notFound.add(serverId)`. |
| 12. User-facing / operational impact | A misleading result in the UI and API. |
| 13. Behaviour under increased load | Wasted work scales with the number of server ids in the request (capped at 500). |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **BulkContactTest** (create, or extend the existing bulk-contact test): bulk add with an unknown userId → 404, and no server is reported as not found. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// BulkContactController.java:91-92
} catch (ResourceNotFoundException e) { notFound.add(id); }
// ServerContactService.java:64
userRepository.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
```
**15. Recommended remediation** - Check that the user exists before the loop, and answer 404 if not.

**16. Proposed code change**
```java
// BulkContactController, before the loop
if (byUser && !users.existsById(request.userId())) {
    throw ResourceNotFoundException.user(request.userId());   // 404
}
```

### WEB-10: Page numbers are unbounded on the inventory API and audit event search (500 on overflow, deep OFFSET scans)
| Field | Value |
|---|---|
| 1. ID | WEB-10 |
| 2. Title | Page numbers are unbounded on the inventory API and audit event search (500 on overflow, deep OFFSET scans) |
| 3. Category | Bug / Performance |
| 4. Severity | Low |
| 5. Confidence | Confirmed (runtime) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/inventory/InventoryApiController.java:61, 94, 114, 137`<br>`src/main/java/com/winllc/certalert/audit/AuditStore.java:90` |
| 7. Class / method / plugin | `InventoryApiController` list endpoints; `AuditStore.search`; spring-data-jpa 4.1.1 `PageableUtils` |
| 8. Description | `page` is only floored at 0. When `page*size` exceeds `Integer.MAX_VALUE`, `InvalidDataAccessApiUsageException("Page offset exceeds Integer.MAX_VALUE")` is thrown and answered as 500 (WEB-1). Large but valid offsets scan to the end of the table, including the unbounded audit table. `PageLimits.DEEPEST_ROW` (10,000) is applied in NotificationController and AuditController history, but not here. |
| 9. Root cause | PageLimits is not used on these endpoints. |
| 10. Conditions to reproduce | `GET /api/v1/certificates?page=2147483647&size=500` (token or session) → 500. |
| 11. Affected execution path | `InventoryApiController` → `PageRequest.of(page, size, …)` → repository `findAll(spec, pageable)` → offset overflow → InvalidDataAccessApiUsageException → `handleUnexpected` → 500. |
| 12. User-facing / operational impact | 500 and an ERROR log; avoidable heavy OFFSET scans on large tables. |
| 13. Behaviour under increased load | The cost of a deep page grows linearly with the offset and the table size. The audit table is unbounded by default (retention off), so the worst case keeps growing over time. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (document the limit in the OpenAPI) |
| 19. Validation / regression test | **DeepPagesTest** (extend): `GET /api/v1/certificates?page=2147483647&size=500` and `GET /api/v1/admin/audit/events?page=2147483647` → 400 (not 500), and `page*size` beyond `PageLimits.DEEPEST_ROW` → 400. |
| 20. Supporting evidence | **Lead verification** (curl against the running harness): `GET /api/v1/certificates?page=2147483647&size=500` and `GET /api/v1/admin/audit/events?page=2147483647` both → 500 "Page offset exceeds Integer.MAX_VALUE". The reviewer identified the exception class as `InvalidDataAccessApiUsageException` from spring-data-jpa 4.1.1 `PageableUtils`. Register root cause 5. |

**14. Existing code excerpt**
```java
// InventoryApiController.java:94
PageRequest.of(Math.max(page, 0), pageSize(size), Sort.by("id"))
// AuditStore.java:90
PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, 200), Sort.by(Sort.Direction.DESC, "seq"))
```
**15. Recommended remediation** - Route both endpoints through PageLimits: reject `(long) page * size > DEEPEST_ROW` with IllegalArgumentException, which gives 400. Or offer keyset (`afterId`) paging for deep reads.

**16. Proposed code change**
```java
// InventoryApiController and AuditStore
int size = pageSize(requestedSize);
PageLimits.requireWithin(page, size);   // throws IllegalArgumentException when (long) page * size > PageLimits.DEEPEST_ROW
PageRequest pageable = PageRequest.of(Math.max(page, 0), size, Sort.by("id"));
```

### WEB-12: Implementation and OpenAPI contract disagree; the rename response reports zero counts
| Field | Value |
|---|---|
| 1. ID | WEB-12 |
| 2. Title | Implementation and OpenAPI contract disagree; the rename response reports zero counts |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/resources/openapi/cert-alert-v1.yaml:450-474` and the following project member/server/admin operations (6 operations), `351-362` (probe), `1396-1406` (retire attribute)<br>`src/main/java/com/winllc/certalert/web/ProjectController.java:65-67, 76-113`<br>`src/main/java/com/winllc/certalert/web/dto/ProjectRow.java:36-37`<br>`src/main/java/com/winllc/certalert/web/ServerAttributeController.java:98-105` |
| 7. Class / method / plugin | OpenAPI document; `ProjectController` member/server/admin operations and rename; `ProjectRow.of`; `ServerAttributeController` retire |
| 8. Description | - The add/remove project member, server and admin operations are documented as `"200": Json`, but return 204 with no body (`@ResponseStatus(HttpStatus.NO_CONTENT)`).<br>- `DELETE /api/v1/admin/server-attributes/{id}` is documented as "Retire an attribute, and every value of it", but the code keeps the values ("The values stay in the directory").<br>- `/api/v1/servers/{id}/probe` does not document the `port` parameter the controller accepts, or its 403/409 responses.<br>- `PUT /api/v1/projects/{id}` returns `ProjectRow.of(project)` = `from(project, 0, 0, 0)`, so clients see 0 members, admins and servers after a rename. |
| 9. Root cause | The contract is not kept in step with the code; OpenApiDocumentTest only checks that operations and scopes exist. |
| 10. Conditions to reproduce | A generated client calling these operations; or `PUT /api/v1/projects/{id}` on a project with members and reading the counts. |
| 11. Affected execution path | Client → `ProjectController` (204, no body) / rename → `ProjectRow.of` → zero counts. |
| 12. User-facing / operational impact | Generated clients may fail on a 204 with no body. Retire semantics are misdocumented. UI and API consumers see wrong counts after a rename. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **OpenApiDocumentTest** (extend): for every handler method, compare the documented success code with `@ResponseStatus`, and the documented parameters with the `@RequestParam`s. **ProjectApiTest**: rename a project with 2 members and 1 server, and assert the response counts are 2/…/1. |
| 20. Supporting evidence | yaml:462 `"200": { $ref: "#/components/responses/Json" }`; yaml:1399 `summary: Retire an attribute, and every value of it`; ProjectRow.java:37 `return from(project, 0, 0, 0);`. |

**14. Existing code excerpt**
```java
// ProjectRow.java:36-37
public static ProjectRow of(Project project) {
    return from(project, 0, 0, 0);
```
```yaml
# cert-alert-v1.yaml:462, :1399
"200": { $ref: "#/components/responses/Json" }
summary: Retire an attribute, and every value of it
```
**15. Recommended remediation** - In the contract:
- Change the six responses to `"204": { description: Done }`.
- Correct the retire summary.
- Add `port` and the 403/409 responses to the probe operation.

In the code, have rename return real counts by reusing the list query's counting.

**16. Proposed code change**
```yaml
"204": { description: Done }
summary: Retire an attribute (the values stay in the directory)
```
```java
// ProjectController.rename
Project project = projects.rename(id, request.name(), authentication);
return projects.rowWithCounts(project.getId());   // same counting as the list query
```

### WEB-14: Small inaccuracies in the authorization UI
| Field | Value |
|---|---|
| 1. ID | WEB-14 |
| 2. Title | Small inaccuracies in the authorization UI (token state shown as active; auditors shown address edit controls) |
| 3. Category | Bug |
| 4. Severity | Informational |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/api/ApiTokenAdminController.java:56-57`<br>`src/main/java/com/winllc/certalert/api/ApiTokens.java:255-256`<br>`src/main/java/com/winllc/certalert/web/UserAddressController.java:132-141` |
| 7. Class / method / plugin | `ApiTokenAdminController` list (row state); `ApiTokens` authentication check; `UserAddressController.mayEdit` |
| 8. Description | The token list shows `active` for tokens that authentication refuses: those past `cert-alert.api.max-lifetime` since creation, or whose creator lost the role. The row state uses only `isExpired(now)`, and uses `Instant.now()` instead of the injected clock.<br>`UserAddressController.mayEdit` returns true for auditors when contact editors = AUTHENTICATED. Auditors therefore see edit controls whose submits ReadOnlyRoleFilter then refuses. ServerAccessPolicy checks the auditor first. |
| 9. Root cause | The UI computes state with a different predicate from the enforcement code. |
| 10. Conditions to reproduce | List a token older than max-lifetime → shown "active". Sign in as an auditor with contact editors = AUTHENTICATED and open a user's addresses → edit controls shown. |
| 11. Affected execution path | `ApiTokenAdminController` list → `token.isExpired(now)` only. `UserAddressController.mayEdit` → contact-editor rule before the read-only check. |
| 12. User-facing / operational impact | Administrators may believe a refused token is still usable. Auditors see controls that fail. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ApiTokenAdminTest** (extend, or create): with a fixed clock, list a token older than max-lifetime → state "expired". **UserAddressControllerTest**: as an auditor with contact editors = AUTHENTICATED, `mayEdit` is false. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// ApiTokenAdminController.java:57
String state = token.isRevoked() ? "revoked" : token.isExpired(now) ? "expired" : "active";
// ApiTokens.java:256
if (token.isExpired(now) || (max != null && !now.isBefore(token.getCreatedAt().plus(max)))) {
```
**15. Recommended remediation** - Compute the row state with the predicate ApiTokens uses: expose `ApiTokens.stateOf(token, now)` with the injected clock. In `mayEdit`, check `SignedInDirectoryUser.isReadOnly` first.

**16. Proposed code change**
```java
// ApiTokens
public String stateOf(ApiToken token, Instant now) {
    if (token.isRevoked()) return "revoked";
    if (token.isExpired(now) || (max != null && !now.isBefore(token.getCreatedAt().plus(max)))) return "expired";
    return "active";
}
// ApiTokenAdminController
String state = apiTokens.stateOf(token, Instant.now(clock));
// UserAddressController.mayEdit
if (SignedInDirectoryUser.isReadOnly(authentication)) return false;
```

---

## Security & sessions

### SEC-3: Flash attributes are silently dropped with the JDBC session store
| Field | Value |
|---|---|
| 1. ID | SEC-3 |
| 2. Title | Flash attributes are silently dropped with the JDBC session store |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/session/SessionAttributeSerialization.java:54, 60, 80-91`<br>`src/main/java/com/winllc/certalert/web/LicenseScreenController.java:97-133`<br>`src/test/java/com/winllc/certalert/security/sso/StoredSessionAttributesTest.java:167-170` |
| 7. Class / method / plugin | `SessionAttributeSerialization` (deserialisation allow-list, `read`); Spring MVC 7.0.9 `SessionFlashMapManager`/`AbstractFlashMapManager` |
| 8. Description | Spring MVC 7.0.9 stores flash maps in the session as a `java.util.concurrent.CopyOnWriteArrayList`. This was checked in the bytecode: `SessionFlashMapManager.getFlashMapsMutex` always returns a mutex, so `AbstractFlashMapManager` uses a CopyOnWriteArrayList. The allow-list pattern `java.util.*` matches only the `java.util` package itself, not its subpackages, so `!*` rejects `CopyOnWriteArrayList`. On the redirected GET the attribute reads back as null and a WARN is logged. Every error and notice on the license install screen is lost under the postgres/jdbc profile (chart and bundle); for example, the admin no longer sees "That license was not installed." The existing test round-trips an `ArrayList`, which is not the type Spring stores. |
| 9. Root cause | The allow-list is incomplete for the real Spring type. |
| 10. Conditions to reproduce | `cert-alert.session.store=jdbc`. POST an invalid license to `/admin/license`. The redirected page shows no error, and the log says "A stored session attribute names java.util.concurrent.CopyOnWriteArrayList, which is not on the allow-list". |
| 11. Affected execution path | `RedirectAttributes.addFlashAttribute` → `SessionFlashMapManager.updateFlashMaps` → `session.setAttribute(…, CopyOnWriteArrayList)` → JDBC save. Next request: `JdbcIndexedSessionRepository` lazy attribute → `SessionAttributeSerialization.read` → rejected → null. |
| 12. User-facing / operational impact | Outcome messages on admin flows are lost, so an administrator may believe a failed license install succeeded, or the reverse. No security impact. |
| 13. Behaviour under increased load | Not load-dependent; deterministic for every flash message under the JDBC store. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (`CopyOnWriteArrayList` has no dangerous `readObject` side effects, and its elements are still filtered) |
| 19. Validation / regression test | **StoredSessionAttributesTest** (extend): save an output flash map through a real `SessionFlashMapManager` and a `MockHttpServletRequest`. Serialize the resulting session attribute with `SessionAttributeSerialization.serializer()`. Assert `read(…)` is non-null and holds the FlashMap. |
| 20. Supporting evidence | Reviewer JDK experiment with the same filter patterns: `ArrayList` is accepted; `CopyOnWriteArrayList` gives `InvalidClassException: filter status: REJECTED`. The user-visible loss is inferred from the code path; the lazy-deserialization timing in Spring Session JDBC was not run. |

**14. Existing code excerpt**
```java
// SessionAttributeSerialization.java:54, :58, :61
"java.util.*",
"org.springframework.web.servlet.FlashMap",
"!*"));
// StoredSessionAttributesTest.java:170
assertThat(roundTrip("flash", new ArrayList<>(List.of(flash)))).isInstanceOf(List.class);
```
**15. Recommended remediation** - Add `java.util.concurrent.CopyOnWriteArrayList` to the allow-list explicitly, and test with the real flash-map holder.

**16. Proposed code change**
```java
"java.util.*",
"java.util.concurrent.CopyOnWriteArrayList",   // Spring's flash-map holder (SessionFlashMapManager)
```

### SEC-6: In the identifier fallback, emailAddress and mail in the certificate subject are never matched
| Field | Value |
|---|---|
| 1. ID | SEC-6 |
| 2. Title | In the identifier fallback, emailAddress and mail in the certificate subject are never matched |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/X509Identifiers.java:33, 46-51` |
| 7. Class / method / plugin | `X509Identifiers.of` / `addSubjectAttributes` |
| 8. Description | `getSubjectX500Principal().getName()` produces RFC 2253 output, which spells out keywords only for CN, C, L, ST, O, OU, STREET, DC and UID. emailAddress (1.2.840.113549.1.9.1) and mail (0.9.2342.19200300.100.1.3) come out as dotted OIDs with hex BER values. So `rdn.getType()` never equals "emailaddress", "e" or "mail", and only `uid` and the SAN rfc822Name work. README.md:1038-1040 promises matching on "the uid and email address in the certificate's subject". `CertificateIdentity` already handles this correctly with a keyword map. |
| 9. Root cause | `getName()` is called without the OID-to-keyword map. |
| 10. Conditions to reproduce | `require-known-certificate=false`, and a certificate whose subject is `EMAILADDRESS=pat@example.gov, CN=Pat` with no SAN. Sign-in fails with "No directory entry matches". |
| 11. Affected execution path | `X509DirectoryUserDetailsService.matchedPerson` (line 123) → `X509Identifiers.of` → `addSubjectAttributes`. |
| 12. User-facing / operational impact | The fallback mode fails closed for CAs that put the address only in the subject. This is a functional gap, not a bypass. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **X509IdentifiersTest** (create) or **DirectoryPrincipalResolverTest** (extend; it covers only CN at :181-186): `X509Identifiers.of(cert("EMAILADDRESS=pat@example.gov, CN=Pat Doe"))` contains `pat@example.gov`. Add a `MAIL=` case. |
| 20. Supporting evidence | Reviewer JDK experiment printed `UID=jdoe,1.2.840.113549.1.9.1=#16106a61...,CN=Jane Doe,O=Test`. |

**14. Existing code excerpt**
```java
// X509Identifiers.java:33, :46, :50-51
private static final Set<String> NAMING_ATTRIBUTES = Set.of("uid", "emailaddress", "e", "mail");
String subject = certificate.getSubjectX500Principal().getName();
if (NAMING_ATTRIBUTES.contains(rdn.getType().toLowerCase(Locale.ROOT))) {
    add(identifiers, String.valueOf(rdn.getValue()));
```
**15. Recommended remediation** - Render the subject with an OID-to-keyword map, as CertificateIdentity does.

**16. Proposed code change**
```java
String subject = certificate.getSubjectX500Principal().getName(X500Principal.RFC2253,
        Map.of("1.2.840.113549.1.9.1", "EMAILADDRESS", "0.9.2342.19200300.100.1.3", "MAIL"));
```

### SEC-7: When the consent banner is on, it blocks machine endpoints: SAML SP metadata, the OpenAPI document and /actuator/info
| Field | Value |
|---|---|
| 1. ID | SEC-7 |
| 2. Title | When the consent banner is on, it blocks machine endpoints: SAML SP metadata, the OpenAPI document and /actuator/info |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/ConsentFilter.java:35-52, 73-81`<br>`src/main/java/com/winllc/certalert/security/SecurityConfig.java:73-79, 109, 130`<br>`src/main/java/com/winllc/certalert/security/sso/SsoSignIn.java:180-183, 590` |
| 7. Class / method / plugin | `ConsentFilter.EXEMPT` / `doFilterInternal` |
| 8. Description | `EXEMPT` leaves out `/saml2/service-provider-metadata/**`, `/api/v1/openapi.yaml` and `/actuator/info`, although all three are `permitAll`. With the banner enabled:<br>- An IdP fetching SP metadata by URL gets a 302 to `/consent` instead of XML. ConsentFilter runs before LogoutFilter, so it runs ahead of `Saml2MetadataFilter`.<br>- An anonymous fetch of the OpenAPI document gets a 401.<br>- `/actuator/info` gets a redirect.<br>README.md:994-997 says machine endpoints are exempt. |
| 9. Root cause | The exemption list is incomplete. |
| 10. Conditions to reproduce | `ENS_CONSENT_BANNER` enabled and SAML configured. `curl -i https://host/saml2/service-provider-metadata/saml` → `302 Location: /consent`. |
| 11. Affected execution path | `ConsentFilter.doFilterInternal` (line 73): EXEMPT does not match and there is no session, so the `API` branch (401) or the redirect (line 81) is taken. |
| 12. User-facing / operational impact | SAML metadata exchange by URL breaks, and so do OpenAPI tooling and info probes. Availability and integration only. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ConsentBannerTest** (create, or extend an SSO test; none enables the banner today): with the banner enabled and SAML configured, an anonymous GET of the SP metadata URL → 200 with XML; an anonymous GET of `/api/v1/openapi.yaml` → 200; `/actuator/info` → 200. |
| 20. Supporting evidence | Excerpt of the current EXEMPT list below. README.md:994-997. |

**14. Existing code excerpt**
```java
// ConsentFilter.java:41, :50-52
PathPatternRequestMatcher.withDefaults().matcher("/login/saml2/sso/**"),
...
PathPatternRequestMatcher.withDefaults().matcher("/actuator/prometheus"),
PathPatternRequestMatcher.withDefaults().matcher("/livez"),
PathPatternRequestMatcher.withDefaults().matcher("/readyz")));
```
**15. Recommended remediation** - Add the three matchers to `EXEMPT`, and update the README list.

**16. Proposed code change**
```java
PathPatternRequestMatcher.withDefaults().matcher("/saml2/service-provider-metadata/**"),
PathPatternRequestMatcher.withDefaults().matcher("/actuator/info"),
PathPatternRequestMatcher.withDefaults().matcher(OpenApiController.PATH),
```

### SEC-8: The repeated-failure counter is not reset on a successful sign-in because the keys differ, which raises false ALERTs
| Field | Value |
|---|---|
| 1. ID | SEC-8 |
| 2. Title | The repeated-failure counter is not reset on a successful sign-in because the keys differ, which raises false ALERTs |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuthenticationAudit.java:76-77, 151, 167, 192-209`<br>`src/main/java/com/winllc/certalert/security/DirectoryPrincipalResolver.java:159` |
| 7. Class / method / plugin | `AuthenticationAudit.succeeded` / `failed` / `recentFailures` |
| 8. Description | Failures are counted under the name as typed, which with the default `user-search-filter` `(uid={0})` is the uid. On success, line 77 removes `authentication.getName()`, which is the principal's username: the email when the entry has one, otherwise the uid. So for anyone with an email, a successful sign-in never clears their failure history. A later single typo within the 15-minute window can cross `REPEATED_FAILURES = 5` and be recorded at ALERT severity. |
| 9. Root cause | Different identifiers are used as the key on the failure path and on the success path. |
| 10. Conditions to reproduce | User `jdoe` with email `jdoe@x`, all within 15 minutes:<br>1. Fail 4 times.<br>2. Sign in successfully.<br>3. Sign out and mistype once.<br>The fifth failure is recorded with `severity=ALERT` and `recentFailures=5`. |
| 11. Affected execution path | `succeeded()` → `failures.remove("jdoe@x")`; `failed()` → `recentFailures("jdoe")` appends to the existing deque. |
| 12. User-facing / operational impact | False-positive brute-force alerts in the audit trail and SIEM. No security weakness. |
| 13. Behaviour under increased load | Not load-dependent. The number of false alerts grows with the number of users who mistype passwords. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **AuthenticationAuditTest** (create; no test references `recentFailures` today): 4 failures as "jdoe", then a success event whose principal username is "jdoe@x", then 1 failure as "jdoe". Assert that last record is not ALERT. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// AuthenticationAudit.java:77, :151, :167
failures.remove(authentication.getName().toLowerCase(Locale.ROOT));
String attempted = attempt == null ? null : attempt.getName();
int recent = recentFailures(attempted);
// DirectoryPrincipalResolver.java:159
String username = user.getEmail() != null ? user.getEmail() : user.getUid();
```
**15. Recommended remediation** - On success, clear every name the person could have typed: the principal name, the typed username (the form's "username" parameter), and the uid.

**16. Proposed code change**
```java
Stream.of(authentication.getName(), typedUsername(), uidOf(authentication))
      .filter(Objects::nonNull).map(n -> n.toLowerCase(Locale.ROOT)).forEach(failures::remove);
// typedUsername(): RequestContextHolder current request's "username" parameter (form login)
```

### SEC-9: The concurrent-session limit (max-per-user) can be exceeded through races, and in-memory bookkeeping costs O(users) per session event
| Field | Value |
|---|---|
| 1. ID | SEC-9 |
| 2. Title | The concurrent-session limit (max-per-user) can be exceeded through races, and in-memory bookkeeping costs O(users) per session event |
| 3. Category | Concurrency / Performance |
| 4. Severity | Low |
| 5. Confidence | Potential (timing-dependent; not reproduced) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/SessionPolicy.java:352-364, 378-415, 475-486` |
| 7. Class / method / plugin | `SessionPolicy.signedIn` / `signedInStored` / `forget` |
| 8. Description | Three issues:<br>- **In-memory store:** `signedIn` calls `byUser.computeIfAbsent(user, …)` and only afterwards synchronizes on the returned list. Meanwhile `forget()` may run `byUser.entrySet().removeIf(empty)` on another thread and remove that still-empty list from the map. The session is then added to an orphaned list and never counted, so the limit is bypassed for it.<br>- **JDBC store:** the current session is not written until the request ends (line 396). Simultaneous sign-ins on two replicas, or in two tabs, each see N-1 others, and neither pushes the other out.<br>- **Cost:** `forget()` walks every user's list on every session destroy or id change. |
| 9. Root cause | Check-then-act across a ConcurrentHashMap and a separately locked list, and limit enforcement that is not atomic across replicas. |
| 10. Conditions to reproduce | `ENS_SESSION_MAX_PER_USER > 0`. In memory: a user signs in at the same moment another of their sessions is destroyed. JDBC: near-simultaneous sign-ins on two replicas. |
| 11. Affected execution path | `SessionPolicyFilter` → `SessionPolicy.check` → `signedIn` or `signedInStored`; in parallel the session-destroyed listener calls `forget`. |
| 12. User-facing / operational impact | The ENS concurrent-session limit is occasionally not enforced. CPU cost grows with user count on busy single-replica installs. |
| 13. Behaviour under increased load | `forget()` is O(number of users) per session destroy or id change, so CPU grows with users × session churn. The race probability grows with concurrent sign-ins and session expiries. |
| 17. Estimated effort | M |
| 18. Regression risk | Low |
| 19. Validation / regression test | **SessionPolicyTest** (create, or extend): a concurrent stress test that interleaves `signedIn` and `forget` for one user with max=1 and asserts the held count never exceeds 1. **SessionPolicyJdbcTest** (create): two `SessionPolicy` instances sharing one JDBC repository, near-simultaneous sign-ins with max=1, assert at most one session survives. |
| 20. Supporting evidence | Excerpts below. Timing-dependent; the reviewer did not reproduce it. |

**14. Existing code excerpt**
```java
// SessionPolicy.java:353-356
List<Held> held = byUser.computeIfAbsent(user, key -> new ArrayList<>());
List<Held> ended = new ArrayList<>();
synchronized (held) {
    held.add(new Held(session.getId(), now));
// :481-483
byUser.entrySet().removeIf(entry -> {
    synchronized (entry.getValue()) {
        return entry.getValue().isEmpty();
// :396
// This session is not written until the request ends, so it is not among these.
```
**15. Recommended remediation** - Do the add-and-trim atomically inside `byUser.compute(…)`, and remove with `computeIfPresent` returning null when empty. Keep a `sessionId -> user` index so `forget` is O(1). For JDBC, re-check after the session is saved (a post-commit recount that pushes out the oldest), or accept the gap and document it.

**16. Proposed code change**
```java
byUser.compute(user, (k, list) -> {
    List<Held> l = list == null ? new ArrayList<>() : list;
    l.add(new Held(session.getId(), now));
    trimToLimit(l, ended);
    return l;
});
sessionOwner.put(session.getId(), user);
// forget(sessionId)
String owner = sessionOwner.remove(sessionId);
if (owner != null) byUser.computeIfPresent(owner, (k, l) -> { l.removeIf(h -> h.id().equals(sessionId)); return l.isEmpty() ? null : l; });
```

---

## Notifications & templates

### NOTIFY-2: On a replica that did not make the edit, the template editor shows the old text under the new version number, and saving from it silently overwrites the newer edit
| Field | Value |
|---|---|
| 1. ID | NOTIFY-2 |
| 2. Title | On a replica that did not make the edit, the template editor shows the old text under the new version number, and saving from it silently overwrites the newer edit |
| 3. Category | Concurrency (multi-replica) / Bug |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/mailtemplate/EmailTemplateSources.java:85-91` (current), `134-155` (refresh)<br>`src/main/java/com/winllc/certalert/mailtemplate/EmailTemplateService.java:449-470` (view), `384-389` (draft), `432` (the only refresh, local to the saving replica)<br>`src/main/java/com/winllc/certalert/service/NotificationMailer.java:166-171` (the other refresh, at round-up start)<br>`src/main/java/com/winllc/certalert/mailtemplate/web/EmailTemplateAdminController.java:52` (SaveRequest has no base version) |
| 7. Class / method / plugin | `EmailTemplateSources.current` / `refresh`; `EmailTemplateService.view` / `draft` / `save` / `write`; `EmailTemplateAdminController.SaveRequest` |
| 8. Description | Template text comes from a per-replica snapshot. `view()` takes the version number and `updatedBy` from the database, but the content from that snapshot. After admin A saves version N+1 on replica 1, replica 2 still serves version N's text labelled "version N+1 by A". Saving from that editor stores version N+2 with version N's text, so A's change is reverted without any warning. When a half is omitted from the save request ("null keeps what it says now"), the stale snapshot fills it in. Previews and test emails on replica 2 also use the stale templates. |
| 9. Root cause | The snapshot is refreshed only on a local write or at the start of a round-up. The round-up runs on a single replica (ShedLock), so other replicas can stay stale indefinitely. There is no optimistic-concurrency check on save. |
| 10. Conditions to reproduce | Two replicas. Spring Session JDBC means requests are not sticky, so a single admin can alternate between them. Save on replica 1, then GET on replica 2: new version number, old text. PUT from replica 2: the edit is lost. |
| 11. Affected execution path | `GET /api/v1/admin/email-templates/{id}` → `get()` → `view()` → `sources.current()` (stale snapshot). Then PUT → `save()` → `write()` stores the stale content. |
| 12. User-facing / operational impact | Lost edits. The page misreports what is live, and an admin "fixing" a template on one replica can revert another admin's change. README.md:2794-2796 says an edit "reaches the others without a restart", but that happens only through a round-up on each replica. |
| 13. Behaviour under increased load | Not load-dependent. Exposure grows with replica count and with how many admins edit templates. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **EmailTemplateAdminTest** (extend): two `EmailTemplateSources` over one repository, standing in for two replicas. Save through A; assert `get()` through B returns the new text. Assert a save with a stale `baseVersion` returns 409. |
| 20. Supporting evidence | EmailTemplateService.java:450 reads the version from the database; :458 reads the content from the snapshot; :385 fills an omitted half from the snapshot. EmailTemplateAdminTest calls `refresh` explicitly, which hides the issue. Register root cause 4 (read-modify-write without a version). |

**14. Existing code excerpt**
```java
// EmailTemplateService.java:450, :458, :385
versions.findFirstByTemplateOrderByVersionDesc(template.id())
PartView.of(sources.current(template, Part.HTML))
String htmlBody = html != null ? html : sources.current(template, Part.HTML).content();
```
**15. Recommended remediation** - Call `sources.refresh()` at the start of `list`, `get`, `preview`, `sendTest`, `save` and `revert`; it costs one small query plus at most 5 file reads. Add optimistic concurrency: `SaveRequest(…, Integer baseVersion)`, and in `write()` answer 409 when the newest version is not `baseVersion`.

**16. Proposed code change**
```java
public record SaveRequest(String html, String text, String note, Integer baseVersion) {}

// EmailTemplateService.write, inside transactions.execute
int newest = versions.findFirstByTemplateOrderByVersionDesc(template.id()).map(EmailTemplateVersion::getVersion).orElse(0);
if (baseVersion != null && newest != baseVersion) {
    throw new ResponseStatusException(HttpStatus.CONFLICT,
            "Version " + newest + " was saved since you opened version " + baseVersion + "; reload it");
}
// EmailTemplateService.get/list/preview/sendTest/save/revert
sources.refresh();
```

### GEN-3: Startup ordering: the demo round-up runs before the allowed base DN list is seeded
| Field | Value |
|---|---|
| 1. ID | GEN-3 |
| 2. Title | Startup ordering: AllowedBaseDnStartup seeds on ApplicationReadyEvent, after ApplicationRunners, so DemoDirectoryLoader's round-up sees "No allowed base DNs are set" |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | Confirmed (demo profile); Potential for other early dispatchers (the changelog connector's SmartLifecycle starts during context refresh) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/AllowedBaseDnStartup.java:32-33`<br>`src/main/java/com/winllc/certalert/demo/DemoDirectoryLoader.java:46, 72-75` |
| 7. Class / method / plugin | `AllowedBaseDnStartup.atStartup` (`@EventListener(ApplicationReadyEvent.class)`); `DemoDirectoryLoader.run` (`ApplicationRunner`) |
| 8. Description | Spring Boot runs ApplicationRunners before it publishes ApplicationReadyEvent. DemoDirectoryLoader (an ApplicationRunner) does the first sweep and the round-up. AllowedBaseDnStartup seeds the allowed base DN list only on ApplicationReadyEvent. So the demo's first round-up finds an empty list, logs "No allowed base DNs are set", and notifies nobody. The list is seeded tens of milliseconds later. |
| 9. Root cause | The seeding is attached to a later lifecycle event than the first consumer. |
| 10. Conditions to reproduce | Start with the demo profile on an empty database. |
| 11. Affected execution path | SpringApplication.run → `callRunners` → `DemoDirectoryLoader.run` → `load` → sweep → round-up → AllowedBaseDnService empty → warning. Then ApplicationReadyEvent → `AllowedBaseDnStartup.atStartup` → `allowed.seed(…)`. |
| 12. User-facing / operational impact | The demo's first round-up notifies nobody. Any other component that dispatches before ApplicationReadyEvent (Potential: the changelog connector) would see the same empty list. |
| 13. Behaviour under increased load | Not load-dependent; a startup race. A longer first sweep does not close the gap, because the runner finishes before the ready event regardless. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **DemoModeTest** (extend), with Spring Boot's `OutputCaptureExtension`: start the demo context and assert the captured output does not contain "No allowed base DNs are set", and that `AllowedBaseDnService.isEmpty()` was false when the first round-up ran (for example, a spy on the round-up recording the list size). |
| 20. Supporting evidence | **Lead verification** (harness log, demo profile): 12:26:51.594 round-up logged "No allowed base DNs are set"; 12:26:51.657 "Started the allowed base DN list". DemoDirectoryLoader is an ApplicationRunner; AllowedBaseDnStartup listens for ApplicationReadyEvent (RUNTIME.md "RACE (confirmed)"). |

**14. Existing code excerpt**
```java
// AllowedBaseDnStartup.java:32-35
@EventListener(ApplicationReadyEvent.class)
public void atStartup() {
    try {
        allowed.seed(properties.getAllowedBaseDns());
// DemoDirectoryLoader.java:46, :72-75
public class DemoDirectoryLoader implements ApplicationRunner {
@Override
public void run(ApplicationArguments args) {
    load();
}
```
**15. Recommended remediation** - Seed the list before any runner: in an ApplicationRunner ordered `HIGHEST_PRECEDENCE`, or on ApplicationStartedEvent (published before the runners).

**16. Proposed code change**
```java
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AllowedBaseDnStartup implements ApplicationRunner {
    @Override
    public void run(ApplicationArguments args) {
        atStartup();   // same body as today
    }
}
```

### NOTIFY-4: A template change is committed before, and separately from, its audit record
| Field | Value |
|---|---|
| 1. ID | NOTIFY-4 |
| 2. Title | A template change is committed before, and separately from, its audit record |
| 3. Category | Reliability (audit integrity) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/mailtemplate/EmailTemplateService.java:195-200, 222-227, 242-248` (`auditLog.record` after `write()`), `424-433` (`write()` commits in its own TransactionTemplate) |
| 7. Class / method / plugin | `EmailTemplateService.save` / `revert` / `reset` / `write`; `AuditLog.record` |
| 8. Description | `AuditLog.record` joins the caller's transaction, but there is none here. So the version is already committed and the snapshot refreshed before the audit row is written. If the audit write fails, the change is live and unaudited, and the client receives a 500. Elsewhere the code follows "a change that cannot be audited is not made" (AllowedBaseDnService:96-100, NotificationSettingsService:86-90). |
| 9. Root cause | The version write and the audit write are in separate transactions, in the wrong order. |
| 10. Conditions to reproduce | Save, revert or reset a template while the audit write fails (database hiccup, chain-head lock timeout). |
| 11. Affected execution path | `save` → `write()` → `transactions.execute(…)` commits → `sources.refresh()` → `auditLog.record(…)` throws → 500. |
| 12. User-facing / operational impact | A live template change with no audit record, while the admin is told the save failed. |
| 13. Behaviour under increased load | The chance of an audit-write failure grows with contention on the audit chain-head lock, so this is more likely under heavy audited write load. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **EmailTemplateAdminTest** (extend): make `AuditLog.record` throw; save a template; assert no new `email_template_version` row and that the snapshot still serves the previous text. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// EmailTemplateService.java:195-199
int number = write(template, Action.EDITED, draft, null, note, actor);
auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "email-template.changed")
        .target("email-template", template.id(), template.label())
        .detail("version", number)
        .detail("characters", length(draft)));
// :424-433
Integer number = transactions.execute(status -> {
    ...
    versions.save(new EmailTemplateVersion(template, next, action, html, text,
            revertedFrom, trimmedNote, actor, Instant.now(clock)));
    return next;
});
sources.refresh();
```
**15. Recommended remediation** - Write the version and the audit record in the same `transactions.execute(…)`, then call `sources.refresh()` after the commit.

**16. Proposed code change**
```java
Integer number = transactions.execute(status -> {
    int next = ...;
    versions.save(new EmailTemplateVersion(template, next, action, html, text, revertedFrom, trimmedNote, actor, Instant.now(clock)));
    auditLog.record(auditFor(action, template, next, revertedFrom, draft));   // joins this transaction: fails it if not written
    return next;
});
sources.refresh();
```

### NOTIFY-5: The template cache can keep serving the old template after an edit
| Field | Value |
|---|---|
| 1. ID | NOTIFY-5 |
| 2. Title | The template cache can keep serving the old template after an edit |
| 3. Category | Concurrency |
| 4. Severity | Low |
| 5. Confidence | Potential (the race is real; the window is narrow) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/mailtemplate/EmailRenderer.java:238-249` |
| 7. Class / method / plugin | `EmailRenderer` template resolver `resolveTemplate`; `Generation` cache validity |
| 8. Description | `resolveTemplate` reads the content (line 238) and the generation (line 249) separately, and runs the sandbox check on the content in between. If `refresh()` changes the generation in that window, the old text is cached under the new generation. The engine then keeps rendering the old text until the next change. Because the snapshot already matches, later `refresh()` calls do not bump the generation. |
| 9. Root cause | The generation is read after the content instead of before it. |
| 10. Conditions to reproduce | A template edit (`refresh()`) lands while another thread is resolving the same template. |
| 11. Affected execution path | `EmailRenderer` → resolver → `content.apply(named)` (old) → `SandboxPolicy.problems` → `generation.getAsLong()` (new) → cached as new. |
| 12. User-facing / operational impact | Emails and previews keep using the old template after an edit, until the next edit. |
| 13. Behaviour under increased load | More concurrent rendering (round-up, previews) at the moment of an edit makes the race more likely. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **EmailRendererTest** (create, or extend EmailSandboxTest): a `content` function that triggers `refresh()` mid-resolve. Assert the next render shows the new text. |
| 20. Supporting evidence | Excerpt below (lines 238 and 247-249). |

**14. Existing code excerpt**
```java
// EmailRenderer.java:238, :242, :247-249
String text = content.apply(named);
List<String> problems = SandboxPolicy.problems(named.template(), text, named.part());
ICacheEntryValidity validity = generation == null
        ? NonCacheableCacheEntryValidity.INSTANCE
        : new Generation(generation, generation.getAsLong());
```
**15. Recommended remediation** - Read the generation before `content.apply(named)`. The worst case then becomes an unnecessary reload rather than a stale entry.

**16. Proposed code change**
```java
long loaded = generation == null ? 0 : generation.getAsLong();   // before the content
String text = content.apply(named);
...
ICacheEntryValidity validity = generation == null
        ? NonCacheableCacheEntryValidity.INSTANCE
        : new Generation(generation, loaded);
```

### NOTIFY-6: Previewing against a real directory entry shows certificates the round-up would never send
| Field | Value |
|---|---|
| 1. ID | NOTIFY-6 |
| 2. Title | Previewing against a real directory entry shows certificates the round-up would never send |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/DigestPreviews.java:138-149`<br>Real selection: `src/main/java/com/winllc/certalert/service/NotificationService.java:488-545` |
| 7. Class / method / plugin | `DigestPreviews` (preview for an entry); `NotificationService` round-up selection (`findExpiringPage` / `findLapsedPage`) |
| 8. Description | `due` takes every certificate the entry holds up to the horizon. That includes renewed ones, ones that expired years ago, and a server's non-standing certificates. The Javadoc says it is "built the way the round-up builds it". The real round-up applies `REPLACED`, the look-back and `stillDependedOn`. |
| 9. Root cause | The preview reimplements selection without the round-up's filters. |
| 10. Conditions to reproduce | Preview a template against an entry that holds a renewed certificate and one that expired 200 days ago. |
| 11. Affected execution path | Template preview with a real entry → `DigestPreviews` → `due` filter (horizon only) → rendered rows. |
| 12. User-facing / operational impact | Headline counts and rows differ from what is actually sent. The "nothing of theirs is due" note never appears for an entry that still publishes old expired certificates. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **DigestPreviewsTest** (create): an entry with a renewed certificate and one that expired 200 days ago. Assert the preview's entries match a dry run's for the same entry. |
| 20. Supporting evidence | Excerpt below. |

**14. Existing code excerpt**
```java
// DigestPreviews.java:142-143
Instant horizon = now.plus(Duration.ofDays(leadDays));
List<CachedCertificate> due = sorted.stream().filter(c -> !c.getNotAfter().isAfter(horizon)).toList();
```
**15. Recommended remediation** - Apply the same filters as the round-up: `Renewals.replaced`, `standingCertificates()` for servers, `expired-look-back` and `include-expired`. Ideally use one helper shared with NotificationService.

**16. Proposed code change**
```java
List<CachedCertificate> due = DigestSelection.dueFor(owner, held, now, horizon, digestSettings);   // shared with NotificationService
// DigestSelection.dueFor: drops Renewals.replaced(...), keeps standingCertificates() for servers,
// applies includeExpired and the expired-look-back floor, then the horizon
```

### NOTIFY-7: `trim()` removes read notifications inside `repeat-after`, and removes unchanged round-ups
| Field | Value |
|---|---|
| 1. ID | NOTIFY-7 |
| 2. Title | `trim()` removes read notifications inside `repeat-after`, and removes unchanged round-ups |
| 3. Category | Bug |
| 4. Severity | Low (retention is opt-in) |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/NotificationService.java:979-995`<br>`src/main/java/com/winllc/certalert/repository/NotificationRepository.java:128-130` |
| 7. Class / method / plugin | `NotificationService.trim`; `NotificationRepository.deleteReadBefore` |
| 8. Description | `deleteReadBefore(now.minus(retention.getAfter()))` ignores both `repeatAfter` and the notification kind. With `after` shorter than `repeat-after` (7d), the dedup record is deleted and the next sweep notifies again. A read round-up that has stayed unchanged for longer than `after` (90d) is deleted and recreated as unread, which breaks the README's "read stays read". That happens with a long lead window or unlimited look-back. |
| 9. Root cause | The read-notification cutoff does not take `repeat-after` or the round-up kind into account. (The unread-address cutoff in the same method already does.) |
| 10. Conditions to reproduce | Retention enabled with `after` below 7d; or a read EXPIRY_DIGEST notification older than `after` whose round-up content has not changed. |
| 11. Affected execution path | Scheduled `trim()` → `deleteReadBefore(cutoff)` → dedup or round-up rows removed → next sweep or round-up recreates them as unread. |
| 12. User-facing / operational impact | Duplicate notifications, and round-ups that reappear as unread. |
| 13. Behaviour under increased load | Not load-dependent; configuration-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **NotificationRetentionTest** (extend): a read round-up 100 days old and a read CERTIFICATE_STATUS notification inside `repeat-after`. Run `trim()` and assert both survive. |
| 20. Supporting evidence | Excerpts below. In the same method, the unread cutoff uses `max(after, repeatAfter)` but the read cutoff does not. |

**14. Existing code excerpt**
```java
// NotificationService.java:985-988
int read = notifications.deleteReadBefore(now.minus(retention.getAfter()));
Duration unreadable = retention.getAfter().compareTo(properties.getRepeatAfter()) >= 0
        ? retention.getAfter()
        : properties.getRepeatAfter();
// NotificationRepository.java:128-130
@Modifying
@Query("delete from Notification n where n.createdAt < :cutoff and n.readAt is not null")
int deleteReadBefore(@Param("cutoff") Instant cutoff);
```
**15. Recommended remediation** - Use `max(after, repeatAfter)` as the read cutoff too, and add `n.kind <> EXPIRY_DIGEST` to the delete; the round-up already removes its own stale rows.

**16. Proposed code change**
```java
// NotificationService.trim
int read = notifications.deleteReadBefore(now.minus(unreadable), NotificationKind.EXPIRY_DIGEST);
// NotificationRepository
@Modifying
@Query("delete from Notification n where n.createdAt < :cutoff and n.readAt is not null and n.kind <> :keep")
int deleteReadBefore(@Param("cutoff") Instant cutoff, @Param("keep") NotificationKind keep);
```

### NOTIFY-8: The round-up reports deferred messages as emailed
| Field | Value |
|---|---|
| 1. ID | NOTIFY-8 |
| 2. Title | The round-up reports deferred messages as emailed |
| 3. Category | Bug (reporting) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/NotificationService.java:271-272` |
| 7. Class / method / plugin | `NotificationService` round-up result (`DigestResult`); `MailOutbox.deliver` / `Delivery.deferred()` |
| 8. Description | When another replica holds the `mail-outbox` lock, nothing has been sent yet. Even so, `emailsSent` and the log say N were emailed, and the note is empty. The MailOutbox Javadoc says the background "says so", but the result never does. |
| 9. Root cause | A deferred delivery is counted as sent. |
| 10. Conditions to reproduce | Two replicas; run the round-up on one while the other holds the `mail-outbox` lock. |
| 11. Affected execution path | Round-up → `outbox.deliver(prepared.queued())` → `delivery.deferred()` true → `emailed = prepared.queued().size()` → DigestResult / log. |
| 12. User-facing / operational impact | Operators are told emails went out when they are only queued. If the other replica fails to send, the report was wrong. |
| 13. Behaviour under increased load | More likely with more replicas and a busier outbox, because the lock is held more often. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **NotificationTest** (extend): stub `MailOutbox.deliver` to return a deferred Delivery for 3 queued messages. Assert the DigestResult reports 3 queued (deferred) and `emailsSent` 0, and that the note says another replica is sending. |
| 20. Supporting evidence | Excerpt below. The reviewer lists "no test that a deferred delivery is reported as queued" as a coverage gap. |

**14. Existing code excerpt**
```java
// NotificationService.java:271-272
MailOutbox.Delivery delivery = outbox.deliver(prepared.queued());
emailed = delivery.deferred() ? prepared.queued().size() : delivery.sent();
```
**15. Recommended remediation** - Report deferred messages as queued: add `deferred` to `DigestResult`, and word the note "N queued; another replica is sending".

**16. Proposed code change**
```java
MailOutbox.Delivery delivery = outbox.deliver(prepared.queued());
emailed = delivery.deferred() ? 0 : delivery.sent();
deferred = delivery.deferred() ? prepared.queued().size() : 0;
if (deferred > 0) note = deferred + " queued; another replica is sending";
```

### NOTIFY-9: Rehearsals increment the truncation metric meant for real runs
| Field | Value |
|---|---|
| 1. ID | NOTIFY-9 |
| 2. Title | Rehearsals increment the truncation metric meant for real runs |
| 3. Category | Bug (observability) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/NotificationService.java:495` (called for dry runs too), `812-816` (`counting.digestTruncated()`) |
| 7. Class / method / plugin | `NotificationService.warnIfCutShort`; `EnsMetrics.digestTruncated` |
| 8. Description | Background dry runs from the page, or a deployment with `email.dry-run: true`, inflate `ens_certalert_digest_truncated_total`. The README says rehearsals record no metric, and that this metric exists to be alerted on. |
| 9. Root cause | `warnIfCutShort` does not know whether the run is a rehearsal. |
| 10. Conditions to reproduce | Run a dry-run round-up (page button or `email.dry-run: true`) when more certificates are due than the read limit. |
| 11. Affected execution path | Dry run → selection → `warnIfCutShort(upcoming, lapsed, …)` → `counting.digestTruncated()`. |
| 12. User-facing / operational impact | False truncation alerts on dashboards and alerting rules. |
| 13. Behaviour under increased load | The counter rises with every rehearsal on a large estate where reads are truncated. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **NotificationDigestScaleTest** (extend): with more due certificates than the read limit, run a dry run and assert `ens_certalert_digest_truncated_total` is unchanged. Then run a real round-up and assert it increments by 1. |
| 20. Supporting evidence | Excerpts below. The reviewer lists "no test that rehearsals leave digestTruncated alone" as a coverage gap. |

**14. Existing code excerpt**
```java
// NotificationService.java:495
warnIfCutShort(upcoming, lapsed, limit, leadDays, digestSettings.getExpiredLookBack());
// :813-816
EnsMetrics counting = metrics.getIfAvailable();
if (counting != null && (upcoming.truncated() || lapsed.truncated())) {
    counting.digestTruncated();
}
```
**15. Recommended remediation** - Pass `dryRun` in, and skip the counter for rehearsals (keep the log warning).

**16. Proposed code change**
```java
warnIfCutShort(upcoming, lapsed, limit, leadDays, digestSettings.getExpiredLookBack(), dryRun);

private void warnIfCutShort(Scan upcoming, Scan lapsed, int limit, int leadDays, Duration lookBack, boolean dryRun) {
    EnsMetrics counting = metrics.getIfAvailable();
    if (!dryRun && counting != null && (upcoming.truncated() || lapsed.truncated())) {
        counting.digestTruncated();
    }
    ...
}
```

---

## PQC

### PQX-3: The classifier calls a certificate "quantum-safe" without checking that the policy accepts its signature
| Field | Value |
|---|---|
| 1. ID | PQX-3 |
| 2. Title | The classifier calls a certificate "quantum-safe" without checking that the policy accepts its signature |
| 3. Category | Bug (compliance correctness) |
| 4. Severity | Medium |
| 5. Confidence | Confirmed (reproduced) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/pqc/PqcClassifier.java:102-117` |
| 7. Class / method / plugin | `PqcClassifier.classify` |
| 8. Description | README.md:3066 defines Quantum-safe as "ML-DSA, SLH-DSA or ML-KEM, signed post-quantum, in a parameter set the policy accepts". But the signature-approval check applies only when the signature is pure PQ and the key is not a key-establishment key. Under `cnsa-2.0-web` (which approves only ML-DSA-87 and ML-KEM-1024), each of these is classed `QUANTUM_SAFE`:<br>(a) an ML-KEM-1024 key signed with ML-DSA-44, ML-DSA-65 or SLH-DSA-SHA2-128s;<br>(b) an ML-DSA-87 key under a composite signature whose PQ half is unapproved, such as ML-DSA-44 + RSA-2048-PSS (1.3.6.1.5.5.7.6.37);<br>(c) an ML-DSA-87 key under an unrecognised signature OID.<br>The same framework rates an ML-DSA-87 key signed with ML-DSA-65 as HYBRID, so the outcomes are inconsistent. |
| 9. Root cause | The condition `signature.kind() == AlgorithmIds.Kind.PQ && … && !key.keyEstablishment()` misses `Kind.COMPOSITE` signatures (their `pqName` half is never checked) and `Kind.UNKNOWN` signatures (which fall through to the quantum-safe branch), and it exempts KEM keys entirely. |
| 10. Conditions to reproduce | Classify the certificates above under `cnsa-2.0-web`. |
| 11. Affected execution path | Sweep, backfill or reclassify walk → `PqcClassificationService.classify` → `PqcClassifier.classify` → `CachedCertificate.classifyPostQuantum` → every PQC report, export, snapshot and CNSA milestone count. |
| 12. User-facing / operational impact | Compliance reports overstate readiness. Certificates that do not meet CNSA 2.0 never appear in the "need migration" lists or the milestone counts. |
| 13. Behaviour under increased load | Not load-dependent. The number of misclassified certificates grows with PQ adoption in the estate. |
| 17. Estimated effort | S |
| 18. Regression risk | Medium (counts on existing deployments shift; add a standards `revision` bump so the walk reclassifies) |
| 19. Validation / regression test | **PqcClassifierTest** (extend; the only KEM case today, at :142, is the approved one): parameterised cases under cnsa-2.0-web. Assert each is not QUANTUM_SAFE:<br>- ML-KEM-1024 key + ML-DSA-44 signature<br>- ML-KEM-1024 key + SLH-DSA-SHA2-128s signature<br>- ML-DSA-87 key + composite ML-DSA-44+RSA2048 signature<br>- ML-DSA-87 key + unknown signature 1.2.3.4 |
| 20. Supporting evidence | Reviewer harness `PQX/harness/…/ClassifyCheck.java` (reviewer harness, not committed) (real PqcClassifier, PqcStandards, PqcPolicy and AlgorithmIds with BC 1.86, SnakeYAML 2.6 and the bundled standards.yml). Output:<br>`ML-KEM-1024 key, ML-DSA-44 sig -> QUANTUM_SAFE`<br>`ML-KEM-1024 key, SLH-DSA-SHA2-128s sig -> QUANTUM_SAFE`<br>`ML-DSA-87 key, ML-DSA-65 sig -> HYBRID`<br>`ML-DSA-87 key, composite ML-DSA-44+RSA2048 sig -> QUANTUM_SAFE`<br>`ML-DSA-87 key, unknown sig 1.2.3.4 -> QUANTUM_SAFE` |

**14. Existing code excerpt**
```java
// PqcClassifier.java:102-114
} else if (!framework.approves(key.pqName())
        || (signature.kind() == AlgorithmIds.Kind.PQ && signature.pqName() != null
                && !framework.approves(signature.pqName()) && !key.keyEstablishment())) {
    category = PqcStandards.Applies.PQ_UNAPPROVED;
...
} else {
    String signed = signature.kind() == AlgorithmIds.Kind.UNKNOWN
            ? "; its signature (%s) is not one this recognises".formatted(signature.label())
...
            PqcReadiness.QUANTUM_SAFE, key.label(), signatureLabel,
```
**15. Recommended remediation** - Check the signature's PQ component for both PQ and COMPOSITE signatures, using `signature.pqName()`, whatever the key type. Treat an UNKNOWN signature as UNKNOWN or HYBRID, never QUANTUM_SAFE. If the KEM exemption is deliberate, document it in the README table and the classifier Javadoc. Bump the standards `revision` so existing certificates are reclassified (the policy key alone does not change).

**16. Proposed code change**
```java
boolean signaturePq = signature.kind() == AlgorithmIds.Kind.PQ || signature.kind() == AlgorithmIds.Kind.COMPOSITE;
boolean signatureUnapproved = signaturePq && signature.pqName() != null && !framework.approves(signature.pqName());
if (signature.kind() == AlgorithmIds.Kind.UNKNOWN) {
    readiness = PqcReadiness.UNKNOWN;                       // never QUANTUM_SAFE on an unrecognised signature
} else if (!framework.approves(key.pqName()) || signatureUnapproved) {
    category = PqcStandards.Applies.PQ_UNAPPROVED;
    ...
}
```

### PQX-9: The endpoint-test outcome counts silently stop at 1000 servers
| Field | Value |
|---|---|
| 1. ID | PQX-9 |
| 2. Title | The endpoint-test outcome counts silently stop at 1000 servers |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/pqc/PqcReportService.java:557-559` |
| 7. Class / method / plugin | `PqcReportService` TLS-readiness summary (`byOutcome`); `PqcEndpointTestRepository.findLatestPerServer` |
| 8. Description | The post-quantum report's `byOutcome` totals come from at most 1000 "latest per server" tests. A fleet with more tested servers gets undercounted totals, with no truncation note. The PDF and the page present them as fleet totals. |
| 9. Root cause | The aggregate counts entities from a capped page instead of using a grouped COUNT. |
| 10. Conditions to reproduce | More than 1000 servers with endpoint tests. |
| 11. Affected execution path | PQC page / PDF report → `PqcReportService` → `tests.findLatestPerServer(PageRequest.of(0, 1000))` → `byOutcome.merge`. |
| 12. User-facing / operational impact | The TLS readiness summary is understated or misleading. |
| 13. Behaviour under increased load | The undercount grows linearly with the number of tested servers above 1000. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **PqcEndpointTestRepositoryTest** (create) or **PqcModuleTest** (extend): seed more than 1000 servers with tests (or lower the constant in the test). Assert the report's outcome counts equal a grouped SQL count. |
| 20. Supporting evidence | Excerpt below. |

**14. Existing code excerpt**
```java
// PqcReportService.java:557-558
List<PqcEndpointTest> latest = tests.findLatestPerServer(PageRequest.of(0, 1000));
latest.forEach(test -> byOutcome.merge(test.getOutcome().name(), 1L, Long::sum));
```
**15. Recommended remediation** - Use a repository `select outcome, count(*)` over the latest test per server. Keep the 20-row page only for the "recent" list.

**16. Proposed code change**
```java
// PqcEndpointTestRepository
@Query("""
    select t.outcome as outcome, count(t) as total from PqcEndpointTest t
    where t.testedAt = (select max(u.testedAt) from PqcEndpointTest u where u.server = t.server)
    group by t.outcome""")
List<OutcomeCount> countLatestPerServerByOutcome();
// PqcReportService
tests.countLatestPerServerByOutcome().forEach(c -> byOutcome.put(c.getOutcome().name(), c.getTotal()));
```

### PQX-10: A policy change during a running walk is refused, and the running walk keeps writing the old policy
| Field | Value |
|---|---|
| 1. ID | PQX-10 |
| 2. Title | A policy change during a running walk is refused, and the running walk keeps writing the old policy |
| 3. Category | Concurrency |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/pqc/PqcClassificationService.java:98-120`<br>`src/main/java/com/winllc/certalert/pqc/web/PqcAdminController.java:76-77`<br>`src/main/java/com/winllc/certalert/pqc/PqcBackfill.java:66` |
| 7. Class / method / plugin | `PqcClassificationService.reclassifyStale` / `reclassify`; `PqcAdminController` policy update |
| 8. Description | `reclassifyStale()` captures `policy` and `key` once and then walks the whole cache. Between pages it does not check whether the policy changed or whether the lock is still held (no `JobLocks.ensureHeld()`). If an administrator changes the framework or dates mid-walk, `reclassify()` submits `step.exclusive(LOCK, …)`, which throws AlreadyRunningException. The admin's change is saved, but the reclassification for it is refused. The walk in flight keeps stamping rows with the old key, and the next hourly refresh has to redo them all. If the ShedLock lease ever lapsed during a very long walk, a second replica could walk concurrently; the lock is renewed, so that part is theoretical. |
| 9. Root cause | The walk holds a policy snapshot for its whole duration and has no early exit. |
| 10. Conditions to reproduce | A large cache (100k or more) and a policy change during the startup backfill or a refresh walk. |
| 11. Affected execution path | Backfill/refresh → `reclassifyStale` (policy captured) → loop `pages.classifyPage(policy, today, key, …)`; concurrently admin PUT → `reclassify` → AlreadyRunningException. |
| 12. User-facing / operational impact | Reports show the old policy's classification for up to an hour after a change, and the change's job run shows "already running". |
| 13. Behaviour under increased load | The window equals the walk duration, which grows linearly with the size of the certificate cache. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **PqcClassificationServiceTest** (create): a walk with a stubbed policy service whose key changes after page 1. Assert the walk restarts from cursor 0 with the new key and no row ends stamped with the old key. |
| 20. Supporting evidence | Excerpt below. |

**14. Existing code excerpt**
```java
// PqcClassificationService.java:98-107
public Run reclassifyStale() {
    PqcPolicy policy = policies.current();
    LocalDate today = policies.today();
    String key = policy.key(today);
    ...
    while (true) {
        PqcClassificationPages.Page page = pages.classifyPage(policy, today, key, cursor, size, Instant.now(clock));
```
**15. Recommended remediation** - Before each page, re-read `policies.current().key(today)`. If it changed, restart from cursor 0 with the new policy. Call `locks.ensureHeld(LOCK)` each page. Alternatively, have the admin action set a "rerun requested" flag that the running walk honours.

**16. Proposed code change**
```java
while (true) {
    locks.ensureHeld(PqcBackfill.LOCK);
    PqcPolicy now = policies.current();
    String currentKey = now.key(today);
    if (!currentKey.equals(key)) {          // policy changed under the walk: start again with it
        policy = now; key = currentKey; cursor = 0;
    }
    PqcClassificationPages.Page page = pages.classifyPage(policy, today, key, cursor, size, Instant.now(clock));
    ...
}
```

---

## Outbound integrations

### OUT-3: A changed or missing webhook secret key locks administrators out of all webhook management; the README remedy cannot work
| Field | Value |
|---|---|
| 1. ID | OUT-3 |
| 2. Title | A changed or missing webhook secret key locks administrators out of all webhook management; the README remedy cannot work |
| 3. Category | Correctness / Availability (admin) |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/webhook/WebhookSecrets.java:129-146` (`open` throws IllegalStateException at :134 and :143)<br>`src/main/java/com/winllc/certalert/webhook/Webhooks.java:79, 104-112, 116-122, 132-134`<br>`src/main/java/com/winllc/certalert/webhook/WebhookAdminController.java:93, 112, 120, 129`<br>`README.md:3511` |
| 7. Class / method / plugin | `WebhookSecrets.open` / `revealUrl`; `Webhooks.update` / `delete` / `url` / `rotateSecret`; `WebhookAdminController` list / update / delete / rotate |
| 8. Description | - `list()` calls `webhooks.url(endpoint)` (`secrets.revealUrl`) for every row (:93). One undecryptable row makes GET /webhooks fail for everyone; GlobalExceptionHandler has no mapping for IllegalStateException, so it falls to the generic handler.<br>- `update` decrypts the old URL unconditionally first (`String before = secrets.revealUrl(endpoint);`, :79), so the URL cannot be re-saved.<br>- `delete` calls `revealUrl` after `endpoints.delete(endpoint)` for the audit detail (:118-122), so the transaction rolls back.<br>- `rotateSecret` commits the new secret, then the controller's `webhooks.url(…)` (:129) throws. The new secret is never shown, but the old one is already overwritten.<br>README.md:3511 says "press 'New secret' and save the URL again on each webhook afterwards". Neither step can succeed. |
| 9. Root cause | The admin paths treat decryption failure as fatal. The outbox path deliberately tolerates it (WebhookOutbox.java:117-122 warns and leaves deliveries; :310 and :334 record a failure). |
| 10. Conditions to reproduce | Create a webhook with `cert-alert.webhooks.secret-key` set. Change or remove the key and restart. Open the Webhooks page: it errors. PUT, DELETE and POST /secret all fail. |
| 11. Affected execution path | `WebhookAdminController.list` → `webhooks.url` → `WebhookSecrets.revealUrl` → `open` → IllegalStateException → 500. Same for update (`Webhooks.java:79`), delete (`:121`) and rotate (controller `:129`). |
| 12. User-facing / operational impact | Webhooks cannot be fixed or removed without restoring the old key or editing the database directly. The rotation response also loses the new secret. |
| 13. Behaviour under increased load | Not load-dependent: one undecryptable row breaks the whole list. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **WebhookAdminTest** (extend): store a webhook with key A; reopen with key B (and again with no key). List, update with a new URL, rotate and delete. Assert all succeed and the list shows the row as undecryptable. |
| 20. Supporting evidence | Code excerpts below. The undecryptable case is tested only for the outbox (WebhookDeliveryTest:398-425). |

**14. Existing code excerpt**
```java
// WebhookSecrets.java:133-135
if (key == null || !stored.startsWith(ENCRYPTED)) {
    throw new IllegalStateException("The " + what + " of webhook " + id
            + " is encrypted, and cert-alert.webhooks.secret-key is not the key it was encrypted with");
// Webhooks.java:79
String before = secrets.revealUrl(endpoint);
// Webhooks.java:117-121
endpoints.delete(endpoint);
audit.record(... .detail("url", WebhookSecrets.redact(secrets.revealUrl(endpoint))));
// WebhookAdminController.java:93
.map(endpoint -> EndpointRow.of(endpoint, admin ? webhooks.url(endpoint) : WebhookSecrets.redact(webhooks.url(endpoint))))
```
**15. Recommended remediation** - Add a `tryRevealUrl` that returns `Optional`, and use it on the admin paths:
- List: show "(undecryptable; re-enter URL)".
- Update: require a new URL when the old one cannot be opened.
- Delete: compute the redacted URL before deleting, in a try/catch.
- Rotate: return the row without the URL on failure.

**16. Proposed code change**
```java
// WebhookSecrets
public Optional<String> tryRevealUrl(WebhookEndpoint endpoint) {
    try { return Optional.of(revealUrl(endpoint)); } catch (IllegalStateException e) { return Optional.empty(); }
}
// WebhookAdminController.list
.map(e -> EndpointRow.of(e, webhooks.tryUrl(e).map(u -> admin ? u : WebhookSecrets.redact(u))
        .orElse("(undecryptable; re-enter URL)")))
// Webhooks.delete
String redacted = secrets.tryRevealUrl(endpoint).map(WebhookSecrets::redact).orElse("(undecryptable)");
endpoints.delete(endpoint);
// Webhooks.update
String before = secrets.tryRevealUrl(endpoint).orElse(null);
if (before == null && url == null) throw new IllegalArgumentException("The stored URL cannot be read; enter it again");
```

### OUT-9: Probe reports a false NAME_MISMATCH for IPv6-literal endpoints
| Field | Value |
|---|---|
| 1. ID | OUT-9 |
| 2. Title | Probe reports a false NAME_MISMATCH for IPv6-literal endpoints |
| 3. Category | Correctness |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/EndpointAddress.java:38`<br>`src/main/java/com/winllc/certalert/service/ServerProbeService.java:278-305, 317-335` |
| 7. Class / method / plugin | `EndpointAddress.of`; `ServerProbeService.hostMatches` / `matches` |
| 8. Description | `url.map(URI::getHost)` returns `[2001:db8::1]` with brackets. The host keeps its brackets and is compared as a string. The JDK reports an iPAddress SAN (type 7) in its own uncompressed form (`2001:db8:0:0:0:0:0:1`), so the comparison never matches. |
| 9. Root cause | IPv6 literals are compared as strings, with brackets, against a differently formatted SAN. |
| 10. Conditions to reproduce | Probe a server whose URL host is an IPv6 literal, serving a certificate with a matching IP SAN. |
| 11. Affected execution path | `ServerProbeController` → `ServerProbeService` → `EndpointAddress.of` (bracketed host) → TLS probe → `hostMatches` → NAME_MISMATCH. |
| 12. User-facing / operational impact | A false NAME_MISMATCH result for IPv6-literal endpoints. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Not rated by the reviewer; the change is confined to host normalisation and the name-match helper |
| 19. Validation / regression test | **ServerProbeServiceTest** (extend): `hostMatches("[2001:db8::1]", cert with IP SAN 2001:db8::1)` is true, and a DNS-name SAN never matches an IP host. |
| 20. Supporting evidence | Excerpts below. ServerProbeServiceTest has no IPv6-literal test. |

**14. Existing code excerpt**
```java
// EndpointAddress.java:38
String host = url.map(URI::getHost)
// ServerProbeService.java:278-279, :292-294
static boolean hostMatches(String host, X509Certificate leaf, List<String> names) {
    String wanted = host.toLowerCase(Locale.ROOT);
private static boolean matches(String host, String name) {
    if (name.equals(host)) {
        return true;
```
**15. Recommended remediation** - Strip the brackets. For IP literals, compare `InetAddress.getByName(host).equals(InetAddress.getByName(san))`, and only for type-7 SANs. Never match a type-2 (DNS) name against an IP.

**16. Proposed code change**
```java
// EndpointAddress.of
String host = url.map(URI::getHost).map(h -> h.startsWith("[") && h.endsWith("]") ? h.substring(1, h.length() - 1) : h)
// ServerProbeService.hostMatches
if (InetAddresses.isLiteral(host)) {                  // e.g. a small helper over InetAddress parsing of literals only
    InetAddress wanted = InetAddress.getByName(host);
    return ipSans(leaf).stream().anyMatch(san -> wanted.equals(parseLiteral(san)));   // type 7 only
}
```

### OUT-10: PQC test checks are truncated to 4000 characters of serialised JSON, after which every check silently disappears
| Field | Value |
|---|---|
| 1. ID | OUT-10 |
| 2. Title | PQC test checks are truncated to 4000 characters of serialised JSON, after which every check silently disappears |
| 3. Category | Correctness |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/pqc/PqcEndpointTest.java:170, 173-178`<br>`src/main/java/com/winllc/certalert/pqc/PqcEndpointTestService.java:242`<br>`src/main/java/com/winllc/certalert/pqc/PqcReportService.java:651-660`<br>`src/main/resources/db/migration/V40__post_quantum_compliance.sql` (`checks VARCHAR(4000)`) |
| 7. Class / method / plugin | `PqcEndpointTest` constructor / `truncate`; `PqcEndpointTestService` (serialise checks); `PqcReportService.checks` (deserialise) |
| 8. Description | Truncation appends `...` inside the JSON, which makes it invalid, and the reader then returns an empty list. The text is server-controlled, but PqcEndpointEvaluator.java:180 embeds the issuer subject DN. So a long DN, or many checks, drops every result for that test. |
| 9. Root cause | Serialised JSON is truncated as a string, and parse failures are swallowed silently. |
| 10. Conditions to reproduce | A PQC endpoint test whose evaluated certificate has a very long issuer DN (for example 5000 characters), or which produces many checks. |
| 11. Affected execution path | `PqcEndpointTestService` → `json.writeValueAsString(verdict.checks())` → `PqcEndpointTest` constructor `truncate(checks, 4000)` → stored. Report → `PqcReportService.checks` → JSON parse fails → `List.of()`. |
| 12. User-facing / operational impact | The report shows a test with no checks, a misleading compliance view, and nothing is logged. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Not rated by the reviewer; a TEXT column needs an expand migration |
| 19. Validation / regression test | **PqcEndpointTestServiceTest** (create) or **PqcModuleTest** (extend): an evaluator result with a 5000-character issuer DN. Assert the report round-trips its checks (non-empty, same count), or at minimum that a parse failure is logged. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// PqcEndpointTest.java:170, :173-177
this.checks = truncate(checks, 4000);
private static String truncate(String value, int length) {
    if (value == null) { return null; }
    return value.length() <= length ? value : value.substring(0, length - 3) + "...";
}
// PqcReportService.java:655-659
try {
    return json.readValue(stored, new TypeReference<List<PqcEndpointEvaluator.Check>>() {});
} catch (RuntimeException e) {
    return List.of();
}
```
**15. Recommended remediation** - Store checks as TEXT, or truncate individual fields (subject, reason) before serialising so the JSON stays valid. Log when parsing fails.

**16. Proposed code change**
```java
// PqcEndpointTestService, before serialising
List<Check> bounded = verdict.checks().stream().map(c -> c.withDetail(clip(c.detail(), 300))).toList();
String checks = json.writeValueAsString(bounded);
// PqcReportService.checks
} catch (RuntimeException e) {
    log.warn("Stored PQC checks could not be read ({} characters): {}", stored.length(), e.toString());
    return List.of();
}
```

---

## Audit & licensing

### AUD-8: Running integrity verification while retention prunes reports a false "broken" at ALERT severity
| Field | Value |
|---|---|
| 1. ID | AUD-8 |
| 2. Title | Running integrity verification while retention prunes reports a false "broken" at ALERT severity |
| 3. Category | Correctness / False alarm |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditVerifier.java:66-109, 148-149`<br>`src/main/java/com/winllc/certalert/audit/AuditAdminController.java:272-284`<br>`src/main/java/com/winllc/certalert/audit/AuditRetention.java:169-184` |
| 7. Class / method / plugin | `AuditVerifier.verify` / `check`; `AuditAdminController` (records `audit.verified`); `AuditRetention` (prune) |
| 8. Description | `verify()` pages forward from the anchor in pages of 1000 and does not hold the retention lock. If retention deletes rows ahead of the verifier's cursor during the walk, the next page starts after a gap, and `check()` reports "seq N is missing". Only the anchor is re-judged against a fresh chain state (lines 86-90); gaps found mid-walk are not. The controller then records `audit.verified` with outcome FAILURE and severity ALERT, which pages the SIEM. |
| 9. Root cause | The verifier and retention are not coordinated; they use different ShedLock names (`audit-verify` and `audit-retention`). |
| 10. Conditions to reproduce | Retention is enabled, and a verify of a large trail is running when the daily prune fires. |
| 11. Affected execution path | Admin "verify" → `AuditAdminController` → `AuditVerifier.verify` → page N+1 read after `AuditRetention` deleted rows → `check()` returns "seq N is missing" → `audit.verified` FAILURE / ALERT. |
| 12. User-facing / operational impact | A false tamper alarm at ALERT severity reaches the SIEM and the administrator, and erodes trust in the integrity check. |
| 13. Behaviour under increased load | The overlap window grows with trail size (a longer walk) and with prune volume, so false alarms become more likely on large trails with retention on. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **AuditChainTest** (extend), or a new **AuditVerifierTest**: run `verify` against an `AuditStore` stub that deletes the rows just ahead of the cursor (advancing `prunedThroughSeq` / `prunedThroughHash`) between pages. Assert the result is intact. The reviewer lists "no test runs verify concurrently with retention" as a coverage gap. |
| 20. Supporting evidence | Excerpts below. |

**14. Existing code excerpt**
```java
// AuditVerifier.java:148-149
if (previousHash != null && event.seq() != previousSeq + 1) {
    return "seq " + (previousSeq + 1) + " is missing";
// AuditAdminController.java:277
.severity(result.intact() ? AuditRecord.Severity.INFO : AuditRecord.Severity.ALERT)
```
**15. Recommended remediation** - Pick one of two fixes:
- On a gap, re-read `store.chainState()`. If `prunedThroughSeq >= event.seq() - 1` and `prunedThroughHash` equals the event's prevHash, restart the walk with this event as the new anchor.
- Run verify and prune under the same lock name.

**16. Proposed code change**
```java
// AuditVerifier, where check() reports a gap mid-walk
if (problem != null && problem.endsWith(" is missing")) {
    AuditStore.ChainState now = store.chainState();
    String prev = AuditFormat.prevHashOf(AuditFormat.bodyOf(event.line()));
    if (now.prunedThroughSeq() >= event.seq() - 1 && prev.equals(now.prunedThroughHash())) {
        anchor = event.seq();               // retention pruned under the walk: re-anchor here
        previousHash = null;
        problem = null;
    }
}
```

### AUD-10: A license is installed before it is audited, and if the audit write fails the administrator is told it was not saved
| Field | Value |
|---|---|
| 1. ID | AUD-10 |
| 2. Title | A license is installed before it is audited, and if the audit write fails the administrator is told it was not saved |
| 3. Category | Correctness / Audit completeness |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/LicenseScreenController.java:109-134`<br>`src/main/java/com/winllc/certalert/audit/LicenseAudit.java:101-113` |
| 7. Class / method / plugin | `LicenseScreenController` (license upload); `LicenseAudit.installed`; `AuditLog.record` |
| 8. Description | `licensing.manager().install(license)` persists the license through the vendored store, which commits on its own connection. Only then does `audit.installed(check)` call `audit.record(...)`. The controller method is not `@Transactional`, so the audit write uses its own transaction, and it fails closed: on failure it throws. If that write fails (database hiccup, lock timeout), the license stays installed but unaudited. The catch block then flashes "The license could not be saved", and the `LicenseInstalled` event is never published. |
| 9. Root cause | The install and the audit write are separate commits, in the wrong order, and the catch block cannot tell an install failure from a post-install audit failure. |
| 10. Conditions to reproduce | Upload a valid license while the audit write fails (database hiccup, audit chain-head lock timeout). |
| 11. Affected execution path | POST `/admin/license` → `licensing.manager().install(license)` (committed) → `audit.installed(check)` → `AuditLog.record` throws → `catch (IOException \| RuntimeException e)` → flash "The license could not be saved" → `events.publishEvent(new LicenseInstalled(check))` skipped. |
| 12. User-facing / operational impact | A license is active but unaudited, the administrator is told the opposite, and listeners of `LicenseInstalled` do not run until something else triggers them. |
| 13. Behaviour under increased load | The chance of an audit-write failure grows with contention on the audit chain-head lock, so this is more likely when the audit trail is busy. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **LicenseUploadTest** (extend): install a valid license with `AuditLog.record` stubbed to throw after the install. Assert the flash message says the license was installed (and that the audit record failed), and that `LicenseInstalled` was published. |
| 20. Supporting evidence | Excerpt below (current line numbers: `install` at :110, `audit.installed` at :123, catch at :131-133). |

**14. Existing code excerpt**
```java
// LicenseScreenController.java:110, :123-126, :131-133
LicenseCheck check = licensing.manager().install(license);
...
audit.installed(check);
flash.addFlashAttribute(check.isFullyLicensed() ? "notice" : "error",
        "License installed. " + check.message());
events.publishEvent(new LicenseInstalled(check));
...
} catch (IOException | RuntimeException e) {
    log.error("Could not install the uploaded license", e);
    flash.addFlashAttribute("error", "The license could not be saved: " + e.getMessage());
```
**15. Recommended remediation** - Record a `license.install-requested` event before calling install. Handle a failure of the post-install audit write on its own path: use `recordQuietly`, flash "installed, but the audit record failed", and still publish `LicenseInstalled`.

**16. Proposed code change**
```java
audit.installRequested(license);                 // fail-closed, before anything is stored
LicenseCheck check = licensing.manager().install(license);
...
} else {
    boolean audited = audit.installedQuietly(check); // recordQuietly: returns false instead of throwing
    flash.addFlashAttribute(check.isFullyLicensed() ? "notice" : "error",
            "License installed. " + check.message()
            + (audited ? "" : " The audit record for it could not be written; see the log."));
    events.publishEvent(new LicenseInstalled(check));
}
```

### AUD-11: The delivery panel's backlog for the stdout and file outputs is wrong after a restart or with several replicas
| Field | Value |
|---|---|
| 1. ID | AUD-11 |
| 2. Title | The delivery panel's backlog for the stdout and file outputs is wrong after a restart or with several replicas |
| 3. Category | Observability correctness |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java:262-268`<br>`src/main/java/com/winllc/certalert/audit/AuditSinks.java:182-210` |
| 7. Class / method / plugin | `AuditDeliveryService.statuses`; `AuditSinks.OutputStatus.lastSeq` |
| 8. Description | The backlog is `head - sink.lastSeq()`. `lastSeq` is a per-replica, in-memory value that starts at 0 and advances only for events this replica wrote. A freshly started replica, or one that wrote nothing recently, therefore shows a backlog equal to the whole trail (or to other replicas' events). In fact these outputs write synchronously after commit and have no backlog. |
| 9. Root cause | A per-replica, in-memory cursor is compared with the global chain head. |
| 10. Conditions to reproduce | Restart a replica with audit events already in the database and the stdout or file output enabled, then open the audit outputs panel. Or run two replicas and look at the panel on the one that wrote fewer events. |
| 11. Affected execution path | Admin outputs panel → `AuditDeliveryService.statuses()` → `store.headSeq()` minus `sink.lastSeq()` (0 after a restart) → large backlog shown. |
| 12. User-facing / operational impact | Operators see a false backlog for outputs that cannot have one, and may chase a non-existent delivery problem. |
| 13. Behaviour under increased load | The false backlog grows with the size of the trail and with the number of replicas writing events. |
| 17. Estimated effort | S |
| 18. Regression risk | None |
| 19. Validation / regression test | **AuditForwarderTest** (extend), or a new **AuditDeliveryServiceTest**: with events already in the store and a fresh `AuditSinks` (stdout enabled, `lastSeq` 0), call `statuses()`. Assert the stdout row's backlog is 0. |
| 20. Supporting evidence | Excerpt below (confirmed at lines 266-267). |

**14. Existing code excerpt**
```java
// AuditDeliveryService.java:263-268
long head = store.headSeq();
List<Status> rows = new ArrayList<>();
for (AuditSinks.OutputStatus sink : sinks.statuses()) {
    rows.add(new Status(sink.name(), sink.enabled(), sink.lastSeq(), sink.deliveredAt(),
            sink.enabled() ? Math.max(0, head - sink.lastSeq()) : 0, sink.lastError(), sink.lastErrorAt(),
            false));
}
```
**15. Recommended remediation** - Report a backlog of 0, or "n/a (per replica)", for the stdout and file outputs. They are written synchronously after commit.

**16. Proposed code change**
```java
for (AuditSinks.OutputStatus sink : sinks.statuses()) {
    // stdout and file are written synchronously after commit on each replica: there is no backlog to report
    rows.add(new Status(sink.name(), sink.enabled(), sink.lastSeq(), sink.deliveredAt(),
            0, sink.lastError(), sink.lastErrorAt(), false));
}
```

### AUD-14: ShedLock contention logs at INFO on every poll on the replicas that do not hold the lock (audit delivery and changelog)
| Field | Value |
|---|---|
| 1. ID | AUD-14 |
| 2. Title | ShedLock contention logs at INFO on every poll on the replicas that do not hold the lock (audit delivery and changelog) |
| 3. Category | Operability (log noise) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/cluster/JobLocks.java:134-135`<br>`src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java:168, 311-312`<br>`src/main/java/com/winllc/certalert/service/ChangelogConnector.java:181, 190` |
| 7. Class / method / plugin | `JobLocks.runExclusively`; `AuditDeliveryService` delivery workers; `ChangelogConnector.run` |
| 8. Description | Also reported as: SYNC-12. Two tight polling loops share one INFO log line:<br>- **Audit delivery:** each delivery worker calls `runExclusively("audit-delivery-<name>")` about every 5 s. While another replica holds the lock (during a backlog, or a slow or failing send with 30 s timeouts), every other replica logs "Not running audit-delivery-splunk: it is already running" at INFO, once per output every 5 s.<br>- **Changelog:** every replica that does not hold the changelog lock calls `runExclusively` every `poll-interval` (10 s). Every refusal logs at INFO, which is about 8,640 lines per standby replica per day. |
| 9. Root cause | A log level chosen for cron jobs is reused for tight polling loops. |
| 10. Conditions to reproduce | Two replicas with the changelog enabled, or with an audit forwarding output (for example Splunk) enabled. |
| 11. Affected execution path | `ChangelogConnector.run` → `locks.runExclusively(LOCK, …)` → `provider.lock` empty → `log.info`. Same path for each `AuditDeliveryService` worker with `"audit-delivery-" + name`. |
| 12. User-facing / operational impact | Log noise and log-storage cost, and real messages are drowned. No functional effect. |
| 13. Behaviour under increased load | The noise scales linearly with standby replicas × enabled outputs. For delivery it also grows while one replica works through a backlog or slow sends, because the lock is held longer. |
| 17. Estimated effort | S |
| 18. Regression risk | None (SYNC-12: Low) |
| 19. Validation / regression test | **ClusterJobsTest** (extend), with `OutputCaptureExtension`: hold the lock for a job, then call the new quiet `runExclusively` overload from a second caller. Assert it returns empty and the captured output has no INFO line "Not running … it is already running". Assert the existing (non-quiet) overload still logs at INFO. |
| 20. Supporting evidence | Register merge note: same root (JobLocks.java:134-135 logs lock refusal at INFO), affecting the audit delivery (5 s) and changelog (10 s) loops. Line numbers re-checked at HEAD: `log.info` at JobLocks.java:135; `runExclusively` at ChangelogConnector.java:181; poll-interval sleep at :190. |

**14. Existing code excerpt**
```java
// JobLocks.java:133-136
Optional<SimpleLock> lock = provider.lock(new LockConfiguration(Instant.now(), job, atMost, atLeastFor));
if (lock.isEmpty()) {
    log.info("Not running {}: it is already running", job);
    return Optional.empty();
}
// ChangelogConnector.java:181
int applied = locks.runExclusively(LOCK, this::pollOnce).orElse(0);
// AuditDeliveryService.java:168
Optional<Integer> delivered = locks.runExclusively("audit-delivery-" + name, () -> {
```
**15. Recommended remediation** - Add a `quiet` overload of `runExclusively` that logs the refusal at DEBUG, and use it for audit delivery and the changelog loop. Alternatively, log only on a transition between "held" and "not held".

**16. Proposed code change**
```java
// JobLocks
public <T> Optional<T> runExclusivelyQuietly(String job, Supplier<T> work) {
    return runExclusively(job, Duration.ZERO, work, true);
}
private <T> Optional<T> runExclusively(String job, Duration atLeastFor, Supplier<T> work, boolean quiet) {
    ...
    if (lock.isEmpty()) {
        if (quiet) log.debug("Not running {}: it is already running", job);
        else log.info("Not running {}: it is already running", job);
        return Optional.empty();
    }
    ...
}
// ChangelogConnector / AuditDeliveryService
int applied = locks.runExclusivelyQuietly(LOCK, this::pollOnce).orElse(0);
```

### AUD-15: AuditLog.origin() caches a failed installation-id lookup for the life of the JVM
| Field | Value |
|---|---|
| 1. ID | AUD-15 |
| 2. Title | AuditLog.origin() caches a failed installation-id lookup for the life of the JVM |
| 3. Category | Audit accuracy |
| 4. Severity | Low |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditLog.java:145-162` |
| 7. Class / method / plugin | `AuditLog.origin` |
| 8. Description | If `licenses.installationId()` throws the first time it is asked (for example, the license store is momentarily unreachable), `installation` is null. The resulting Origin is then stored in `origin` permanently, so every later event from that JVM carries no installationId. |
| 9. Root cause | A degraded result is cached as if it were final. |
| 10. Conditions to reproduce | Make the first `licenses.installationId()` call in a JVM fail (license store briefly unreachable at startup), then let it recover. Every audit event from that JVM lacks the installation id. |
| 11. Affected execution path | First `AuditLog.record` → `origin()` → `licenses.installationId()` throws → `installation = null` → `origin = current` (cached) → every later event uses it. |
| 12. User-facing / operational impact | Audit events cannot be attributed to an installation in a multi-installation SIEM until the replica restarts. |
| 13. Behaviour under increased load | Not load-dependent. A transient failure at startup is more likely when the database is busy, and the effect then lasts for the life of the JVM. |
| 17. Estimated effort | S |
| 18. Regression risk | None |
| 19. Validation / regression test | **AuditLogOriginTest** (create): stub `licenses.installationId()` to throw on the first call and return an id on the second. Record two events and assert the second carries the installation id. |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD, lines 145-162). |

**14. Existing code excerpt**
```java
// AuditLog.java:146-162
AuditFormat.Origin current = origin;
if (current == null) {
    ...
    try {
        installation = licenses.installationId();
    } catch (RuntimeException e) {
        installation = null;
    }
    current = new AuditFormat.Origin(LicensingConfiguration.PRODUCT, ..., hostname(), installation);
    origin = current;
}
return current;
```
**15. Recommended remediation** - Cache the Origin only when the installation id is non-null; otherwise rebuild it on the next call.

**16. Proposed code change**
```java
current = new AuditFormat.Origin(LicensingConfiguration.PRODUCT,
        version == null || version.isBlank() ? "dev" : version, hostname(), installation);
if (installation != null) {
    origin = current;          // only a complete origin is kept; a failed lookup is retried next time
}
return current;
```

---

## Frontend

All frontend paths below are under `src/main/resources/` (`static/js/…`, `templates/…`).

### FE-1: The "Add a base DN" form throws under jQuery 4 (`$.trim` was removed), so the documented way to turn notifications back on after an upgrade does nothing
| Field | Value |
|---|---|
| 1. ID | FE-1 |
| 2. Title | The "Add a base DN" form throws under jQuery 4 (`$.trim` was removed), so the documented way to turn notifications back on after an upgrade does nothing |
| 3. Category | Bug |
| 4. Severity | High |
| 5. Confidence | Confirmed (register; the reviewer said High confidence) |
| 6. Location (file:lines) | `src/main/resources/static/js/notifications.js:226-235` (`addAllowedDn`), bound at `:395`<br>`src/main/resources/templates/notifications.html:166-174` (`#allowed-dn-form`, `th:if="${isAdmin}"`)<br>`build.gradle.kts:105` (`org.webjars:jquery:4.0.0`) |
| 7. Class / method / plugin | `notifications.js` `addAllowedDn`; jQuery 4.0.0 (webjar) |
| 8. Description | The build ships jQuery 4.0.0, which no longer has `jQuery.trim`. jQuery Migrate is not loaded and nothing polyfills `$.trim`. `addAllowedDn` calls `event.preventDefault()` first and then `$.trim(...)`, which throws a TypeError. The form has no action and is `novalidate`, so after the throw nothing happens: no request, no message, and the button stays enabled. This is the only `$.trim` in the codebase. |
| 9. Root cause | A jQuery 3 API was left behind after the jQuery 4 upgrade, and no UI test collects page errors. |
| 10. Conditions to reproduce | Sign in as an admin, open `/notifications`, type `ou=servers,dc=example,dc=gov` and press Add. The console shows `TypeError: $.trim is not a function`. |
| 11. Affected execution path | Submit on `#allowed-dn-form` → `notifications.js:395` `addAllowedDn` → `:227` `preventDefault()` → `:229` `$.trim(...)` throws. |
| 12. User-facing / operational impact | README.md:2426-2431 and 4208-4215 say that after this upgrade nobody is notified about anything until an administrator adds at least one allowed base DN on the notifications page, and the red banner on every page sends admins to this form. The UI path fails silently, so notifications stay off until someone finds the workarounds: the `cert-alert.notifications.allowed-base-dns` property, or POST `/api/v1/notifications/allowed-dns`. The API itself works (AllowedBaseDnApiTest); only the UI is broken. |
| 13. Behaviour under increased load | Not load-dependent; it fails deterministically on every submit. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **a11y/scan.mjs** (run by **AccessibilityScanTest**), extended: (1) a step that fills `#allowed-dn-input` with `ou=servers,dc=example,dc=gov`, submits `#allowed-dn-form`, and asserts the allowed-DN list gains a row; (2) `page.on('pageerror')` collection across the whole scan, failing on any uncaught error. That would also catch the next removed-API case. |
| 20. Supporting evidence | **Lead verification** (Playwright, `tools/fe-probe.js`, against the running harness): jQuery 4.0.0 is loaded and `typeof jQuery.trim === "undefined"`. Submitting `#allowed-dn-form` raises pageerror "$.trim is not a function", and zero requests are sent. The register raised confidence from High to Confirmed on this basis. |

**14. Existing code excerpt**
```js
// notifications.js:226-229
function addAllowedDn(event) {
    event.preventDefault();
    var $input = $('#allowed-dn-input');
    var dn = $.trim($input.val());
```
**15. Recommended remediation** - Use the native `String.prototype.trim`. Add page-error collection to the UI scan so a removed jQuery API cannot fail silently again.

**16. Proposed code change**
```js
var dn = String($input.val() || '').trim();
```

### FE-3: Project editing controls are shown to users who may not use them; the 403 that follows is treated as an expired session and sends a signed-in user to the login form
| Field | Value |
|---|---|
| 1. ID | FE-3 |
| 2. Title | Project editing controls are shown to users who may not use them; the 403 that follows is treated as an expired session and sends a signed-in user to the login form |
| 3. Category | Bug |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `templates/projects.html:24-27, 36-49`<br>`static/js/projects.js:14, 40-53, 70-94`<br>`templates/project-detail.html:58-65, 72-77, 109-115`<br>`static/js/project-detail.js:17-29`<br>`static/js/directory-table.js:73-88` (`handleUnauthorized`)<br>Secondary: `static/js/admin.js:167-174, 193-195`; `templates/admin.html:73-74, 99` |
| 7. Class / method / plugin | `CertAlert.handleUnauthorized` (directory-table.js); projects.js, project-detail.js, admin.js |
| 8. Description | SecurityConfig.java:240-245 limits POST, PUT and DELETE on `/api/v1/projects/**` to `contactEditors(properties)`, and application.yml:440 defaults that to `ADMIN`. ReadOnlyRoleFilter:83 refuses every non-GET from auditors. The project pages nevertheless render every mutation control for everyone; server contacts and attributes, by contrast, use a server-provided `editable` flag. When a reader or auditor clicks Create, Delete or Remove, or picks a member, the API answers 403. `handleUnauthorized` treats 403 like 401 and sets `window.location.href = '/login'`. GET `/login` renders the sign-in form even for a signed-in user, so the user appears to have been logged out. On `/admin`, auditors see Edit and "Stop editing" in each attribute row: Edit opens a panel that is not rendered for them, and "Stop editing" gets a 403 whose message goes into `#attribute-message`, which does not exist for auditors. |
| 9. Root cause | The controls are not gated in the templates. `handleUnauthorized` cannot tell a role refusal from an ended session: both arrive as 403, because an expired session on a mutating call fails the CSRF check, and the 403 body is the generic error JSON (`include-message: never`). |
| 10. Conditions to reproduce | With the default configuration, sign in as a non-admin reader (or as an auditor on the non-demo profile), open `/projects`, type a name and press Create. The browser navigates to `/login`. |
| 11. Affected execution path | `projects.js:70` click → POST `/api/v1/projects` → AuthorizationFilter denies → 403 → `projects.js:89` `CertAlert.handleUnauthorized(xhr)` → `directory-table.js:83-84` redirect to `/login`. |
| 12. User-facing / operational impact | Every default non-admin and auditor is sent to the sign-in page by visible buttons. It looks like a session or authentication bug, and access denials are written to the audit trail as noise (`role_required`). |
| 13. Behaviour under increased load | Not load-dependent. The audit-trail noise grows with the number of non-admin users who click the controls. |
| 17. Estimated effort | M |
| 18. Regression risk | Low |
| 19. Validation / regression test | **LayoutTest** (extend, MockMvc): GET `/projects` as a reader; assert the HTML contains no `#project-new` (and no create form). UI test (a11y/scan.mjs reader pass, or a new Playwright test): a reader clicks Delete, if it is still present, and stays on `/projects` with an error message. |
| 20. Supporting evidence | Excerpts below. The reviewer notes a11y/scan.mjs runs only as `demo.admin`, so there is no reader or auditor pass. |

**14. Existing code excerpt**
```js
// directory-table.js:83-84
if (xhr.status === 401 || xhr.status === 403) {
    window.location.href = '/login';
// projects.js:14
+ '<td class="text-end"><button type="button" class="btn btn-sm project-delete">Delete</button></td>'
// admin.js:168
if (xhr.status === 401) {
```
**15. Recommended remediation**
1. Expose `mayEditProjects` (the same `contactEditors` decision) as a model attribute. Wrap the projects.html and project-detail.html controls in `th:if`, and pass the flag in a `data-editable` attribute for projects.js row rendering. Hide the attribute Edit and Delete buttons when the `#attribute-form` panel is absent.
2. In `handleUnauthorized`, redirect only on 401. On 403, check whether the session is still alive with a cheap GET such as `/api/v1/notifications/unread-count`: a 401 means go to login, otherwise show "You are not allowed to do that." Alternatively, have AuditingAccessDeniedHandler add an `X-Denied: csrf|role` header for `/api/**`.
3. Use the context-aware login URL (see FE-9).

**16. Proposed code change**
```js
// directory-table.js handleUnauthorized
if (xhr.status === 401) { window.location.href = CertAlert.url('/login'); return true; }
if (xhr.status === 403) {
    $.getJSON(CertAlert.url('/api/v1/notifications/unread-count'))
        .done(function () { CertAlert.notify('You are not allowed to do that.'); })
        .fail(function (x) { if (x.status === 401) window.location.href = CertAlert.url('/login'); });
    return true;
}
```
```html
<!-- projects.html -->
<button th:if="${mayEditProjects}" id="project-new" ...>New project</button>
<table id="projects" th:attr="data-editable=${mayEditProjects}">
```

### FE-4: The contact and project pickers cannot be used from the keyboard; the suggestion list is emptied 150 ms after the input loses focus
| Field | Value |
|---|---|
| 1. ID | FE-4 |
| 2. Title | The contact and project pickers cannot be used from the keyboard; the suggestion list is emptied 150 ms after the input loses focus |
| 3. Category | Bug (accessibility, WCAG 2.1.1 / 4.1.2) |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `static/js/server-contacts.js:186-227` (blur at `:224-227`)<br>`static/js/project-detail.js:47-91` (blur at `:88-90`)<br>`templates/project-detail.html:73-76, 110-113` (no ARIA) |
| 7. Class / method / plugin | Suggestion pickers in server-contacts.js and project-detail.js (Bootstrap/Tabler `.dropdown-menu`) |
| 8. Description | The suggestions are `<button class="dropdown-item">` elements inside a `.dropdown-menu`. Pressing Tab from the input blurs it, and `setTimeout(close, 150)` then empties the list, removing the button that has just received focus; focus falls to `<body>`. There is no ArrowDown, Escape or Enter-to-pick handling, and no `role="combobox"`, `aria-expanded`, `aria-controls` or `role="listbox"`. The contact picker accepts a typed email as a fallback, but the project member and server pickers have no fallback. Keyboard-only users therefore cannot add members or servers to a project. |
| 9. Root cause | Closing on blur is timed for a mouse click, not for focus moving into the list. |
| 10. Conditions to reproduce | Open `/projects/{id}` as an admin, type two letters in "Find a person", wait for suggestions, and press Tab. The list disappears. |
| 11. Affected execution path | Input `blur` → `project-detail.js:89` `window.setTimeout(close, 150)` → `$suggestions.removeClass('show').empty()`. |
| 12. User-facing / operational impact | Keyboard and screen-reader users cannot build projects. The self-audit (docs/accessibility/wcag-2.1-aa-self-audit.md:96) rates 2.1.1 as "P" with the pickers listed as "Manual check pending"; this finding resolves that check as a failure. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | M |
| 18. Regression risk | Low |
| 19. Validation / regression test | **a11y/scan.mjs** (AccessibilityScanTest), new step: type into `#project-user-input`, wait for suggestions, press Tab, and assert `document.activeElement` is a `.project-suggestion`. Then press Enter and assert the member was added. |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD). |

**14. Existing code excerpt**
```js
// project-detail.js:88-90
$input.on('blur', function () {
    window.setTimeout(close, 150);
});
```
**15. Recommended remediation** - Close on `focusout` of the wrapper only when focus leaves it. Add ArrowDown/ArrowUp to move between items and Escape to close. Mark the picker up as an ARIA combobox: `role=combobox aria-expanded aria-controls` on the input, `role=listbox` on the menu, `role=option` on the items.

**16. Proposed code change**
```js
$wrap.on('focusout', function (e) {
    if (!$wrap[0].contains(e.relatedTarget)) close();
});
$input.on('keydown', function (e) {
    if (e.key === 'ArrowDown') { e.preventDefault(); $suggestions.find('.dropdown-item').first().trigger('focus'); }
    if (e.key === 'Escape') { close(); }
});
// markup: <input role="combobox" aria-expanded="false" aria-controls="project-user-suggestions" ...>
//         <div id="project-user-suggestions" class="dropdown-menu" role="listbox"> items: role="option"
```

### FE-5: Search and paging requests have no stale-response guard; an older response can overwrite a newer one (mainly the audit-log search)
| Field | Value |
|---|---|
| 1. ID | FE-5 |
| 2. Title | Search and paging requests have no stale-response guard; an older response can overwrite a newer one (mainly the audit-log search) |
| 3. Category | Reliability |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `static/js/audit-log.js:71-105` (`load`), triggered from `:236-247`, `:248-255` (400 ms debounced search) and `:256-269`<br>Same pattern, lower impact: `notifications.js:346-348`, `audit-trail.js:92-95`, `integrations.js:130-133`, `email-templates.js:143-151, 251-259`, `server-contacts.js:194-197`, `project-detail.js:62-82` |
| 7. Class / method / plugin | `audit-log.js` `load`; `$.getJSON` callers listed above |
| 8. Description | Each call issues `$.getJSON` and renders whatever arrives, including `totalPages`. The requests are not serialised, and the previous one is not aborted. A slow earlier response (a broad search with a large COUNT) can land after a fast later one. The table then shows events that do not match the filter in the box, with a paging state that belongs to another query. For suggestions, an older result list can replace a newer one. |
| 9. Root cause | No request sequencing. certificates.js:159-212 already does this correctly (`loading.abort()` plus `request !== loading`). |
| 10. Conditions to reproduce | On `/admin/audit`, type "a", pause about 450 ms, then type "dmin". The first (broad) query runs slower than the second (narrow), and the final render shows the "a" results under the "admin" filter. |
| 11. Affected execution path | `#f-q` input → `:250` timer → `load()` → `:75` `$.getJSON` → `.done` writes `#audit-log`, with no check that this request is the latest. |
| 12. User-facing / operational impact | On the audit investigation page, an auditor can read results that do not match the stated filter. Elsewhere the effects are cosmetic. |
| 13. Behaviour under increased load | The more the server's response time varies (large trails, broad searches, a busy database), the wider the window in which an older response arrives last, so the defect is more likely under load. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Playwright test (a11y/scan.mjs step or new UI test): delay the first `/api/v1/admin/audit/events` response with `page.route`, type "a" and then "admin", and assert the final rendered rows and paging match the "admin" query. |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD). |

**14. Existing code excerpt**
```js
// audit-log.js:75-77
$.getJSON(API + '/events?' + params.toString())
    .done(function (result) {
        totalPages = result.totalPages;
```
**15. Recommended remediation** - Reuse the certificates.js pattern: abort the previous request and ignore any response that is not the latest. Apply the same pattern to the other callers listed.

**16. Proposed code change**
```js
var loading = null;
function load() {
    if (loading) loading.abort();
    var req = loading = $.getJSON(API + '/events?' + params.toString());
    req.done(function (result) {
        if (req !== loading) return;      // a newer query has been issued
        totalPages = result.totalPages;
        ...
    });
}
```

### FE-6: Column-search inputs for columns hidden at startup are never wired, and one shared debounce drops a quickly edited second column
| Field | Value |
|---|---|
| 1. ID | FE-6 |
| 2. Title | Column-search inputs for columns hidden at startup are never wired, and one shared debounce drops a quickly edited second column |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence (the code comment at directory-table.js:579-580 states that hidden columns leave no footer cell) |
| 6. Location (file:lines) | `static/js/directory-table.js:577, 585-590, 654-657`<br>`templates/users.html:134` (UID footer input)<br>`static/js/users-table.js:129` (`uid`, `visible: false`) |
| 7. Class / method / plugin | `directory-table.js` footer-filter binding; DataTables 3 |
| 8. Description | The footer inputs are bound with `$table.find('tfoot input…')` after DataTables has initialised and detached the footer cells of hidden columns. When the user later shows UID, or a column hidden in saved localStorage state, its filter input appears but does nothing. All the inputs also share one `debounce` closure, so typing in Name and then in Email within 350 ms cancels the Name search: Name keeps its text, but no search is applied for it. |
| 9. Root cause | Direct binding after init, and one debounced function for all the inputs. |
| 10. Conditions to reproduce | `/users` → Columns → enable UID → type in the UID footer box. No request carries `columns[2].search.value`. |
| 11. Affected execution path | Init → hidden footer `<th>` detached → `find('tfoot input')` misses it → shown later with no handler. |
| 12. User-facing / operational impact | A column filter that silently does nothing; users may think there are no matches. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | UI test (a11y/scan.mjs step or new Playwright test): on `/users`, enable UID through the column chooser, type `jdoe` into its footer box, and assert the next `/api/v1/datatables/users` request carries that value in the UID column's `search.value`. Second case: type in Name, then in Email within 350 ms, and assert both searches are applied. |
| 20. Supporting evidence | Excerpt below. |

**14. Existing code excerpt**
```js
// directory-table.js:579, :585
// ':visIdx' rather than a bare index: a hidden column leaves no footer cell, so
$table.find('tfoot input:not([data-filter])').on('input', debounce(function () {
```
**15. Recommended remediation** - Use a delegated handler with one debounce per input, computing the column index at event time.

**16. Proposed code change**
```js
$table.closest('.dt-container').on('input', 'tfoot input:not([data-filter])', function () {
    var input = this;
    clearTimeout(input._t);
    input._t = setTimeout(function () {
        var col = table.column($(input).closest('th').index() + ':visIdx');
        if (col.search() !== input.value) col.search(input.value).draw();
    }, 350);
});
```

### FE-7: Create forms have no double-submit protection
| Field | Value |
|---|---|
| 1. ID | FE-7 |
| 2. Title | Create forms have no double-submit protection |
| 3. Category | Reliability |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `static/js/audit-log.js:282-297` (audit token)<br>`static/js/integrations.js:155-179` (API token), `:194-217` (webhook)<br>`static/js/projects.js:70-94`<br>`static/js/certificates.js:381, 432, 458`<br>`static/js/admin.js:283` |
| 7. Class / method / plugin | Form submit handlers in the files listed |
| 8. Description | A double click or double Enter sends two POSTs. For tokens, the second response overwrites the displayed one-time secret; the first token stays active with its scopes, and its secret was never seen. A second webhook makes every event deliver twice. Report-send (certificates.js:484-498) and allowed-DN add (notifications.js:235) already disable their buttons. |
| 9. Root cause | The submit control is not disabled while the request is in flight. |
| 10. Conditions to reproduce | Double-click "Create token" on `/admin/integrations`. Two tokens are listed. |
| 11. Affected execution path | `submit` → `$.ajax` POST, twice. |
| 12. User-facing / operational impact | Orphan active credentials and duplicate webhook deliveries; untidy data elsewhere. |
| 13. Behaviour under increased load | The slower the server responds, the longer the window for a second submit, so duplicates are more likely when the application is busy. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Playwright test: on `/admin/integrations`, double-click the API-token form's submit button; assert exactly one POST to the token endpoint was sent and one new token is listed. |
| 20. Supporting evidence | Excerpt below. |

**14. Existing code excerpt**
```js
// integrations.js:155-159
$('#api-token-form').on('submit', function (event) {
    event.preventDefault();
    ...
    $.ajax({
```
**15. Recommended remediation** - Disable the submit control for the duration of the request, in every create form listed.

**16. Proposed code change**
```js
var $b = $(this).find('[type=submit]').prop('disabled', true);
$.ajax(...).always(function () { $b.prop('disabled', false); });
```

### FE-8: Copying a one-time secret ignores clipboard failure and always says "Copied"
| Field | Value |
|---|---|
| 1. ID | FE-8 |
| 2. Title | Copying a one-time secret ignores clipboard failure and always says "Copied" |
| 3. Category | Reliability |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `static/js/integrations.js:36-45` (`copy`, used for API-token and webhook secrets)<br>`static/js/audit-log.js:298-307`<br>Correct pattern: `static/js/license.js:18-28` |
| 7. Class / method / plugin | `integrations.js` `copy`; audit-log.js copy handler; `navigator.clipboard.writeText` |
| 8. Description | `navigator.clipboard.writeText()` returns a promise that can reject (permission denied, document not focused). The rejection is unhandled, and the button shows "Copied" anyway. The secret is shown only once. |
| 9. Root cause | Success is reported regardless of the promise result. |
| 10. Conditions to reproduce | In a browser with clipboard-write denied (a permissions policy, or focus moved to DevTools), click Copy. The button says "Copied", but the clipboard is unchanged. |
| 11. Affected execution path | Click → `copy()` → `writeText` rejects → `unhandledrejection`; button text set to "Copied". |
| 12. User-facing / operational impact | An administrator can lose a one-time secret and has to rotate it. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Playwright test with the clipboard-write permission denied: create a token, click Copy, and assert the button does not say "Copied" (it shows the fallback instruction). |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD, integrations.js:36-45). |

**14. Existing code excerpt**
```js
// integrations.js:39-44
if (navigator.clipboard) {
    navigator.clipboard.writeText(field.value);
} else {
    document.execCommand('copy');
}
$(button).text('Copied');
```
**15. Recommended remediation** - Report success only when the write succeeds, falling back to `execCommand('copy')` as license.js does. On failure, say "Select and press Ctrl+C".

**16. Proposed code change**
```js
function copy(input, button) {
    var field = document.getElementById(input);
    field.select();
    var done = function () { $(button).text('Copied'); };
    var failed = function () { $(button).text('Select and press Ctrl+C'); };
    if (navigator.clipboard) {
        navigator.clipboard.writeText(field.value).then(done, function () {
            document.execCommand('copy') ? done() : failed();
        });
    } else {
        document.execCommand('copy') ? done() : failed();
    }
}
```

### FE-9: Scripts ignore the context path; about 65 hard-coded root URLs, including the two login redirects
| Field | Value |
|---|---|
| 1. ID | FE-9 |
| 2. Title | Scripts ignore the context path; about 65 hard-coded root URLs, including the two login redirects |
| 3. Category | Bug |
| 4. Severity | Low |
| 5. Confidence | High confidence (latent: no context path is configured today, and the Helm ingress uses "/") |
| 6. Location (file:lines) | 64 lines with `'/api/v1…'`, `'/users/'`, `'/servers…'` and `'/projects/'` across 21 JS files under `static/js/`<br>`static/js/directory-table.js:84` and `static/js/sync.js:80` (`window.location.href = '/login'`)<br>`templates/metrics.html:282` (`href="/servers?risk=any&amp;certState="`, no `@{}`) |
| 7. Class / method / plugin | Page scripts; `layout.html` `<meta name="cert-alert-base">`; `session-timeout.js` (the only user of the meta) |
| 8. Description | layout.html publishes `<meta name="cert-alert-base">`, commented as being for script that builds its own URLs (a context path, if any). The server side consistently uses `request.getContextPath()`, but only session-timeout.js:26-32 uses the meta. Every other script uses root-relative literals. |
| 9. Root cause | No shared URL helper. |
| 10. Conditions to reproduce | Set `server.servlet.context-path=/certalert`. Every AJAX call returns 404, and 401s redirect to `/login` outside the application. |
| 11. Affected execution path | Any page script → `$.getJSON('/api/v1/…')` → 404 under a context path. |
| 12. User-facing / operational impact | The application is unusable behind a sub-path deployment, which the server side otherwise supports. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium (many call sites) |
| 19. Validation / regression test | A `@SpringBootTest(properties = "server.servlet.context-path=/ca")` run of a11y/scan.mjs that asserts no request returns 404. Alternatively, a grep-style test that fails on any `'/api/v1` literal in `static/js` outside the helper. |
| 20. Supporting evidence | Count re-checked at HEAD: 64 matching lines across the JS files. Excerpt below. |

**14. Existing code excerpt**
```js
// sync.js:80
window.location.href = '/login';
// directory-table.js:84
window.location.href = '/login';
```
**15. Recommended remediation** - Add `CertAlert.url(p)` built from the `cert-alert-base` meta, as session-timeout.js reads it. Route every literal through it, and use `@{/servers(risk='any',certState='')}` in metrics.html.

**16. Proposed code change**
```js
var base = $('meta[name="cert-alert-base"]').attr('content') || '/';
CertAlert.url = function (p) { return base + p.replace(/^\//, ''); };
// callers
$.getJSON(CertAlert.url('/api/v1/notifications/unread-count'));
window.location.href = CertAlert.url('/login');
```
```html
<!-- metrics.html:282 -->
<a th:href="@{/servers(risk='any',certState='')}">
```

### FE-11: Audit log rows open the event detail only with a mouse
| Field | Value |
|---|---|
| 1. ID | FE-11 |
| 2. Title | Audit log rows open the event detail only with a mouse |
| 3. Category | Bug (accessibility, WCAG 2.1.1) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `static/js/audit-log.js:79` (row markup), `:270-272` (click handler) |
| 7. Class / method / plugin | `audit-log.js` row rendering and delegated click handler |
| 8. Description | Rows are `<tr class="audit-row" … style="cursor:pointer">` with a click-only delegated handler. There is no button or link, no `tabindex` and no key handler, so keyboard users cannot open an event's detail and hash chain. The self-audit (line 53) fixed the same pattern on the People and Servers tables by using a real button. |
| 9. Root cause | An interactive `<tr>` instead of a control. |
| 10. Conditions to reproduce | On `/admin/audit`, Tab through the table. No row receives focus. |
| 11. Affected execution path | `$('#audit-log').on('click', 'tr.audit-row', …)` only. |
| 12. User-facing / operational impact | Keyboard and screen-reader auditors cannot inspect events. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **a11y/scan.mjs** (AccessibilityScanTest), new step on `/admin/audit`: focus the first row's control, press Enter, and assert `#audit-detail` is shown. |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD). |

**14. Existing code excerpt**
```js
// audit-log.js:79, :270
return '<tr class="audit-row" data-seq="' + esc(row.seq) + '" style="cursor:pointer">'
$('#audit-log').on('click', 'tr.audit-row', function () {
```
**15. Recommended remediation** - Render the time cell as a real button and bind to it, or add `tabindex="0"` with Enter/Space handling.

**16. Proposed code change**
```js
'<td><button type="button" class="btn btn-link p-0 audit-open" data-seq="' + esc(row.seq) + '">'
    + esc(time) + '</button></td>'
$('#audit-log').on('click', '.audit-open', function () { openDetail($(this).data('seq')); });
```

---

## Deployment & CI

### GEN-4: CI test-postgres job never sets CERT_ALERT_TEST_POSTGRES_URL, so PostgresMigrationTest never runs in CI
| Field | Value |
|---|---|
| 1. ID | GEN-4 |
| 2. Title | CI test-postgres job never sets CERT_ALERT_TEST_POSTGRES_URL, so PostgresMigrationTest (CONCURRENTLY index validity, V42/V43) never runs in CI |
| 3. Category | Test |
| 4. Severity | Medium |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `.github/workflows/ci.yml:48-89` (test-postgres job; env at `:70-74`, test step at `:88-89`)<br>`src/test/java/com/winllc/certalert/config/PostgresMigrationTest.java:22` |
| 7. Class / method / plugin | GitHub Actions job `test-postgres`; `PostgresMigrationTest` (`@EnabledIfEnvironmentVariable`) |
| 8. Description | The test-postgres job is the only place the suite runs on PostgreSQL. It sets `SPRING_DATASOURCE_*` only. PostgresMigrationTest is enabled only when `CERT_ALERT_TEST_POSTGRES_URL` is set, so it is skipped in CI. That test is the only one that runs the migrations as application-postgres.yml configures Flyway, twice, and checks that the indexes V42/V43 build CONCURRENTLY are present and valid. An invalid index left by a failed CONCURRENTLY build would therefore not be caught before release. |
| 9. Root cause | The test reads its own environment variable (it builds a `DriverManagerDataSource` from `CERT_ALERT_TEST_POSTGRES_URL` alone), and the CI job was never given it. |
| 10. Conditions to reproduce | Inspect any test-postgres run: the PostgresMigrationTest report shows it skipped. Locally, the baseline H2 run also skipped it for the same reason. |
| 11. Affected execution path | `test-postgres` → `./gradlew test` → JUnit evaluates `@EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")` → disabled. |
| 12. User-facing / operational impact | A migration regression that leaves an invalid or missing CONCURRENTLY index (DB-11) can ship. Index-backed lookups such as the V43 `lower(dn)` indexes would then degrade on customer databases. Combined with OPS-2, the release is not gated on this job at all. |
| 13. Behaviour under increased load | Not load-dependent in itself. The cost of a missed invalid index grows with table size: the queries it should serve fall back to scans. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | After the "Test on PostgreSQL" step, add a CI check that `build/test-results/test/TEST-com.winllc.certalert.config.PostgresMigrationTest.xml` exists and reports `tests="1"` and `skipped="0"`. Fail the job otherwise. |
| 20. Supporting evidence | **Lead verification:** the lead ran PostgresMigrationTest locally against PostgreSQL 16.15 with the variable set, and it passes. RUNTIME.md notes CI never sets the variable. ci.yml:70-74 sets only `SPRING_DATASOURCE_URL/USERNAME/PASSWORD/DRIVER_CLASS_NAME`. In the baseline H2 run, PostgresMigrationTest was one of the two skipped tests. |

**14. Existing code excerpt**
```yaml
# .github/workflows/ci.yml:70-74, :88-89 (password redacted)
    env:
      SPRING_DATASOURCE_URL: jdbc:postgresql://localhost:5432/certalert
      SPRING_DATASOURCE_USERNAME: certalert
      SPRING_DATASOURCE_PASSWORD: <redacted>
      SPRING_DATASOURCE_DRIVER_CLASS_NAME: org.postgresql.Driver
...
      - name: Test on PostgreSQL
        run: ./gradlew test --no-daemon
```
```java
// PostgresMigrationTest.java:22
@EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
```
**15. Recommended remediation** - Add `CERT_ALERT_TEST_POSTGRES_URL` to the job's env. Point it at the job's service database (`jdbc:postgresql://localhost:5432/certalert`), with the same user and password the job already passes in `SPRING_DATASOURCE_USERNAME`/`PASSWORD`, given as URL parameters, because the test reads only the URL. Then add the "did not skip" check from field 19.

**16. Proposed code change**
```yaml
    env:
      SPRING_DATASOURCE_URL: jdbc:postgresql://localhost:5432/certalert
      ...
      # PostgresMigrationTest reads only this URL: user and password as parameters,
      # the same values as SPRING_DATASOURCE_USERNAME / SPRING_DATASOURCE_PASSWORD above
      CERT_ALERT_TEST_POSTGRES_URL: jdbc:postgresql://localhost:5432/certalert?user=certalert&password=<the job's database password>
...
      - name: PostgresMigrationTest ran
        run: grep -q 'skipped="0"' build/test-results/test/TEST-com.winllc.certalert.config.PostgresMigrationTest.xml
```

### OPS-1: The database is back in the readiness group; a lost merge hunk reverted a deliberate fix
| Field | Value |
|---|---|
| 1. ID | OPS-1 |
| 2. Title | The database is back in the readiness group; a lost merge hunk reverted a deliberate fix |
| 3. Category | Reliability / availability (merge regression) |
| 4. Severity | Medium |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/resources/application.yml:201-207`<br>Contradicts `README.md:845-853`, `deploy/helm/cert-alert/values.yaml:110-113` and the comment in `src/main/resources/application-postgres.yml:16-18` |
| 7. Class / method / plugin | Spring Boot Actuator health group `readiness` (`management.endpoint.health.group.readiness.include`); `DataSourceHealthIndicator` |
| 8. Description | Also reported as: AUD-2. The readiness probe checks the database again. Every replica shares that database, so when it is slow or the Hikari pool is busy, every pod fails readiness at once and the load balancer has no endpoints. With the default `replicaCount: 1` this happens even more easily. README.md:846-848 says: "The database is not in readiness: every replica shares it, so a slow database or a busy connection pool would take every replica out of the load balancer at once". values.yaml:112 says "Readiness is the audit log; not the database". |
| 9. Root cause | Commit 1ed0ca4 removed `db` from readiness. Merge e050c9c resolved application.yml wholesale to "ours", which dropped that hunk. No test pins which indicators the readiness group contains. |
| 10. Conditions to reproduce | 1. Run with the postgres profile.<br>2. Saturate the pool: 8 scheduler threads (application.yml:55-59) plus 2 manual-run workers (JobRuns WORKERS=2) already equal the pool size of 10. Alternatively, make PostgreSQL slow.<br>3. `/actuator/health/readiness` waits for a connection for up to `connection-timeout` 10000 ms (application-postgres.yml:19). The probe's `timeoutSeconds` is 5, so three failures 10 s apart mark the pod NotReady. |
| 11. Affected execution path | kubelet → `/actuator/health/readiness` on the management port (deployment.yaml:196-204) → readiness group → `db` indicator (DataSourceHealthIndicator) → Hikari `getConnection()`, which blocks for up to 10 s → DOWN → pod removed from the Service. |
| 12. User-facing / operational impact | A slow database or busy pool becomes a full outage (503 from the ingress or Service) instead of slow pages. That includes certificate sign-in, which is served from the cache. This is exactly what the README and values.yaml say the design avoids. |
| 13. Behaviour under increased load | Load is the trigger. As concurrent requests and scheduled jobs approach the 10-connection pool, readiness checks wait on the pool and fail, and every replica drops out at the same moment. Removing replicas then concentrates traffic, which makes recovery harder. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | **ObservabilityTest** (extend): assert `HealthEndpointGroups.get("readiness").isMember("db")` is false, or that `/actuator/health/readiness` with details, as an admin, has no `db` component. Today ObservabilityTest:134-140 asserts only UP and `doesNotContain("auditLog")`. |
| 20. Supporting evidence | **Git history:**<br>- 1ed0ca4 (2026-12-05, "Database pool: fail a waiting request after 10 seconds, and keep the database out of readiness") changed the line to `include: readinessState,auditLog` and added a comment beginning "Not the database, which every replica shares".<br>- Merge e050c9c ("Merge the review's database and data-access fixes"; parents c9fcff9 = ours, with `db`, and d25f263 = theirs, without) resolved application.yml to ours. `git show` of c9fcff9 shows `readinessState,db,auditLog`, d25f263 shows `readinessState,auditLog`, and e050c9c shows `readinessState,db,auditLog`.<br>- `git merge-base --is-ancestor 1ed0ca4 HEAD` is true, so the change was lost in the merge, not dropped on purpose.<br>- The rest of 1ed0ca4 survived (Hikari timeout, Helm values and configmap, README text). The merge message lists four duplicate fixes kept as "ours"; this hunk is not one of them.<br>**Lead verification:** the lead checked the git history (1ed0ca4 removed `db`; merge e050c9c restored it) and confirmed HEAD application.yml has `include: readinessState,db,auditLog` (line 207). |

**14. Existing code excerpt**
```yaml
# application.yml:201-207
        # What it cannot serve without: the database, and an audit log it can write (a
        # sign-in that cannot be audited is refused). Not the directory: everything here
        # is served from the cache and certificates sign in from it, so a directory outage
        # is a reason to page somebody, not to stop serving. Add ldap here
        # (MANAGEMENT_ENDPOINT_HEALTH_GROUP_READINESS_INCLUDE) to make it one.
        readiness:
          include: readinessState,db,auditLog
```
**15. Recommended remediation** - Restore `include: readinessState,auditLog` and the 1ed0ca4 comment. Re-check the other files e050c9c resolved to "ours" for the same kind of collateral loss: NotificationService, NotificationRepository, AuditVerifier, AuditStore, AuditRetention and AuditAdminController. The reviewer notes that AuditVerifierOnceTest matches neither parent.

**16. Proposed code change**
```yaml
        # What it cannot serve without: an audit log it can write (a sign-in that cannot be
        # audited is refused). Not the database, which every replica shares: a slow database
        # or a busy pool would take every replica out of the load balancer at once.
        readiness:
          include: readinessState,auditLog
```

### OPS-2: Images and the release bundle are published without waiting for the PostgreSQL test suite, Helm validation or bundle checks
| Field | Value |
|---|---|
| 1. ID | OPS-2 |
| 2. Title | Images and the release bundle are published without waiting for the PostgreSQL test suite, Helm validation or bundle checks |
| 3. Category | CI/CD gating |
| 4. Severity | Medium |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `.github/workflows/ci.yml:277-286` (`image` job, `needs: build`), `:670-677` (`release` job, `needs: image`), `:398-417` (GHCR push on every `push`), `:557-614` (helm push and cosign sign on a tag) |
| 7. Class / method / plugin | GitHub Actions jobs `image`, `release`, `test-postgres`, `helm`, `release-bundle`, `a11y` |
| 8. Description | `test-postgres` (lines 48-137) is the only job that runs the Flyway migrations and the suite on PostgreSQL, the production database. Neither `image` nor `release` depends on it, or on `helm` (lint plus kubeconform), `release-bundle` (check-release-bundle.sh, lines 256-265) or `a11y`. |
| 9. Root cause | The `needs:` chain is build → image → release only. |
| 10. Conditions to reproduce | Push a `v*` tag on a commit whose migration fails on PostgreSQL but passes on H2. `image` pushes, signs and attests the image and chart, and `release` uploads the bundle to the bucket, while test-postgres fails in parallel. Every push to a branch also pushes an image to GHCR (lines 398 and 406: `if: github.event_name == 'push'`). |
| 11. Affected execution path | Tag push → `build` → `image` (push, sign, attest; helm push) → `release` (bundle upload). test-postgres, helm, release-bundle and a11y run in parallel and gate nothing. |
| 12. User-facing / operational impact | A signed release whose migrations fail on customer PostgreSQL databases can ship, and so can a chart that fails kubeconform. A signed provenance attestation makes such a release look vetted. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (longer pipeline wall-clock) |
| 19. Validation / regression test | No unit test applies (workflow change). Validate with `actionlint`, and with a dry-run tag in a fork on a commit whose migration fails on PostgreSQL: assert that `image`'s publishing steps and `release` do not run when test-postgres fails. |
| 20. Supporting evidence | ci.yml:286 `needs: build`; ci.yml:677 `needs: image` (both confirmed at HEAD). ci.yml:50-51 (test-postgres comment): "production runs on PostgreSQL, and this is what runs every Flyway migration against it". |

**14. Existing code excerpt**
```yaml
# ci.yml:284-286 (image)
    runs-on: ubuntu-latest
    timeout-minutes: 60
    needs: build
# ci.yml:676-677 (release)
    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && needs.image.outputs.release == 'true'
    needs: image
```
**15. Recommended remediation** - Make `image` need `[build, test-postgres, helm, release-bundle]`, or at least gate its publishing steps on them, and make `release` need the same jobs. Optionally keep the image *build and scan* parallel and move only push, sign and upload behind the gate.

**16. Proposed code change**
```yaml
  image:
    needs: [build, test-postgres, helm, release-bundle]
  ...
  release:
    needs: [image, test-postgres, helm, release-bundle]
```

### OPS-4: The audit JSONL file has no total size cap; `keep` counts days, not files; disk-full fails silently
| Field | Value |
|---|---|
| 1. ID | OPS-4 |
| 2. Title | The audit JSONL file has no total size cap; `keep` counts days, not files; disk-full fails silently |
| 3. Category | Logging / reliability |
| 4. Severity | Medium |
| 5. Confidence | High confidence (mechanism confirmed by reading the code and the logback bytecode; filling the volume depends on event volume) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditSinks.java:92-97, 123-143`<br>`src/main/java/com/winllc/certalert/audit/AuditHealthIndicator.java:34-58`<br>`deploy/helm/cert-alert/values.yaml:719-727`<br>`deploy/release/env.template:367-370` |
| 7. Class / method / plugin | `AuditSinks` (logback `SizeAndTimeBasedRollingPolicy`, `emit`); `AuditHealthIndicator`; logback `ResilientOutputStreamBase` |
| 8. Description | `SizeAndTimeBasedRollingPolicy.setMaxHistory(fileKeep)` counts *periods*, here days. Each day can hold any number of 100 MB segments, and there is no `setTotalSizeCap`. The docs say "rotated files kept" (values.yaml:722; env.template:369 "How many rotated files to keep"). The default Helm audit PVC is 1Gi; the release bundle writes to a host volume. When the disk fills, logback's `ResilientOutputStreamBase.write` catches the IOException (`postIOFailure`) and `audit.info(line)` returns normally, so `emit()` marks the file output `delivered`. `AuditHealthIndicator` only checks permission bits (`Files.isWritable`), so readiness and the admin outputs page stay UP or "delivered". |
| 9. Root cause | The time-based maxHistory was assumed to be a file count, and there is no size cap or free-space check. |
| 10. Conditions to reproduce | `audit.file.enabled=true` with persistence at 1Gi and keep 30. Generate more than about 35 MB of audit lines a day, or a burst day of several 100 MB segments. The volume fills, and lines stop reaching the file while the status stays green. |
| 11. Affected execution path | `AuditSinks.emit` → `audit.info(line)` → logback RollingFileAppender → IOException swallowed by `ResilientOutputStreamBase` → `file.delivered(lastSeq, now)` → AuditHealthIndicator `Files.isWritable` → UP. |
| 12. User-facing / operational impact | A SIEM tailing the file silently misses events. The database still holds the trail: retention uses only the Splunk and syslog cursors (AuditDeliveryService:135-141), so the DB copy is not pruned because of this. On the release bundle, the host volume can fill the disk shared with PostgreSQL. |
| 13. Behaviour under increased load | The volume fills faster as audit volume grows (sign-ins, API calls, denials). Each busy day adds 100 MB segments without bound, so time-to-full shrinks with load, and the failure is silent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | **AuditSinksTest** (create): assert the configured rolling policy has a `totalSizeCap`. **AuditHealthIndicatorTest** (extend): with a mocked `FileStore` reporting no usable space, or an appender that has recorded an IO failure, assert health is DOWN or the output status records an error. |
| 20. Supporting evidence | Excerpts below (confirmed at HEAD). |

**14. Existing code excerpt**
```java
// AuditSinks.java:96-97
policy.setMaxFileSize(FileSize.valueOf("100MB"));
policy.setMaxHistory(Math.max(1, properties.getFileKeep()));
// AuditSinks.java:131-139
for (String line : lines) {
    audit.info(line);
}
...
if (file.enabled) {
    file.delivered(lastSeq, now);
}
// AuditHealthIndicator.java:42-44
Files.isRegularFile(path) && Files.isWritable(path)
```
**15. Recommended remediation** - Add `policy.setTotalSizeCap(...)`, exposed for example as `ENS_AUDIT_FILE_MAX_TOTAL`, with a default below the 1Gi PVC. Document `keep` as days. Make the health check look at the appender's state, for example a logback StatusListener for `IO failure`, or `FileStore.getUsableSpace()` against a threshold.

**16. Proposed code change**
```java
policy.setMaxFileSize(FileSize.valueOf("100MB"));
policy.setMaxHistory(Math.max(1, properties.getFileKeep()));          // days
policy.setTotalSizeCap(FileSize.valueOf(properties.getFileMaxTotal())); // e.g. "800MB" by default
// AuditHealthIndicator
long free = Files.getFileStore(path).getUsableSpace();
if (free < properties.getFileMinFreeBytes() || sinks.fileWriteFailed()) {
    return Health.down().withDetail("audit-file", "not writable or out of space").build();
}
```

### OPS-5: The release bundle's compose file sets no memory limit and no stop grace period
| Field | Value |
|---|---|
| 1. ID | OPS-5 |
| 2. Title | The release bundle's compose file sets no memory limit and no stop grace period |
| 3. Category | Reliability / runtime configuration |
| 4. Severity | Low |
| 5. Confidence | High confidence (configuration confirmed; consequences Potential) |
| 6. Location (file:lines) | `deploy/release/docker-compose.yml:52-130` (cert-alert service: no `mem_limit`, `deploy.resources` or `stop_grace_period`)<br>`deploy/release/env.template:352-357` |
| 7. Class / method / plugin | Release bundle compose service `cert-alert` |
| 8. Description | env.template says "The default sizes the heap to 75% of the container's memory limit", but no limit is set, so the JVM sizes MaxHeap to 75% of *host* RAM, next to PostgreSQL on the same host. The Docker and Podman stop timeout defaults to 10 s, while Spring's graceful phase is 30 s (application.yml:134 and :5-7). |
| 9. Root cause | Compose runtime limits were never set, and the Kubernetes values (`terminationGracePeriodSeconds: 45`) were not mirrored. |
| 10. Conditions to reproduce | `./install.sh` on an 8 GB host gives a heap that may grow to about 6 GB. `./upgrade.sh` or `compose down` while a sweep runs sends SIGKILL after 10 s. |
| 11. Affected execution path | Compose start → JVM `-XX:MaxRAMPercentage=75.0` with no cgroup limit → heap sized from host RAM. Compose stop → SIGTERM → 10 s → SIGKILL during Spring's 30 s graceful phase. |
| 12. User-facing / operational impact | Under memory pressure the host OOM killer may pick PostgreSQL (Potential). A SIGKILL while holding a ShedLock leaves that job blocked for up to `lock-at-most-for` 10m (application.yml:470-473), and in-flight requests are cut. |
| 13. Behaviour under increased load | Heap growth under load (large sweeps, exports) is bounded only by host RAM, so memory contention with PostgreSQL grows with load. A busier instance is also more likely to be mid-job when SIGKILL arrives. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | Extend **test-release-scripts.sh** or **check-release-bundle.sh**: render the bundle's compose file (`docker compose config`) and assert the cert-alert service has `mem_limit` and `stop_grace_period: 45s`. |
| 20. Supporting evidence | env.template:352: `# JVM options. The default sizes the heap to 75% of the container's memory limit.` The compose app service has `healthcheck` (lines 116-125) and `logging: *logging` (line 130), but no memory or stop settings. |

**14. Existing code excerpt**
```yaml
# deploy/release/docker-compose.yml:116-125 (the service ends with healthcheck and logging; no limits)
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://localhost:8080/livez || curl -fsSk https://localhost:8080/livez"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 120s
```
**15. Recommended remediation** - Add `mem_limit: ${CERT_ALERT_MEMORY:-2g}` (podman-compose supports `mem_limit`) and `stop_grace_period: 45s` to the app service. Optionally add a memory limit to postgres, and fix the env.template wording.

**16. Proposed code change**
```yaml
  cert-alert:
    ...
    mem_limit: ${CERT_ALERT_MEMORY:-2g}
    stop_grace_period: 45s
```

### OPS-6: docker-compose.yml calls itself "Postgres-backed" but runs on H2 in the container's writable layer
| Field | Value |
|---|---|
| 1. ID | OPS-6 |
| 2. Title | docker-compose.yml calls itself "Postgres-backed" but runs on H2 in the container's writable layer |
| 3. Category | Runtime configuration (contributor and evaluation stack) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `docker-compose.yml:1, 100-101`<br>`src/main/resources/application.yml:8-14`<br>`Dockerfile:143` (`/app/data` is not a VOLUME; only `/var/lib/ens` at :170 and `/var/log/ens` at :175 are)<br>`README.md:382-390` |
| 7. Class / method / plugin | Source-tree compose file; default datasource in application.yml |
| 8. Description | `SPRING_PROFILES_ACTIVE: postgres` is commented out (commit 63d26ae, 2026-09-30, "Comment out SPRING_PROFILES_ACTIVE in docker-compose", no rationale). The default datasource is hard-coded `jdbc:h2:file:./data/cert-alert;...;AUTO_SERVER=TRUE`, which does not read `CERT_ALERT_DB_URL`, so the `CERT_ALERT_DB_*` variables are ignored. The postgres service starts and nothing uses it. AUTO_SERVER also starts an H2 TCP server bound to all interfaces on a random port (`-tcpAllowOthers -tcpDaemon -key`), guarded by a random key in the lock file. |
| 9. Root cause | A profile line was commented out without the comment or README being updated. |
| 10. Conditions to reproduce | Run `docker compose up --build`, then rebuild or recreate the container. |
| 11. Affected execution path | Compose → app container without the postgres profile → application.yml default H2 file datasource under `./data` in the writable layer. |
| 12. User-facing / operational impact | Everything the app keeps in its database is lost on every recreate: the certificate cache, the audit trail, job runs, and (since V25) the license state and installation id. Contributors who think they are exercising PostgreSQL are exercising H2. README.md:283-286 scopes this file to contributors, hence Low. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A CI step (or a check-release-bundle-style script): `docker compose config` on the source-tree compose file and assert `SPRING_PROFILES_ACTIVE` resolves to a value containing `postgres` for the app service. |
| 20. Supporting evidence | docker-compose.yml:1 `# A Postgres-backed run of cert-alert ...`; :100 `# SPRING_PROFILES_ACTIVE: postgres`; :101 `CERT_ALERT_DB_URL: jdbc:postgresql://postgres:5432/certalert`. application.yml:11 `url: jdbc:h2:file:./data/cert-alert;DB_CLOSE_DELAY=-1;AUTO_SERVER=TRUE`. README.md:387-389 says three services come up, including PostgreSQL. |

**14. Existing code excerpt**
```yaml
# docker-compose.yml:1, :99-101
# A Postgres-backed run of cert-alert with a directory to scrape, for trying the image out.
    environment:
     # SPRING_PROFILES_ACTIVE: postgres
      CERT_ALERT_DB_URL: jdbc:postgresql://postgres:5432/certalert
```
**15. Recommended remediation** - Uncomment the profile line. Separately, consider dropping `AUTO_SERVER=TRUE` from the base default: nothing in-tree needs a second process opening the file, and the default would then not open a network listener.

**16. Proposed code change**
```yaml
    environment:
      SPRING_PROFILES_ACTIVE: postgres
      CERT_ALERT_DB_URL: jdbc:postgresql://postgres:5432/certalert
```
```yaml
# application.yml
    url: jdbc:h2:file:./data/cert-alert;DB_CLOSE_DELAY=-1
```

### OPS-7: With an audit file on a PVC and more than one replica, every pod mounts the same ReadWriteOnce claim and writes the same file
| Field | Value |
|---|---|
| 1. ID | OPS-7 |
| 2. Title | With an audit file on a PVC and more than one replica, every pod mounts the same ReadWriteOnce claim and writes the same file |
| 3. Category | Multi-instance / deployment |
| 4. Severity | Low |
| 5. Confidence | High confidence (from reading the templates; runtime behaviour needs validation) |
| 6. Location (file:lines) | `deploy/helm/cert-alert/templates/pvc.yaml` (audit claim, `accessModes` from values: `[ReadWriteOnce]`)<br>`deploy/helm/cert-alert/templates/deployment.yaml:222-223, 288-293`<br>`deploy/helm/cert-alert/templates/_helpers.tpl:338-349` (`cert-alert.validate`; no audit check) |
| 7. Class / method / plugin | Helm chart: audit PVC, Deployment volumes, `cert-alert.validate` |
| 8. Description | One claim (`<fullname>-audit`) is shared by all replicas, each writing and rolling `/var/log/ens/certalert/audit.jsonl`. Validation refuses memory sessions and an RWO license volume above one replica, but says nothing about the audit volume. |
| 9. Root cause | A per-pod resource is modelled as a shared Deployment volume. |
| 10. Conditions to reproduce | Set `replicaCount: 2`, `audit.file.enabled: true` and `audit.file.persistence.enabled: true`. With pods on different nodes, the RWO Multi-Attach error leaves the second pod stuck in ContainerCreating, and a rolling update with `maxSurge: 1, maxUnavailable: 0` stalls. With pods on the same node, two logback processes roll the same file and lines can be lost. |
| 11. Affected execution path | `helm install/upgrade` → Deployment with `persistentVolumeClaim: claimName: {{ include "cert-alert.auditClaimName" . }}` → every pod mounts the same RWO claim. |
| 12. User-facing / operational impact | A stalled rollout, or a corrupted or incomplete audit file. |
| 13. Behaviour under increased load | Scaling out under load (more replicas) is exactly what triggers it. The more events each replica writes, the more interleaving and rolling collisions on the shared file. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A Helm CI values file `deploy/helm/cert-alert/ci/audit-pvc-replicas-fail.yaml` with `replicaCount: 2`, `audit.file.enabled: true` and `audit.file.persistence.enabled: true`. Assert `helm template` fails with the new validation message. |
| 20. Supporting evidence | pvc.yaml: `{{- if and .Values.audit.file.enabled .Values.audit.file.persistence.enabled (not .Values.audit.file.persistence.existingClaim) }}` … `accessModes: {{- toYaml .Values.audit.file.persistence.accessModes ...}}`. deployment.yaml:290-291: `persistentVolumeClaim:` / `claimName: {{ include "cert-alert.auditClaimName" . }}`. |

**14. Existing code excerpt**
```yaml
# deployment.yaml:290-291
          persistentVolumeClaim:
            claimName: {{ include "cert-alert.auditClaimName" . }}
```
**15. Recommended remediation** - In `cert-alert.validate`, fail when `replicaCount > 1` and audit file persistence is on, or document stdout or emptyDir for HA. Alternatively, put the pod name in the file name (`audit-$(POD_NAME).jsonl`) on an RWX volume.

**16. Proposed code change**
```yaml
{{- if and (gt (int .Values.replicaCount) 1) .Values.audit.file.enabled .Values.audit.file.persistence.enabled }}
{{- fail "audit.file.persistence is one ReadWriteOnce claim shared by every pod: with replicaCount above 1 use the stdout output, an emptyDir, or a per-pod file on a ReadWriteMany volume" }}
{{- end }}
```

### OPS-9: The dev profile and its sample directory ship in the production jar, contrary to the comment and README
| Field | Value |
|---|---|
| 1. ID | OPS-9 |
| 2. Title | The dev profile and its sample directory ship in the production jar, contrary to the comment and README |
| 3. Category | Production-inappropriate defaults / misconfiguration hazard |
| 4. Severity | Low |
| 5. Confidence | Confirmed that they ship; harm needs a misconfiguration |
| 6. Location (file:lines) | `src/main/resources/application-dev.yml:6-8, 17, 22-34`<br>`src/main/resources/dev-directory.ldif`<br>`build.gradle.kts:113-118` (`implementation("com.unboundid:unboundid-ldapsdk")`)<br>`README.md:283-288` |
| 7. Class / method / plugin | Spring profile `dev`; embedded UnboundID LDAP; Gradle `bootJar` |
| 8. Description | The comment says "The in-memory server and its fixture never reach the built jar". But the LDIF is in `src/main/resources` and unboundid is an `implementation` dependency, so `SPRING_PROFILES_ACTIVE=dev,postgres` works in the production image. That combination turns on: an embedded LDAP on port 18389 holding the fixture, in which every account shares one well-known password and one account is an administrator; actuator exposure `*`, which includes env and heapdump (behind ADMIN); `show-details: always`; and the H2 console. |
| 9. Root cause | Dev-only resources live in the main source set. |
| 10. Conditions to reproduce | Start the production image with `SPRING_PROFILES_ACTIVE=dev,postgres`. |
| 11. Affected execution path | Spring profile activation → application-dev.yml → embedded LDAP from `classpath:dev-directory.ldif` and actuator `include: "*"`. |
| 12. User-facing / operational impact | One wrong profile string in production gives a well-known administrator login and full actuator exposure. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (the demo uses unboundid separately) |
| 19. Validation / regression test | **BootJarContentTest** (create; or a Gradle check task): open the built boot jar and assert `BOOT-INF/classes/application-dev.yml` and `BOOT-INF/classes/dev-directory.ldif` are absent. |
| 20. Supporting evidence | application-dev.yml:7 `# The in-memory server and its fixture never reach the built jar.`; :17 `ldif: classpath:dev-directory.ldif`; :31 `include: "*"` (confirmed at HEAD). |

**14. Existing code excerpt**
```yaml
# application-dev.yml:6-7, :17, :29-31
  # An embedded sample directory, so the UI can be worked on without a real LDAP server.
  # The in-memory server and its fixture never reach the built jar. ...
      ldif: classpath:dev-directory.ldif
    web:
      exposure:
        include: "*"
```
**15. Recommended remediation** - Move application-dev.yml and dev-directory.ldif to a `src/dev/resources` source set that is added only to `bootRun`, or exclude them from `bootJar`. Optionally have a SecurityOffGuard-style startup check refuse `dev` together with `postgres`.

**16. Proposed code change**
```kotlin
// build.gradle.kts
tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    exclude("application-dev.yml", "dev-directory.ldif")
}
```

### OPS-11: The embedded-database password is regenerated on every render without cluster access (helm template, Argo CD)
| Field | Value |
|---|---|
| 1. ID | OPS-11 |
| 2. Title | The embedded-database password is regenerated on every render without cluster access (helm template, Argo CD) |
| 3. Category | Deployment correctness (evaluation-only embedded DB) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `deploy/helm/cert-alert/templates/_helpers.tpl:196-208` (`cert-alert.db.password`)<br>`deploy/helm/cert-alert/templates/secret.yaml:3-4`<br>Compare `_helpers.tpl:227-240` (webhook key, guarded with `.Release.IsInstall (include "cert-alert.clusterVisible" .)`) |
| 7. Class / method / plugin | Helm helper `cert-alert.db.password`; `lookup`; `randAlphaNum` |
| 8. Description | When `lookup` returns nothing, as under `helm template` and Argo CD, `randAlphaNum 32` gives a new password on every sync. PostgreSQL keeps its initdb password, and `checksum/secret` (deployment.yaml:52, postgresql.yaml:59) changes on every sync. values.yaml:397-398 says a random password is "generated once and kept across upgrades", without the Argo CD caveat that README.md:3508 gives for the webhook key. |
| 9. Root cause | The helper has no guard for renders without cluster access, unlike the webhook-key helper. |
| 10. Conditions to reproduce | Deploy with Argo CD (or `helm template`) with the embedded database enabled and no `database.password` or `existingSecret`. Sync twice. |
| 11. Affected execution path | Render → `cert-alert.db.password` → `lookup` returns nothing → `randAlphaNum 32` → new Secret value and new `checksum/secret` → pods roll and authenticate with a password PostgreSQL does not have. |
| 12. User-facing / operational impact | After the first Argo sync, the app cannot authenticate to the embedded DB, and pods roll on every sync. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A Helm CI case (values file under `deploy/helm/cert-alert/ci/`) with the embedded database enabled and no password, rendered with `helm template`. Assert it fails with a clear message asking for `database.password` or `existingSecret`. |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD). |

**14. Existing code excerpt**
```yaml
{{- /* _helpers.tpl:201-206 */ -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "cert-alert.secretName" .) -}}
{{- if and $existing $existing.data (hasKey $existing.data "db-password") -}}
{{- index $existing.data "db-password" | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
```
**15. Recommended remediation** - Mirror the webhook-key guard: generate only on install when the cluster is visible, otherwise `fail` and ask for `database.password` or `existingSecret`. Document it.

**16. Proposed code change**
```yaml
{{- else if and .Release.IsInstall (include "cert-alert.clusterVisible" .) -}}
{{- randAlphaNum 32 -}}
{{- else -}}
{{- fail "database.password (or database.existingSecret) is required when rendering without cluster access (helm template, Argo CD)" -}}
{{- end -}}
```

### OPS-13: The image HEALTHCHECK is HTTP-only, and the bundle installer's wait is shorter than a long first migration
| Field | Value |
|---|---|
| 1. ID | OPS-13 |
| 2. Title | The image HEALTHCHECK is HTTP-only, and the bundle installer's wait is shorter than a long first migration |
| 3. Category | Runtime configuration (non-Kubernetes runs) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `Dockerfile:189-190`<br>`deploy/release/install.sh:383-413`<br>`deploy/release/docker-compose.yml:116-125` |
| 7. Class / method / plugin | Docker `HEALTHCHECK`; bundle `install.sh` wait loop; compose `healthcheck` |
| 8. Description | `curl -fsS "http://localhost:${SERVER_PORT}/livez"` always fails when `CERT_ALERT_TLS_ENABLED=true`, because 8080 then serves HTTPS. A plain `docker run`, or the source compose, therefore shows the container as unhealthy forever; the bundle's own healthcheck already falls back to https. In the bundle, the healthcheck has `start_period: 120s` and 3 × 30 s retries, so Docker marks the container unhealthy about 210 s into a start that has not finished. install.sh's `seq 1 60` × 5 s loop then `die`s with "did not become healthy" during a long Flyway migration on upgrade, while the container keeps migrating. Helm allows 10 minutes (values.yaml:131-136). |
| 9. Root cause | The image healthcheck ignores TLS, and the bundle's start period and installer wait are shorter than Helm's migration allowance. |
| 10. Conditions to reproduce | Run the image with `CERT_ALERT_TLS_ENABLED=true`; or upgrade a bundle install whose Flyway migration takes longer than about 300 s. |
| 11. Affected execution path | Docker HEALTHCHECK → plain-HTTP curl against an HTTPS port → fail. Upgrade → install.sh wait loop (60 × 5 s) → `die` while the container is still `starting`/migrating. |
| 12. User-facing / operational impact | False unhealthy status with TLS. An upgrade on a large database reports failure while it is still migrating, and an operator may restore or roll back mid-migration. |
| 13. Behaviour under increased load | Migration time grows with database size, so larger installations are the ones that hit the installer's timeout. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | **test-release-scripts.sh** (extend): simulate a container that stays `starting` for more than 300 s, then turns healthy. Assert install.sh keeps waiting and succeeds. Separately, assert the image HEALTHCHECK command contains the https fallback. |
| 20. Supporting evidence | Dockerfile:190 `CMD curl -fsS "http://localhost:${SERVER_PORT}/livez" \|\| exit 1`; install.sh:383 `for _ in $(seq 1 60); do`; compose:125 `start_period: 120s` (all confirmed at HEAD). |

**14. Existing code excerpt**
```dockerfile
# Dockerfile:189-190
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS "http://localhost:${SERVER_PORT}/livez" || exit 1
```
```sh
# install.sh:383
for _ in $(seq 1 60); do
```
**15. Recommended remediation** - Use the bundle's `http || https -k` form in the image. Raise `start_period` to 600s to match Helm, and make install.sh keep waiting while the status is `starting`.

**16. Proposed code change**
```dockerfile
HEALTHCHECK --interval=30s --timeout=5s --start-period=600s --retries=3 \
    CMD curl -fsS "http://localhost:${SERVER_PORT}/livez" || curl -fsSk "https://localhost:${SERVER_PORT}/livez" || exit 1
```
```sh
# install.sh: keep waiting while Docker still reports "starting"
while [ "$(container_health "$id")" = "starting" ]; do sleep 5; done
```

### OPS-14: The 389ds stand-in breaks on service passwords containing `|`, `&` or `\`
| Field | Value |
|---|---|
| 1. ID | OPS-14 |
| 2. Title | The 389ds stand-in breaks on service passwords containing `\|`, `&` or `\` |
| 3. Category | Dev and demo tooling robustness |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `docker/389ds/entrypoint.sh:109` |
| 7. Class / method / plugin | 389ds stand-in entrypoint (`sed` substitution into the bootstrap LDIF) |
| 8. Description | The service password is placed raw into a sed replacement, so `\|` ends the expression, `&` inserts the matched text, and `\` starts an escape. |
| 9. Root cause | Unescaped user input in a sed replacement string. |
| 10. Conditions to reproduce | Bootstrap the 389ds stand-in with a service password containing `&` (or `\|` or `\`). |
| 11. Affected execution path | Container start → entrypoint.sh:109 `sed "s\|@SERVICE_PASSWORD@\|$SERVICE_PASSWORD\|"` → garbled `$LOADED` LDIF, or a sed error. |
| 12. User-facing / operational impact | The demo directory bootstraps with a wrong or garbled password, or sed fails. Demo only. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | A bootstrap test of the 389ds image with a service password containing `&`, `\|` and `\`. Assert a bind with that password succeeds against the started container (or that the generated LDIF contains the password verbatim). |
| 20. Supporting evidence | Excerpt below (confirmed at HEAD). |

**14. Existing code excerpt**
```sh
# docker/389ds/entrypoint.sh:109
sed "s|@SERVICE_PASSWORD@|$SERVICE_PASSWORD|" "$BOOTSTRAP/00-base.ldif" > "$LOADED"
```
**15. Recommended remediation** - Escape the replacement, or substitute with awk or envsubst.

**16. Proposed code change**
```sh
escaped=$(printf '%s' "$SERVICE_PASSWORD" | sed 's/[|&\\]/\\&/g')
sed "s|@SERVICE_PASSWORD@|$escaped|" "$BOOTSTRAP/00-base.ldif" > "$LOADED"
```

### OPS-15: Informational deployment items: expired .trivyignore entries, unverified pinned overrides, Helm defaults, pool sizing
| Field | Value |
|---|---|
| 1. ID | OPS-15 |
| 2. Title | Informational deployment items: expired .trivyignore entries, unverified pinned overrides, Helm defaults, pool sizing |
| 3. Category | Supply chain / configuration |
| 4. Severity | Informational |
| 5. Confidence | Confirmed (configuration); CVE applicability requires a scanner run |
| 6. Location (file:lines) | `.trivyignore:12-14` (and the 14 entries expiring 2026-12-15)<br>`build.gradle.kts` (pinned overrides)<br>`deploy/helm/cert-alert/templates/deployment.yaml:267-268`<br>`deploy/helm/cert-alert/values.yaml:929-953`<br>`src/main/resources/application-postgres.yml:15` |
| 7. Class / method / plugin | Trivy ignore list; Gradle dependency overrides; Helm chart defaults; Hikari pool |
| 8. Description | - **.trivyignore:** CVE-2026-103111, -86145 and -89161 have `exp:2026-11-17`, which is already past (the audit date is 2026-12-12). Fourteen more expire 2026-12-15. By design, Trivy stops ignoring them and the image job fails until they are re-assessed. Whether they still apply requires a scanner run.<br>- **Pinned overrides** in build.gradle.kts (Tomcat 11.0.27, jackson-bom 3.1.7, jackson-2-bom 2.21.8, guava 33.7.2-jre, Bouncy Castle 1.86): the CVE justifications in the comments could not be verified offline, so they require a scanner run. They need re-checking on every Spring Boot bump, since they override the BOM.<br>- **Other dependency notes:** `com.h2database:h2` is runtimeOnly in the production jar (needed for the default and demo datasource). The `bcpkix` test dependency duplicates the implementation one. The Shibboleth repository uses `includeGroup` filtering rather than `exclusiveContent`.<br>- **Helm defaults:** the `/tmp` emptyDir has no `sizeLimit`. `networkPolicy.enabled: false` by default, with egress `0.0.0.0/0` when on. There is no CPU limit, so the JVM and its pools size to the node's CPU count. The metrics port 9090 serves Prometheus without authentication and is exposed through the Service to the whole cluster when NetworkPolicy is off.<br>- **Pool sizing:** Hikari 10 is shared by 200 Tomcat threads, 8 scheduler threads, 2 manual-run workers, the outboxes and the audit writer. The comments document this. It is tight for a busy replica and makes OPS-1 easy to trigger.<br>- **AuditProperties** has a code default cron of `"0 30 3 * * SUN"`, but application.yml overrides it to daily. That is harmless but misleading. |
| 9. Root cause | Time-boxed scanner exceptions and manual version pins need periodic re-assessment; chart defaults favour simplicity over isolation. |
| 10. Conditions to reproduce | Run the image job's Trivy scan after 2026-11-17 (and again after 2026-12-15). |
| 11. Affected execution path | CI `image` job → Trivy with `.trivyignore` → expired entries no longer ignored → job fails if the CVEs still apply. |
| 12. User-facing / operational impact | The release pipeline can start failing on the scan with no code change. The other items are hardening and documentation points. |
| 13. Behaviour under increased load | Only the pool-sizing item is load-related: with 10 connections shared by every request and job thread, pool waits grow with concurrency (see OPS-1). |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Re-run Trivy against the image (the image job's scan, or `trivy image` locally) after re-assessing each expired entry, and record the outcome per CVE. Add a CI lint step that fails when any `.trivyignore` `exp:` date is in the past, so expiry is noticed before the scan breaks. |
| 20. Supporting evidence | `.trivyignore:12-14` read at HEAD: the three CVEs above with `exp:2026-11-17`. A count of `2026-12-15` in `.trivyignore` returns 14. |

**14. Existing code excerpt**
```text
# .trivyignore:12-14
CVE-2026-103111 exp:2026-11-17
CVE-2026-86145 exp:2026-11-17
CVE-2026-89161 exp:2026-11-17
```
**15. Recommended remediation** - Re-assess the expired and soon-to-expire `.trivyignore` entries with a current scanner run, and either fix (upgrade) or renew them with a recorded justification. Re-verify the pinned overrides with a scanner on each Spring Boot bump. Consider a `/tmp` `sizeLimit`, NetworkPolicy on by default (or at least restricting the metrics port), and a CPU limit or `-XX:ActiveProcessorCount`.

**16. Proposed code change**
```yaml
# ci.yml, before the Trivy step
      - name: No expired .trivyignore entries
        run: |
          today=$(date -u +%F)
          if grep -oE 'exp:[0-9]{4}-[0-9]{2}-[0-9]{2}' .trivyignore | cut -d: -f2 | awk -v t="$today" '$0 < t {bad=1} END {exit !bad}'; then
            echo "expired .trivyignore entries: re-assess them"; exit 1
          fi
```

---

## Existing test failures

The baseline run, before any change, had **no failing tests**:

| Run | Passed | Failed | Skipped | Skipped tests |
|---|---|---|---|---|
| H2 (default test profile) | 1255 | 0 | 2 | `PostgresMigrationTest` (`CERT_ALERT_TEST_POSTGRES_URL` not set; see GEN-4) and `DevLdifGenerator` (by design) |
| PostgreSQL 16.15 | 1256 | 0 | 1 | `DevLdifGenerator` (by design) |

CI run 47578165122 on commit 6c83737 passed every job. As GEN-4 shows, PostgresMigrationTest is skipped in CI's test-postgres job as well, because that job does not set the variable. The lead ran it locally against PostgreSQL 16.15, and it passes.

---

## Cross-cutting root causes

These are restated from the consolidated register. Findings homed elsewhere are marked with their home document.

**Read-modify-write of whole entities without `@Version` / `@DynamicUpdate` (register item 4).**
Several services load a whole entity, change one field and save every column, with no optimistic-lock version. A concurrent writer's change is silently overwritten.
- DB-2 (also reported as PQX-4): `cached_certificate`, sweep vs refresh vs PQC classification.
- NOTIFY-2: email templates across replicas, with no base-version check on save.
- AUD-3: API-token revoke lost when `authenticate` rewrites the row (home: SECURITY_REPORT.md).
- DB-10: outbox status transitions rewrite multi-megabyte rows in full (home: PERFORMANCE_REPORT.md).

The individual fixes come from one family:
- Have each writer update only its own columns, with a targeted JPQL `update … where id = :id` or `@DynamicUpdate` (DB-2, AUD-3, DB-10).
- Or add a version check: `@Version` with a retry (DB-2), or a base version answered with 409 on conflict (NOTIFY-2).

**Global exception handler gaps (register item 5).**
WEB-1 makes ordinary client errors surface as HTTP 500 with an ERROR stack trace, instead of 400/404/409. The same gap turns the following into 500s with ERROR log lines:
- WEB-2 (home: SECURITY_REPORT.md)
- WEB-10
- PQX-11
- WEB-8
- WEB-7

WEB-1's fix maps unreadable bodies and type mismatches to 400, logged at DEBUG, and passes `ResponseStatusException` reasons through. That reduces the visible impact of the whole family. Each of the others still needs its own input bound or mapping, for example WEB-10's page bound (today `InvalidDataAccessApiUsageException`, "Page offset exceeds Integer.MAX_VALUE").

**DNs handled as strings instead of `LdapName` (register item 7).**
- SYNC-1: JNDI composite-name parsing of `/` and `\\`.
- SYNC-9: the new DN is split at the first raw comma.
- SYNC-8: the directory's spelling is stored instead of the configured base.

SYNC-1 and SYNC-7 (home: SECURITY_REPORT.md) compound: every modify of an entry whose DN contains `/` deletes it and its hand-entered data, with no audit record. The individual fixes share one approach:
- Parse DNs from data into `LdapName` (`LdapUtils.newLdapName`) and use the `Name` overloads (SYNC-1).
- Derive the new DN from the parsed parent plus the new RDN (SYNC-9).
- Key re-read entries to the DN the row already has (SYNC-8).

**Changelog cursor correctness (register item 8).**
Three defects all end in silent cache divergence while the UI reports the changelog as "Live":
- SYNC-3: the cursor is written before the recovery sweep runs.
- SYNC-4: a cursor ahead of the directory is never detected.
- SYNC-5: a failure to read the bounds is treated as "none published".

The individual fixes have one theme: never let the cursor or the status claim more than is known.
- Record the gap only after the recovery sweep succeeds (SYNC-3).
- Detect a cursor ahead of `bounds.last()` and treat it as a reset, with an "ahead" lag rather than 0 (SYNC-4).
- Let communication and authorisation errors from the bounds read propagate, and log a WARN while the bounds stay unknown (SYNC-5).
