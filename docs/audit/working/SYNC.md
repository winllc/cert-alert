## SYNC slice audit (read-only)

This was a read-only audit. I changed no project files and did not run Gradle. Throwaway reproductions are in <scratch>/SYNC/:
- Modrdn.java
- repro/LdapRepro.java, repro/LdapRepro2.java, repro/LdapRepro3.java (UnboundID in-memory directory with spring-ldap-core 4.1.1 from the Gradle cache)

All paths below are relative to src/main/java/com/winllc/certalert/ unless they start with src/ or README.md.

### Files reviewed
- **ldap/ (all 19):** ChangelogBounds, ChangelogConnection, ChangelogEntry, ChangelogProperties, DirectoryEntryConnection, DirectoryEntryMapper, DirectoryReadException, LdapAttributes, LdapCertificateStore, LdapChangelogClient, LdapDirectoryClient, LdapEntryReader, LdapProperties, LdapServerAttributes, LdapServerEntry, LdapUserEntry, OneEntry, ServerField, UserField.
- **scheduling/:** DirectoryJobScheduler, SchedulesOffNotice.
- **cluster/:** ClusterProperties, JobLocks, JobRun, JobRunController, JobRunView, JobRuns.
- **service/:**
  - Sync and changelog: DirectorySyncService, DirectoryPersistenceService, DirectoryChangeApplier, DirectoryPruneService, DirectorySyncResult, SyncRunRecorder, ChangelogConnector, ChangelogCursorStore.
  - Refresh and cleanup: CertificateRefreshService, CertificateRefreshPageProcessor, CertificateCleanupService, CertificateCleanupProcessor.
  - Certificates: CertificateParser, CertificateParseException, CertificateStatusEvaluator, CertificateFingerprints, CertificateAlgorithms, CertificateIssuance, SubjectAltNames.
  - Other: Credential, PublishedCertificates, DistinguishedNames, BatchOutcome.
- **Other code in scope:** alert/AlertDispatcher; config/CertAlertProperties, RiskProperties, CredentialProperties, ClockConfig.
- **Read for context:**
  - Code: domain/CachedCertificate, domain/ChangelogCursor, domain/DirectoryEntry, domain/SyncJob; repository/CachedCertificateRepository, DirectoryUserRepository, DirectoryServerRepository; audit/JobAudit; service/ServerAttributeService (the caller of LdapServerAttributes.reread).
  - Config and schema: src/main/resources/application.yml, application-postgres.yml, db/migration V1, V3, V6, V8.
  - Docs: the README.md sections "Following the changelog", "Durability", "How the sync works", "The scheduled jobs", "High availability", "Removing what should not still be published", "The audit trail".
- **Library bytecode:** spring-ldap-core 4.1.1 (PagedResultsDirContextProcessor) and shedlock JdbcTemplateLockProvider 7.10.1 (the extend and unlock SQL), inspected with javap.

### Findings

#### SYNC-1: DNs are passed to LdapTemplate as Strings and parsed as JNDI composite names. Entries whose DN contains "/" or "\\" get deleted from the cache on every changelog change, and cleanup and attribute edits never reach them
- Category: Bug
- Severity: High | Confidence: Confirmed
- Location:
  - ldap/LdapEntryReader.java:84-91 (readOne; used by DirectoryChangeApplier through readUser and readServer)
  - service/DirectoryChangeApplier.java:120-142 (reread falls through to `removed(dn)`) and 145-167 (removed)
  - ldap/ChangelogConnection.java:48-49
  - ldap/LdapCertificateStore.java:53 (read) and 88 (remove), used by service/CertificateCleanupProcessor.java:154-160
  - ldap/LdapServerAttributes.java:64-65 (read), 94 (replace), 104-105 (reread)
- Problem:
  - `LdapTemplate.search(String, ...)` and `modifyAttributes(String, ...)` parse the String as a JNDI composite name. In that syntax "/" separates components and "\" is an escape character.
  - The sweep stores the correct DN, taken from `getNameInNamespace()`. Re-reading that same DN as a String breaks it apart: `cn=web/01,ou=servers,...` becomes a lookup of base `cn=web`.
  - On the changelog connection, NameNotFound is deliberately ignored, so the read comes back empty. DirectoryChangeApplier reads an empty result as "gone or no longer matches" and deletes the cached row. The database cascade then removes its certificates and the hand-entered contacts, aliases and project memberships.
- Root cause: String DN overloads are used instead of `Name` (LdapName) overloads on a base-less context source.
- Reproduce / conditions:
  - Any person or server whose DN has "/" anywhere in it, for example `ou=R&D/Eng`, or a server named after a service principal such as `cn=HTTP/web01...`. An escaped backslash in an RDN also triggers it.
  - Reproduced in <scratch>/SYNC/repro/LdapRepro.java and LdapRepro2.java.
- Execution path:
  - Changelog side: ChangelogConnector.run -> pollOnce -> applyAndAdvance -> DirectoryChangeApplier.apply (ADD/MODIFY) -> reread -> LdapEntryReader.readUser/readServer -> readOne -> `ldapTemplate.search(dn, ...)` -> empty -> `removed(dn)` -> `deleteByDn`.
  - Cleanup side: CertificateCleanupProcessor -> LdapCertificateStore.read -> NameNotFoundException -> "no longer in the directory".
- Impact:
  - Every modify to such an entry deletes it from the cache, with no audit record (see SYNC-7). The next sweep re-adds it as new, so alert transitions in between are lost.
  - Hand-entered contacts, aliases and project memberships are lost permanently.
  - Certificate cleanup silently never removes revoked or expired certificates from these entries.
  - The server-attribute page cannot read or write them.
- Evidence:
  ```
  LdapEntryReader.java:84  List<T> found = ldapTemplate.search(dn, filter, controls, (ContextMapper<T>) ctx -> {
  LdapEntryReader.java:91  return found.isEmpty() ? Optional.empty() : Optional.ofNullable(found.getFirst());
  ChangelogConnection.java:49  this.template.setIgnoreNameNotFoundException(true);
  DirectoryChangeApplier.java:141  return removed(dn);
  DirectoryChangeApplier.java:150  count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
  LdapCertificateStore.java:88  template.modifyAttributes(dn, modifications);
  ```
  Repro output:
  ```
  sweep stores: [cn=web/01,ou=servers,dc=example,dc=test]
  re-read by string DN '...web/01...' FAILED: NameNotFoundException: ... base entry 'cn=web' does not exist
  re-read by LdapName 'cn=web/01,...': [cn=web/01,ou=servers,dc=example,dc=test]
  changelog-style re-read 'uid=alice,ou=R&D/Eng,dc=example,dc=test': EMPTY -> applier would delete it from the cache
  changelog-style re-read 'cn=back\\slash,ou=people,dc=example,dc=test': EMPTY
  ```
- Remediation: use the `Name` overloads everywhere a DN comes from data.
  ```java
  import org.springframework.ldap.support.LdapUtils;
  List<T> found = ldapTemplate.search(LdapUtils.newLdapName(dn), filter, controls, mapper);   // LdapEntryReader
  template.search(LdapUtils.newLdapName(dn), "(objectClass=*)", controls, mapper);            // LdapCertificateStore/LdapServerAttributes
  template.modifyAttributes(LdapUtils.newLdapName(dn), modifications);
  ```
- Effort: S | Regression risk: Low
- Test: In ChangelogConnectorTest (in-memory directory), add `uid=alice,ou=R&D/Eng,...` and a server `cn=HTTP/web01,...`. Sweep, modify each through LDAP, poll, and assert both rows still exist. Also run CertificateCleanupTest against the "/" DN and assert the certificate is removed.

#### SYNC-2: A sweep evaluates every certificate against its start time for the whole run, so it moves statuses backwards that the hourly refresh has already advanced. Alerts are duplicated and the history is false
- Category: Concurrency
- Severity: Medium | Confidence: High
- Location:
  - service/DirectorySyncService.java:75, 80, 83, 185-189
  - service/DirectoryPersistenceService.java:474-491, 501-513
  - domain/CachedCertificate.java:297-303
  - service/CertificateRefreshPageProcessor.java:82-100
  - scheduling/DirectoryJobScheduler.java:109-131
  - src/main/resources/application.yml:279-282
- Problem:
  - `now` for every batch of a sweep is the sweep's start time. The refresh job runs hourly at :15 under its own lock ("refresh", not "users" or "servers"), so it runs during sweeps and evaluates with the real current time.
  - Suppose a certificate crosses a threshold after the sweep started, and refresh then updates it. When the sweep reaches that entry, it re-evaluates with the older time and moves the status back: EXPIRED to EXPIRING_SOON, or EXPIRING_SOON to VALID.
  - EXPIRED to EXPIRING_SOON counts as an "alertable transition", so the sweep alerts about an already-expired certificate as "0 days" CRITICAL. EXPIRING_SOON to VALID clears lastAlertSeverity.
  - On the next refresh the status moves forward again and alerts again.
- Root cause: The sweep's start time serves two purposes: "seen at" (needed by markSynced and prune) and "evaluated at" (for status and alerts). There is also no guard against re-evaluating with an instant older than `cachedAt`. CachedCertificate has no `@Version`, so the concurrent update is not detected.
- Reproduce / conditions:
  - The users sweep starts at 02:00. A certificate's notAfter, or its 30-day mark, falls between 02:00 and 02:15. The refresh at 02:15 marks it. The sweep reaches that entry after 02:15.
  - The longer the sweep, the wider the window (every hour it spans), and the same applies to the 04:00 server sweep. At 100k+ entries a few certificates cross in each window every day.
- Execution path: DirectoryJobScheduler.syncUsers -> DirectorySyncService.run (startedAt) -> BatchCollector.flush -> write(now=startedAt) -> DirectoryPersistenceService.upsertUsers -> reconcileCertificates -> `evaluator.evaluate(notAfter, now)` -> updateStatus -> alertDispatcher.dispatch.
- Impact:
  - Duplicate alerts (EXPIRED alerted twice, WARNING re-sent).
  - A misleading "expires in 0 days" alert for an expired certificate.
  - Audit history shows "EXPIRED -> EXPIRING_SOON -> EXPIRED", stamped with the sweep's start time. Roll-up counts flicker.
- Evidence:
  ```
  DirectorySyncService.java:75  Instant startedAt = Instant.now(clock);
  DirectorySyncService.java:80  BatchCollector<T> collector = new BatchCollector<>(job, startedAt);
  DirectorySyncService.java:187 ? persistenceService.upsertUsers((List<LdapUserEntry>) entries, now, actor)
  DirectoryPersistenceService.java:475  CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), now);
  DirectoryPersistenceService.java:489  if (!isNew && current != previous && current.isAlertable()) {
  CachedCertificate.java:300-301  if (!status.isAlertable()) { this.lastAlertSeverity = null;
  CertificateRefreshPageProcessor.java:98  if (current.isAlertable()) {
  application.yml:282  refresh-cron: "0 15 * * * *"
  ```
- Remediation: keep `startedAt` for `markSynced`, and evaluate with a fresh instant for each batch. Never move a status back in time.
  ```java
  // DirectorySyncService.BatchCollector.write
  Instant evaluatedAt = Instant.now(clock);
  persistenceService.upsertUsers(entries, now /* seenAt */, evaluatedAt, actor);
  // DirectoryPersistenceService.reconcileCertificates
  Instant at = certificate.getCachedAt() != null && certificate.getCachedAt().isAfter(evaluatedAt)
          ? certificate.getCachedAt() : evaluatedAt;
  CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), at);
  ```
- Effort: S | Regression risk: Low
- Test:
  1. Start a sweep with a mutable clock at T. Pause it after the first batch.
  2. Advance the clock past a certificate's notAfter and run the refresh, which marks it EXPIRED and alerts.
  3. Resume the sweep.
  4. Assert the status is still EXPIRED, there is no second alert, and there is no "EXPIRED to EXPIRING_SOON" audit event.

#### SYNC-3: Gap recovery moves the cursor past the gap before the recovery sweep runs. If the sweep fails or is interrupted, the gap is forgotten and the cache stays quietly wrong
- Category: Reliability
- Severity: Medium | Confidence: High
- Location:
  - service/ChangelogConnector.java:341-355 (handleGap), 367-376 (fullSweep)
  - service/ChangelogCursorStore.java:74-78 (recordGap, REQUIRES_NEW)
  - domain/ChangelogCursor.java:119-122
- Problem:
  - `recordGap` commits `lastChangeNumber = first - 1` in its own transaction before `fullSweep` runs.
  - If either sweep throws, the next poll finds the cursor contiguous with the changelog: `hasGap` is false and nothing triggers another recovery. Throws include a directory error, LockLostException, size limit, interruption between sweeps, or shutdown during a multi-hour sweep.
  - The changes lost in the gap stay lost until the next scheduled sweep, or forever where schedules are off. README.md:3851-3854 promises otherwise: "that triggers a full sweep rather than carrying on quietly wrong".
- Root cause: The cursor is written before the work it represents. startFresh does it the right way round (lines 413-424: "the cursor is written after the import").
- Reproduce / conditions: Trim the changelog past the cursor. Make the server sweep fail, for example with a directory timeout, or restart the pod during the recovery. After restart the connector carries on from first-1 with no sweep.
- Execution path: pollOnce -> hasGap true -> handleGap -> cursorStore.recordGap (committed) -> fullSweep -> sweep -> JobAudit.run rethrows -> run loop catch -> backoff -> pollOnce -> hasGap false.
- Impact: Silent cache divergence. Missed deletes, certificate changes and alerts. `gapsDetected` says the gap was handled.
- Evidence:
  ```
  ChangelogConnector.java:347  cursorStore.recordGap(cursor.getId(), bounds.first());
  ChangelogConnector.java:351  fullSweep("Running a full sweep to recover from the changelog gap");
  ChangelogConnector.java:373  throw new IllegalStateException("Interrupted between sweeps");
  ChangelogCursor.java:121     this.lastChangeNumber = firstAvailableNumber - 1;
  ```
- Remediation:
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
- Effort: S | Regression risk: Low
- Test: In ChangelogGapTest, make `syncServers` throw once. Assert the cursor is unchanged and that the next poll runs the sweep again before advancing.

#### SYNC-4: A cursor ahead of the directory's lastChangeNumber is never detected. Following a reset or replaced changelog, or a failover to a server with its own numbering, the connector stalls silently and reports itself as live
- Category: Reliability
- Severity: Medium | Confidence: High
- Location:
  - ldap/LdapChangelogClient.java:109-111
  - service/ChangelogConnector.java:335-339 (hasGap)
  - domain/ChangelogCursor.java:103-108 (recordPoll clears lastError), 125-127 (lag)
  - ldap/ChangelogConnection.java:33 (`setUrls(connectionDetails.getUrls())`, no pooling)
- Problem:
  - When `lastAvailable <= afterChangeNumber`, readChanges returns an empty batch, and hasGap only checks `cursor < first - 1`.
  - If the directory's numbering restarts or is lower, the connector reads nothing until the new numbering catches up with the old cursor, then silently skips everything in between. Causes include a retro changelog re-initialised or restored from backup, or a different 389DS supplier, whose retro changelog numbers are local.
  - `lag()` clamps to 0 and every poll clears `lastError`, so the badge shows "Live".
  - With several `spring.ldap.urls` and unpooled connections, any connect failure on the first URL can move a poll to another server.
- Root cause: No check for `cursor > bounds.last()` and no notion of changelog identity.
- Reproduce / conditions: Cursor at 1,000,000. Point the connection at a server whose lastChangeNumber is 400,000, or re-initialise the changelog.
- Execution path: pollOnce -> hasGap false -> readChanges -> `lastAvailable <= afterChangeNumber` -> empty -> recordPoll (error cleared, lag 0).
- Impact: The cache stops following the directory for an unbounded time with no signal. Once numbering passes the old cursor, the intervening changes are skipped for good.
- Evidence:
  ```
  LdapChangelogClient.java:109-110  if (lastAvailable != null && lastAvailable <= afterChangeNumber) {
                                        return new Batch(List.of(), afterChangeNumber);
  ChangelogCursor.java:126  return lastAvailableNumber == null ? null : Math.max(0, lastAvailableNumber - lastChangeNumber);
  ```
- Remediation:
  ```java
  private boolean changelogReset(ChangelogCursor c, ChangelogBounds b) {
      return b.last() != null && c.getLastChangeNumber() > b.last();
  }
  // in pollOnce, before hasGap:
  if (changelogReset(cursor, bounds)) { log.error(...); handleGap(cursor, bounds, now); return 0; }
  ```
  Here handleGap should sweep and then reposition to `bounds.first()-1`, or to `last` under LATEST. Also expose a negative or "ahead" lag rather than clamping it.
- Effort: S | Regression risk: Low
- Test: With a cursor stored at N, make the in-memory changelog report a lastChangeNumber below N. Assert that a gap or reset is recorded and a sweep runs.

#### SYNC-5: Every failure to read the changelog bounds is treated as "the directory publishes none". The first start then positions at 0, and without bounds the connector stalls permanently on an empty window
- Category: Reliability
- Severity: Medium | Confidence: High
- Location:
  - ldap/LdapChangelogClient.java:48-68 (readBounds), 115-122 (null-bounds branch)
  - service/ChangelogConnector.java:420-425 (startFresh), 434-439 (startingPoint), 335-339 (hasGap requires cursor > 0)
- Problem:
  - `readBounds` catches every RuntimeException, including connection, timeout and authorisation failures, and logs it at DEBUG only.
  - On a first start, an UNKNOWN result writes a cursor of 0 even under `start-from: LATEST`. The next poll that does see bounds then either replays the entire retained changelog or moves to 500 and trips a gap, which runs a second full sweep. hasGap is also disabled while the cursor is 0.
  - Where bounds are not published at all, or the account cannot read them on the root DSE, an empty 500-number window never advances the cursor. That happens when numbering starts above `batch-size` after trimming, or when the configured filter selects no change in 500 consecutive numbers. The connector re-reads the same window forever with no error.
- Root cause: A transient failure is not distinguished from "not published", and without bounds there is no way to step over an empty window.
- Reproduce / conditions: Use a directory whose changelog has been trimmed past 500 and whose root DSE omits or denies `lastChangeNumber`. Or have the root-DSE read time out on the very first poll.
- Execution path: pollOnce -> readBounds -> catch -> UNKNOWN -> startFresh -> loadOrCreate(startingPoint = 0) -> readChanges(0, 500, null) -> window empty -> `Batch(empty, 0)` -> no passTo.
- Impact: A permanent silent stall (lag is null, no error), or a needless replay of millions of changes or an extra multi-hour sweep.
- Evidence:
  ```
  LdapChangelogClient.java:64-66  } catch (RuntimeException e) {
                                      log.debug("Directory published no change number bounds on the root DSE", e);
                                      return ChangelogBounds.UNKNOWN;
  LdapChangelogClient.java:121  return new Batch(window, window.isEmpty() ? afterChangeNumber : window.getLast().changeNumber());
  ChangelogConnector.java:438   return bounds.last() == null ? 0 : bounds.last();
  ```
- Remediation:
  - Catch only "attribute absent". Let communication or authorisation errors propagate so the loop backs off.
  - In startFresh, under LATEST with `bounds.last() == null`, throw instead of creating a cursor at 0, or find the highest number with a search.
  - In the null-bounds branch, when the window is empty, find the next existing number:
  ```java
  if (lastAvailable == null && window.isEmpty()) {
      List<ChangelogEntry> next = search("(changeNumber>=" + from + ")", 1); // count-limited probe
      if (!next.isEmpty() && next.getFirst().changeNumber() > to) return new Batch(List.of(), next.getFirst().changeNumber() - 1);
  }
  ```
  The probe relies on integer ordering. Log a WARN when bounds stay UNKNOWN.
- Effort: M | Regression risk: Medium
- Test: In ChangelogFirstRunTest, cover a root DSE without bounds and numbering starting at 10,000. Assert the cursor advances, and that a bounds read which throws on the first poll does not create a cursor at 0.

#### SYNC-6: JobLocks renewal retries only when the lock expires, and a hung renewal is never detected. One failed renewal usually aborts a multi-hour sweep, while a hung one lets two replicas run the same job
- Category: Concurrency
- Severity: Medium | Confidence: High
- Location: cluster/JobLocks.java:60-64 (single renewal thread shared by all locks), 78-82 (JdbcTemplate with no query timeout), 100-106 (ensureHeld), 186-222 (Held / renew). Same root cause in src/main/resources/application-postgres.yml:8-29 (no socketTimeout).
- Problem:
  - Renewal runs every `atMost/2`. After a renewal throws, the only retry is one period later, which is exactly when the DB `lock_until` runs out.
  - ShedLock's extend SQL requires `lock_until > now()`. The retry is therefore close to a coin flip even when the database is back, and on failure the lock is declared lost and the sweep stops at its next batch.
  - Separately, loss is only ever detected by the single renewal thread. If an extend call hangs (PostgreSQL JDBC socketTimeout defaults to 0, and no query timeout is set), `lost` is never set and every other lock's renewals queue behind it. `ensureHeld()` keeps passing after the lock has expired in the database, and another replica takes it, so both run the job.
- Root cause: The retry cadence equals the lock's remaining life. Liveness is checked only through the renewal thread's flag, never against the local deadline.
- Reproduce / conditions:
  - First case: a database failover or blip of a few seconds that coincides with a renewal during a long sweep.
  - Second case: a network partition that black-holes the renewal connection.
- Execution path: runScheduled -> Held(period = atMost/2) -> renew throws -> warn -> next renew at `until` -> extend gets 0 rows or throws -> lose. Or: renew blocks forever -> ensureHeld only checks `held.lost`.
- Impact: Aborted sweeps that have to be re-run, and with the changelog lock the poll fails. In the hang case, two replicas run the same sweep or changelog poll, giving duplicate inserts and duplicate alerts, which is exactly what the lock exists to prevent.
- Evidence:
  ```
  JobLocks.java:60   private final ScheduledExecutorService renewals = Executors.newSingleThreadScheduledExecutor(runnable -> {
  JobLocks.java:79   .withJdbcTemplate(new JdbcTemplate(dataSource))
  JobLocks.java:102  if (held.lost) {
  JobLocks.java:192  this.period = atMost.dividedBy(2);
  JobLocks.java:215-219  if (!now.isBefore(until)) { lose(...) } else { log.warn("... trying again in {}s ...", name, period.toSeconds(), ...
  ```
- Remediation:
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
- Effort: S | Regression risk: Low
- Test:
  - In ClusterJobsTest, use a LockProvider whose `extend` throws once and then succeeds. Assert the lock is not lost.
  - Use an `extend` that blocks. Assert `ensureHeld()` throws after `until`.

#### SYNC-7: Entries deleted by the changelog leave no audit record, and their hand-entered data goes immediately and unrecorded
- Category: Security
- Severity: Medium | Confidence: Confirmed
- Location: service/DirectoryChangeApplier.java:94-110 (apply: DELETE and MODRDN), 141, 145-167 (removed). Compare service/DirectoryPruneService.java:77-89 (ENTRY_PRUNED).
- Problem:
  - `removed()` bulk-deletes user and server rows with JPQL. Through ON DELETE CASCADE (V3, V6, V8) that also removes certificates, hand-added contacts, email aliases and project memberships.
  - It writes no AuditEvent. That covers an LDAP delete, every modrdn (the old name is always removed), an entry that stops matching the filter, and (because of SYNC-1) any "/" DN on every modify.
  - The prune does the same deletion with an ENTRY_PRUNED record and safety guards. README.md:3954 lists "every entry change" in the data category of the audit stream.
- Root cause: The changelog path was not given the audit step the prune has.
- Reproduce / conditions: Enable the changelog, delete or rename a cached entry in LDAP, then query `audit_event` for the subject. Only the earlier events exist and there is no deletion.
- Execution path: ChangelogConnector.applyAndAdvance -> DirectoryChangeApplier.apply(DELETE/MODRDN) -> removed -> `deleteByDn`.
- Impact: The audit trail cannot answer "where did this entry, its contacts or its project membership go". Combined with SYNC-1, data disappears repeatedly with no trace.
- Evidence:
  ```
  DirectoryChangeApplier.java:96   case DELETE -> removed(change.targetDn());
  DirectoryChangeApplier.java:100  Outcome removed = removed(change.targetDn());
  DirectoryChangeApplier.java:150  count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
  ```
  `grep audit service/DirectoryChangeApplier.java` finds nothing.
- Remediation: Inside the same `transaction.execute`, select id, dn and name for the names being deleted, then delete them, then record the events.
  ```java
  List<PrunableEntry> going = userRepository.findPrunableByDn(name) ...;
  int n = userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
  auditService.recordAll(going.stream().map(e -> AuditEvent.about(ref(e), AuditAction.ENTRY_REMOVED,
          "Deleted: the directory reported it %s".formatted(change.changeType()), now).by(AuditActors.CHANGELOG)).toList());
  ```
  Consider an UPDATE of the DN for MODRDN instead of delete plus insert, which would preserve hand-entered data.
- Effort: M | Regression risk: Low
- Test: Delete and rename an entry through LDAP, poll, and assert one removal audit event per deleted row with actor `changelog`.

#### SYNC-8: Refreshing a server after an attribute edit stores the directory's spelling of the base DN, creating a duplicate server row
- Category: Bug
- Severity: Low | Confidence: Confirmed
- Location:
  - ldap/LdapServerAttributes.java:101-113 (reread)
  - ldap/DirectoryEntryMapper.java:147
  - service/ServerAttributeService.java:262-267 (refreshCachedEntry)
  - Exact-match unique constraint at src/main/resources/db/migration/V1__create_directory_tables.sql:98
- Problem:
  - The sweep stores DNs under `spring.ldap.base` as configured. `reread` goes through the base-less DirectoryEntryConnection, and `getNameInNamespace()` returns the directory's own spelling.
  - ServerAttributeService passes that straight to `upsertServers`. `findAllByDnIn` matches exactly, so a second DirectoryServer row is inserted whenever the two spellings differ in case or spacing.
  - DirectoryChangeApplier.asTheSweepNamesIt exists to prevent this, and the README describes the same bug fixed for the changelog.
- Root cause: The reread result is not normalised with the sweep's naming.
- Reproduce / conditions: Set `spring.ldap.base=DC=Example,DC=Test` against a directory spelled `dc=example,dc=test`, then edit a managed server attribute. Repro output (LdapRepro3.java):
  ```
  sweep stores: [cn=web01,ou=servers,DC=Example,DC=Test]
  base-less re-read names: [cn=web01,ou=servers,dc=example,dc=test]  equal=false
  ```
- Execution path: ServerAttributeService (attribute write) -> refreshCachedEntry -> LdapServerAttributes.reread -> mapper.toServer (getNameInNamespace) -> persistence.upsertServers -> insert.
- Impact: A duplicate server in lists and searches, with its certificates alerted twice by refresh until the prune removes the row.
- Evidence:
  ```
  ServerAttributeService.java:264  LdapServerEntry entry = directory.reread(server.getDn());
  ServerAttributeService.java:266  persistence.upsertServers(List.of(entry), Instant.now(clock), actor);
  DirectoryEntryMapper.java:147    String dn = ctx.getNameInNamespace();
  ```
- Remediation: Re-key the entry to the DN the row already has.
  ```java
  LdapServerEntry e = directory.reread(server.getDn());
  if (e != null) persistence.upsertServers(List.of(new LdapServerEntry(server.getDn(), e.values(), e.serverPocs(), e.certificates())), ...);
  ```
  Alternatively, move asTheSweepNamesIt into a shared helper.
- Effort: S | Regression risk: Low
- Test: With a base spelled differently from the in-memory directory, edit an attribute and assert the directory_server count is unchanged.

#### SYNC-9: A modrdn on an entry whose RDN contains an escaped comma computes an invalid new DN, and the renamed entry vanishes until the next sweep
- Category: Bug
- Severity: Low | Confidence: Confirmed
- Location: ldap/ChangelogEntry.java:43-52 (effectiveDn); service/DirectoryChangeApplier.java:99-103
- Problem:
  - `effectiveDn` splits `targetDn` at the first raw comma, including an escaped `\,`.
  - The result is not a valid DN. `within()` rejects it, so the new name is never read, but the old row has already been deleted.
- Root cause: String splitting instead of LdapName parsing.
- Reproduce / conditions: Rename `cn=Smith\, John,ou=people,...` to `cn=Smith\, Jane` without a newSuperior. Output of Modrdn.java:
  ```
  effective = cn=Smith\, Jane, John,ou=people,dc=example,dc=test
  parse failed: javax.naming.InvalidNameException: Invalid name: ...
  ```
- Execution path: DirectoryChangeApplier.apply(MODRDN) -> removed(old) -> reread(effectiveDn()) -> LdapEntryReader.within -> InvalidNameException -> ignored.
- Impact: The renamed person or server is absent until the next sweep, so alerts are missed in between.
- Evidence:
  ```
  ChangelogEntry.java:50-51  int comma = targetDn.indexOf(',');
                             return comma < 0 ? newRdn : newRdn + targetDn.substring(comma);
  ```
- Remediation:
  ```java
  LdapName old = new LdapName(targetDn);
  LdapName parent = (LdapName) old.getPrefix(old.size() - 1);
  return parent.add(new Rdn(newRdn)).toString();
  ```
  Catch InvalidNameException and fall back to targetDn.
- Effort: S | Regression risk: Low
- Test: Unit-test ChangelogEntry.effectiveDn with escaped commas and plus signs.

#### SYNC-10: Paged search has no guard against a server that omits the paged response control or keeps returning a cookie
- Category: Reliability
- Severity: Low | Confidence: Potential
- Location: ldap/LdapDirectoryClient.java:114-136 (searchPaged)
- Problem:
  - The loop runs `while (processor.hasMore())`. In spring-ldap-core 4.1.1 (verified with javap), `PagedResultsDirContextProcessor` starts with `more = true` and clears it only when a response control carries a null or empty cookie. If no response control comes back, `postProcess` only logs, so `more` stays true and the next request is sent with a null cookie, which restarts from page 1.
  - Some proxies and virtual-directory front-ends strip response controls. Against those the sweep re-reads page 1 forever, keeps renewing its lock, and re-writes the same entries.
  - The default critical=true covers servers that do not support paging at all, not this case.
- Root cause: The termination condition trusts the server or proxy.
- Reproduce / conditions: Not reproduced. This needs a server or proxy that drops the response control.
- Execution path: DirectorySyncService.syncUsers -> LdapDirectoryClient.forEachUser -> search -> searchPaged loop.
- Impact: A sweep that never ends, with the "users" lock held indefinitely.
- Evidence:
  ```
  LdapDirectoryClient.java:124-131  do { total += operations.search(base, filter, controls, mapper, processor).size(); ... } while (processor.hasMore());
  ```
- Remediation:
  ```java
  byte[] previous = null;
  do {
      ...search...
      byte[] cookie = processor.getCookie() == null ? null : processor.getCookie().getCookie();
      if (cookie == null || cookie.length == 0 || Arrays.equals(cookie, previous))
          { if (processor.hasMore()) throw new DirectoryReadException("Paged search returned no usable cookie", null); break; }
      previous = cookie;
  } while (processor.hasMore());
  ```
- Effort: S | Regression risk: Low
- Test: Use a test DirContextProcessor or wrapper that drops the response control, and assert the sweep fails instead of looping.

#### SYNC-11: Every changelog change to something not tracked runs two full-table scans of the user and server tables
- Category: Performance
- Severity: Low | Confidence: Confirmed (code path); the cost is an estimate
- Location:
  - service/DirectoryChangeApplier.java:141 (`return removed(dn)` on every miss), 145-167, 170-181 (storedIgnoringCase)
  - No `lower(dn)` index on either table: V1:50 and :98 are exact-match unique constraints only. DirectoryUserRepository.java:30-36 acknowledges "the function on the column cannot use the unique index".
- Problem:
  - `reread` falls through to `removed(dn)` for every change that is not a tracked person or server. That includes groups, service accounts, anything outside the base, and every DELETE of untracked entries.
  - When the exact deletes match nothing, which is the normal case for untracked entries, `storedIgnoringCase` runs `lower(u.dn) = :dn` over directory_user and then over directory_server.
  - The comment's "rarely anything" holds for deletes of cached entries but not for this path.
- Root cause: The case-insensitive fallback sits on the hot "ignored change" path and has no supporting index.
- Reproduce / conditions: A directory with frequent group-membership or service-account changes, and 100k+ cached rows.
- Execution path: pollOnce -> applyAndAdvance -> apply(MODIFY) -> reread -> both reads empty -> removed -> 4 indexed deletes -> 2 sequential scans.
- Impact: Roughly two sequential scans of 100k+ rows per ignored change. With hundreds of changes per batch that is tens of seconds of database time, and it slows draining a burst.
- Evidence:
  ```
  DirectoryChangeApplier.java:173  .createQuery("select u.dn from DirectoryUser u where lower(u.dn) = :dn", String.class)
  ```
- Remediation: On PostgreSQL, add a migration `CREATE INDEX idx_directory_user_dn_lower ON directory_user (lower(dn));` and the same for directory_server. For H2, use a generated lowercase column. Alternatively, skip the fallback when the DN is outside both sweep bases and no row exists under that base.
- Effort: S | Regression risk: Low
- Test: Count statements (Hibernate statistics) for an ignored MODIFY and assert there is no sequential-scan query, or that the index is used (EXPLAIN in a PostgreSQL test).

#### SYNC-12: Standby replicas log at INFO every poll interval that the changelog is already running
- Category: Reliability (operability)
- Severity: Low | Confidence: Confirmed
- Location: cluster/JobLocks.java:134-135; service/ChangelogConnector.java:181, 190
- Problem: Every replica that does not hold the changelog lock calls `runExclusively` every `poll-interval` (10 s), and every refusal logs at INFO. That is about 8,640 lines per standby replica per day, which drowns real messages.
- Root cause: A log level chosen for cron jobs is reused for a tight polling loop.
- Reproduce / conditions: Two replicas with the changelog enabled.
- Execution path: ChangelogConnector.run -> locks.runExclusively(LOCK, ...) -> provider.lock empty -> log.info.
- Impact: Log noise and cost.
- Evidence:
  ```
  JobLocks.java:135  log.info("Not running {}: it is already running", job);
  ChangelogConnector.java:181  int applied = locks.runExclusively(LOCK, this::pollOnce).orElse(0);
  ```
- Remediation: Add a `quiet` overload that logs at DEBUG for the changelog loop, or log only on a transition between held and not held.
- Effort: S | Regression risk: Low
- Test: Not needed beyond a unit test of the overload.

#### SYNC-13: The refresh query's `status <>` predicate cannot use the (status, not_after) index, so every page re-scans all expired certificates
- Category: Database
- Severity: Low | Confidence: Potential
- Location: repository/CachedCertificateRepository.java:22-34 (findStale); src/main/resources/db/migration/V1__create_directory_tables.sql:147, 151
- Problem:
  - `c.status <> :expired and c.notAfter <= :horizon and c.id > :afterId order by c.id` forces either an id-order walk that filters rows, or a range on `not_after` that includes every expired certificate.
  - Expired certificates accumulate, because directories keep old certificates after renewal. Each of the roughly (stale count / page size) pages per hour scans them again.
- Root cause: An inequality on the leading index column.
- Reproduce / conditions: Large numbers of EXPIRED rows. EXPLAIN on PostgreSQL would confirm the plan; I could not run it.
- Execution path: CertificateRefreshService.refresh -> CertificateRefreshPageProcessor.refreshPage -> findStale.
- Impact: Hourly database load that grows with history.
- Evidence:
  ```
  CachedCertificateRepository.java:24  where c.status <> :expired
  ```
- Remediation: Use `where c.status in (:open)` with `List.of(VALID, EXPIRING_SOON, NONE)`, or a partial index `CREATE INDEX ... ON cached_certificate (id) WHERE status <> 'EXPIRED'` on PostgreSQL.
- Effort: S | Regression risk: Low
- Test: An EXPLAIN-based PostgreSQL test, or a query-count and timing check with 100k expired rows.

#### SYNC-14: The lock-at-least-for countdown is wrong under ShedLock's database-time unlock (no effect with the defaults)
- Category: Concurrency
- Severity: Informational | Confidence: High
- Location: cluster/JobLocks.java:132, 202-207
- Problem:
  - `atLeastLeft` is reduced by `period` at each renewal and passed to `extend`. ShedLock's PostgreSQL unlock SQL, checked with javap, measures lockAtLeastFor from the original `locked_at`, which extend does not move.
  - If `scheduled-lock-at-least-for` is longer than the renewal period (for example 30m with `lock-at-most-for` 10m), a job that finishes between the first renewal and the intended minimum releases early. With the 10m/10m defaults the error never shows.
- Root cause: The remaining time is computed against a reference point that ShedLock does not use.
- Reproduce / conditions: Only with non-default settings.
- Execution path: runScheduled -> Held.renew -> lock.extend(atMost, atLeastLeft) -> unlock.
- Impact: Theoretical double execution of a scheduled firing under unusual configuration.
- Evidence:
  ```
  JobLocks.java:202  atLeastLeft = atLeastLeft.minus(period);
  ```
- Remediation: Pass the original `atLeastFor` unchanged to `extend` (ShedLock measures from `locked_at`).
- Effort: S | Regression risk: Low
- Test: ClusterJobsTest with atLeastFor greater than the period, asserting `lock_until` stays at least `locked_at + atLeastFor` after an early finish.

### Checked and found sound
- **LDAP client resources and limits:**
  - The paged search uses one connection (SingleContextSource), destroyed in `finally`.
  - A size limit fails the sweep unless `count-limit` is set.
  - Per-request time limit, connect timeout (10 s) and read timeout (60 s) are configured through base-environment.
  - The binary option is handled for certificate attributes, and the empty-values guard before REMOVE is present.
- **Injection:** I found no LDAP filter injection. Sweep filters are configured constants, single-entry reads use the configured filter against a DN base, and changelog filters take numeric values only. DN-in-base checks use LdapName.startsWith.
- **Persistence:**
  - `@Transactional` on upsertUsers and upsertServers is reached through the proxy; there is no self-invocation.
  - Nothing touches entities after `flushAndClear`.
  - A failed batch is retried entry by entry. Alerts are held until afterCommit and dropped on rollback, so no alert goes out for state that was never stored. The window in which a crash after commit loses an alert is documented in the AlertDispatcher javadoc.
  - `firstPerDn` de-duplicates DNs within a batch, and fingerprint de-duplication holds within an entry (`putIfAbsent`).
  - DirectoryEntry `@Version` plus the always-dirty `markSynced` protects sweep-versus-changelog races on the same entry.
- **Status evaluation:**
  - Whole-day truncation (`Duration.toDays`) is used consistently with the refresh horizon (now + warning days).
  - UTC clock (ClockConfig.systemUTC); Instant-based, with no LocalDate or time-zone issues.
  - WARNING escalates to CRITICAL exactly once, through `lastAlertSeverity`; renewed certificates are not alerted.
  - The refresh is keyset-paged with a separate `@Transactional` bean per page.
- **Changelog:**
  - The cursor advances once per change, after applying it, so applying again is idempotent.
  - Transient failures stop the batch, with a 5-attempt cap; permanent ones are stepped over and counted.
  - Backoff doubles up to `max-backoff`; there is no busy loop.
  - Interrupts are honoured.
  - startFresh writes the cursor after the import.
  - Equality re-reads protect against changeNumber compared as text.
  - A lock prevents two replicas from following at once (the README caveat about every instance following is now out of date).
- **Prune:** It refuses unless a COMPLETED sweep started after the newest candidate. The max-share guard is present. Deletes are chunked, re-check "still unseen", and are audited. All foreign keys to entries are ON DELETE CASCADE.
- **Certificate cleanup:** Matches by fingerprint, removes only explicit values, writes the audit record before the cache, checks that revocation is provable, and orders `cleanupAttempted` correctly.
- **JobRuns:** Two workers, a bounded queue of 20, RejectedExecutionException mapped to an HTTP response, start only from QUEUED, a heartbeat thread separate from the workers, and stale runs failed by housekeeping.
- **Scale:** Sweeps stream page by page with no whole-directory collections. Credential's O(n^2) loop is per owner, so small. Re-parsing every certificate each sweep is CPU-bound but small next to the LDAP I/O.

### Test coverage gaps
- DNs containing "/" or an escaped backslash through the changelog applier, certificate cleanup and server attributes (SYNC-1).
- A sweep overlapping the hourly refresh near a threshold (SYNC-2).
- A gap-recovery sweep that fails or is interrupted. ChangelogGapTest only has the success paths `aTrimmedChangelogIsNoticedAndRecoveredWithASweep` and `theRecoverySweepWaitsForASweepAlreadyRunning` (SYNC-3).
- A cursor ahead of `lastChangeNumber` (SYNC-4).
- A first run with UNKNOWN bounds, and numbering starting above batch-size without bounds; ChangelogFirstRunTest has no such case (SYNC-5).
- JobLocks with an extend that throws once and then recovers, or that hangs. `aJobWhoseLockIsLostIsToldSo` covers only a database refusal (SYNC-6).
- No audit assertion for changelog deletes or modrdns (SYNC-7).
- Server attribute refresh with a differently spelled `spring.ldap.base` (SYNC-8).
- modrdn with an escaped comma (SYNC-9).
- A paged search whose server omits or repeats the cookie (SYNC-10).

### Not reviewed / needs runtime validation
- **389DS retro changelog visibility:** whether `lastChangeNumber` can be published before the corresponding changelog entry is readable. If so, `readThrough`/`passTo` could step over a number permanently. I could not test this without a real 389DS.
- **Real proxy behaviour** for SYNC-10, and a PostgreSQL EXPLAIN for SYNC-13.
- **AlertDispatcher connection pressure:** REQUIRES_NEW deliveries inside `afterCommit` run while the committed transaction's connection is still bound, so each delivering thread holds two pool connections. Pool exhaustion with a pool of 10, the 8 scheduler threads and 2 manual workers is plausible only under heavy concurrent alerting. Potential only.
- **JobRuns staleness clock:** heartbeats and staleness use each replica's local clock. Skew above `stale-run-after` (5m) would fail live runs.
- **Renaming an OU subtree** through the changelog updates only the OU's own DN, so descendants keep their old-DN rows until a sweep and the prune. This looks inherent to the per-entry design and was not analysed further.
- **Outside this slice, not checked for the SYNC-1 String-DN pattern:** security/CertificateMapping.java, security/sso/SsoIdentityResolver.java and demo/DemoAccounts.java also use LdapTemplate.

