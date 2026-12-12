## DB slice audit: persistence model, queries, indexes, migrations, connection management

This was a read-only audit. I modified no project files and did not run Gradle. The only scratch output is the extracted spring-data-jpa-datatables classes under <scratch>/DB/dt. Paths below are relative to src/main/java/com/winllc/certalert/ unless they are written out in full.

### Files reviewed
- **domain/ (all 32 files):** AllowedBaseDn, AuditAction, AuditEvent, CachedCertificate, CertificateRisk, CertificateStatus, CertificateUse, ChangelogCursor, CredentialIssue, DirectoryEntry, DirectoryServer, DirectoryUser, EmailAddresses, KeyUsage, Notification, NotificationKind, NotificationSetting, OutboundEmail, OwnerType, PqcReadiness, ProbeFinding, Project, RevocationMethod, RevocationStatus, ServerAttributeDefinition, ServerAttributeType, ServerContact, Severity, SyncJob, SyncRun, SyncStatus, UserEmailAlias.
- **repository/ (all 22 files):** AllowedBaseDnRepository, AuditApiTokenRepository, AuditDeliveryRepository, AuditEventRepository, AuditSpecifications, CachedCertificateRepository, CertificateStatusCount, ChangelogCursorRepository, DirectoryServerRepository, DirectorySpecifications, DirectoryUserRepository, JobRunRepository, MetricsRepository, NotificationRepository, NotificationSettingRepository, OutboundEmailRepository, ProjectRepository, PrunableEntry, ServerAttributeDefinitionRepository, ServerContactRepository, SyncRunRepository, UserEmailAliasRepository.
- **Migrations:** all 37 .sql files in src/main/resources/db/migration (V1-V32, V37, V39, V40, V41, V44). Also src/main/java/db/migration/V42__Index_owner_columns_and_notification_lookups.java and V43__Index_lowercase_dn.java.
- **Other slice files:** service/MetricsService.java, inventory/CertificateSpecifications.java, inventory/CertificateInventory.java, pqc/PqcReportRepository.java, pqc/PqcSnapshotRepository.java, pqc/PqcEndpointTestRepository.java, pqc/PqcPolicySettingRepository.java, export/ScheduledReportRepository.java, inventory/SavedViewRepository.java, api/ApiTokenRepository.java, webhook/WebhookDeliveryRepository.java, webhook/WebhookEndpointRepository.java, mailtemplate/EmailTemplateVersionRepository.java, session/SessionStoreConfig.java, config/DataTablesConfig.java.
- **Configuration:** src/main/resources/application.yml (JPA lines 11-50, scheduler 52-58, LDAP timeouts 103-104, cron 279-282/505) and src/main/resources/application-postgres.yml (lines 1-30).
- **Callers read for context:** service/DirectoryPersistenceService, DirectorySyncService, CertificateRefreshService, CertificateRefreshPageProcessor, RevocationPageProcessor, CertificateCleanupProcessor, CertificateParser, CertificateStatusEvaluator, MailOutbox, ProjectService, ServerAttributeService (partial), DirectoryPruneService, NotificationService (retention and dedupe), alert/AlertDispatcher, security/sso/SsoIdentityResolver, pqc/PqcClassificationPages, web/DirectoryDataTablesController, web/DataTablesRequests, web/AuditController. I also read the DataTablesRepositoryImpl bytecode (count, then page, then filtered count per draw), the README sections on schema migrations and jobs, and these tests: config/PostgresMigrationTest, service/NoTransactionAcrossNetworkTest, and part of service/CertificateCleanupTest.

**Index inventory (summary).**
- directory_user and directory_server: unique on dn; indexes on email, uid, common_name, server_url, certificate_status, earliest_expiry, last_synced_at and duty_sub_organization. V43 adds lower(dn), PostgreSQL only.
- Element and collection tables: identifier, (user_id, identifier), poc_value, (server_id, poc_value).
- cached_certificate: user_id, server_id, not_after, sha256_fingerprint, (status, not_after), hash_algorithm, (key_algorithm, key_size), risk_flags, revocation_status, pqc_readiness, (pqc_policy, id), pqc_migrate_by. There is no index on issuer_dn, subject_dn or cleanup_attempted_at.
- audit_event: subject, occurred_at, action, category, event_action, outcome, severity, actor_id, target, source_ip, unique seq.
- notification: four composites plus the two from V42.
- outbound_email: (state, next_attempt_at), (supersede_key, state), created_at. webhook_delivery and job_run carry the equivalent claim indexes.
- spring_session: indexes 1-3.
- Every cascade/foreign-key column is indexed.
- No pg_trgm or GIN index exists anywhere.

### Findings

#### DB-1: The nightly sweep judges every certificate as of the moment the run started, so it undoes status changes the hourly refresh made during the sweep
- **Category:** Bug / data correctness
- **Severity | Confidence:** Medium | High (the code path is confirmed; how often it happens depends on how long the sweep runs)
- **Location:**
  - service/DirectorySyncService.java:75, :80, :187-188
  - service/DirectoryPersistenceService.java:474-503
  - service/CertificateRefreshService.java:54
  - service/CertificateRefreshPageProcessor.java:70-99
  - domain/CachedCertificate.java:297-302
- **Problem:** The sweep sets `now` once, at the start of the run (`Instant startedAt = Instant.now(clock);` then `new BatchCollector<>(job, startedAt)`). It uses that time for every batch, however long the run takes. The hourly refresh (`refresh-cron: "0 15 * * * *"`) uses its own, later time. Suppose a certificate crosses a threshold between the sweep's start and a refresh, and the sweep reaches its owner after that refresh.
  - The refresh has already moved it forward (VALID to EXPIRING_SOON, or EXPIRING_SOON to EXPIRED), alerted, and set lastAlertSeverity.
  - The sweep then re-evaluates it at the earlier start time and moves it back.
  - The next refresh moves it forward again and alerts again.
- **Root cause:** The status is evaluated against a timestamp taken at run start, not when each batch is processed. Together with `updateStatus`, this lets a later write store an "older" status:
  ```java
  CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), now);
  certificate.updateStatus(current, now);
  if (!isNew && current != previous) { changes.add(... CERTIFICATE_STATUS_CHANGED ...
  if (!isNew && current != previous && current.isAlertable()) { alertable.add(certificate);
  ```
  `updateStatus` clears lastAlertSeverity when the status is not alertable (CachedCertificate.java:301).
- **Reproduce / conditions:**
  - Any sweep that runs past :15. application.yml:52-54 itself plans for "a two-hour sweep". Users start at 02:00 and servers at 04:00.
  - Take a certificate whose notAfter is 02:10. The 02:15 refresh marks it EXPIRED and sends a CRITICAL alert.
  - The users sweep reaches its owner at 02:40 and evaluates it as of 02:00. The result is EXPIRING_SOON, which is alertable, so the sweep dispatches an "expiring" alert for a certificate that has already expired.
  - At 03:15, `findStale` (status <> EXPIRED) picks it up again and alerts a third time.
  - The same pattern happens at the warning and critical thresholds (VALID to EXPIRING_SOON).
- **Execution path:** DirectorySyncService.run → BatchCollector.flush → DirectoryPersistenceService.upsertUsers/upsertServers → reconcileCertificates → updateStatus and alertDispatcher.dispatch. Then CertificateRefreshPageProcessor.refreshPage → findStale → updateStatus → raiseAlert.
- **Impact:**
  - Contradictory and duplicate alerts to owners and to every alert channel.
  - Spurious CERTIFICATE_STATUS_CHANGED audit entries that move backwards (EXPIRED → EXPIRING_SOON), and a status table that flickers.
  - The 7-day repeat-after dedupe in NotificationService covers the owner notifications. I did not verify that it covers webhooks or the ALERT_SENT audit record (Potential).
  - Estimate: with roughly 100k certificates and about one-year lifetimes, each threshold is crossed by about 3 certificates per 15 minutes. That gives a handful of affected certificates per long sweep, every night.
- **Evidence:** the excerpts above, plus CertificateStatusEvaluator.java:25-35 (status depends only on notAfter and now) and CertificateRefreshService.java:54 `Instant now = Instant.now(clock);`.
- **Remediation:** Evaluate the status as of `Instant.now(clock)` when each batch is processed, not at the run's start. `markSynced` can keep the run's start time for pruning. Alternatively, never move a status backwards in time unless notAfter itself changed: skip the update when the stored status is "later" than the computed one for the same notAfter.
- **Effort:** S. **Regression risk:** low, because the prune cutoff uses last_synced_at and not the evaluation time. **Test:** a fixed clock; run a refresh after advancing the clock past a threshold, then run a sweep with the earlier start time. Assert that the status does not regress and that no second alert is sent.

#### DB-2: Lost updates on cached_certificate: no @Version, full-row UPDATEs, and the sweep rewrites every certificate row on every run
- **Category:** Concurrency / data integrity
- **Severity | Confidence:** Medium | High for the mechanism, Potential for the frequency of the consequential cases
- **Location:**
  - domain/CachedCertificate.java:297-302 (updateStatus), :306-307 (alerted), :474-500 (recordRevocation)
  - service/DirectoryPersistenceService.java:476
  - service/RevocationPageProcessor.java:141-176
  - pqc/PqcClassificationPages.java:33-41
  - service/CertificateRefreshPageProcessor.java:94
  - service/ServerAttributeService.java:266
- **Problem:** CachedCertificate has no `@Version`. A repo-wide grep finds `@Version` only on DirectoryEntry.java:67 and ChangelogCursor.java:71, and `@DynamicUpdate` nowhere. Hibernate therefore writes every column whenever any column is dirty.
  - `updateStatus` always sets `this.cachedAt = evaluatedAt`. So every certificate the sweep loads is dirty and is written back in full, even when nothing changed.
  - This contradicts the stated design: CertificateParser.java:28-30 says "re-syncing an unchanged directory does no writes", and DirectoryPersistenceService.java:459-460 says "an unchanged directory still costs no writes".
- **Writers of the same rows, which run under different ShedLock names and so concurrently:**
  - the users and servers sweeps (batch transaction: load at :103/:173, flush at :160/:213)
  - the hourly refresh
  - the revocation write
  - PQC reclassification (`PqcBackfill.LOCK`)
  - cleanup (`cleanupAttempted`)
  - the changelog connector and the server-attribute re-read (`persistence.upsertServers(List.of(entry), ...)` at ServerAttributeService.java:266), at any time of day
- **Root cause:** Read-modify-write of whole rows, with no version check. The sweep's unconditional `cachedAt` write turns every sweep batch into a full overwrite of all certificate columns that were loaded at the start of that batch.
- **Reproduce / conditions:**
  - The revocation run (05:30) overlaps the servers sweep (04:00, long-running). A revocation page writes REVOKED and revocation_found_at for a certificate whose owner is in the sweep batch that is currently in flight. The sweep batch then flushes the stale NOT_REVOKED values.
  - Next night, `before != RevocationStatus.REVOKED` (RevocationPageProcessor.java:155, :172-174) announces it again: a duplicate audit record and notifyRevoked. revocation_found_at is set anew (CachedCertificate.java:491-492), which restarts the cleanup grace period.
  - The same happens with status/lastAlertSeverity written by a refresh or a sweep and then overwritten by the other, which leads to re-alerting.
  - With random overlap, about 1-2 certificates per revocation page fall in the batch that is in flight. Low-value columns (revocation_checked_at) are hit routinely; transitions are hit rarely.
- **Impact:**
  - A revoked certificate is shown as not revoked for up to a day, and is announced twice.
  - Duplicate alerts.
  - Write amplification: every certificate row and every entry row (`markSynced`, with the indexed last_synced_at, so these are non-HOT updates) is rewritten nightly. That means WAL and index bloat on 100k+ rows.
- **Evidence:**
  ```java
  public void updateStatus(CertificateStatus status, Instant evaluatedAt) {
      this.status = status;
      this.cachedAt = evaluatedAt;
      if (!status.isAlertable()) { this.lastAlertSeverity = null; }
  }
  ```
- **Remediation:**
  - Write `cachedAt` (or a separate `evaluatedAt`) only when the status changes. This alone removes most rewrites.
  - Write the revocation, alert, PQC and cleanup columns with targeted JPQL `update ... where id = :id`, or add `@DynamicUpdate` so each writer only writes its own columns.
  - Alternatively, add `@Version` to CachedCertificate, with a per-entry retry in the sweep (it already falls back to one entry at a time) and in the revocation write.
- **Effort:** M. **Regression risk:** medium if you use `@Version`, since a new failure mode needs retries; low if you use `@DynamicUpdate` plus a conditional `cachedAt`. **Test:** interleave two transactions on H2 or PostgreSQL (load in the sweep, commit recordRevocation, flush the sweep) and assert revocation_status stays REVOKED. Separately, assert that a sweep of an unchanged directory issues 0 UPDATEs to cached_certificate (Hibernate statistics).

#### DB-3: Values derived from certificates are not clipped to their columns, and audit summaries embed the subject DN in VARCHAR(1000)
- **Category:** Bug / reliability
- **Severity | Confidence:** Low | High for the mechanism (the data is unusual)
- **Location:**
  - service/CertificateParser.java:56-68
  - domain/CachedCertificate.java:72-100
  - domain/AuditEvent.java:85, 161, 166-167, 207-218
  - src/main/resources/db/migration/V4__create_audit_event.sql:23
  - service/DirectoryPersistenceService.java:438-442, 466-470, 481-483
  - service/CertificateRefreshPageProcessor.java:135-139
  - domain/DirectoryEntry.java:38
- **Problem:**
  - CertificateParser stores these without truncation: `getSubjectX500Principal().getName()`, the issuer, the serial hex, and the algorithm names. Their columns are subject_dn/issuer_dn 1000, serial_number 100, signature_algorithm 100, key_algorithm 50. Only the SANs are clipped (MAX_SAN_LENGTH 2000).
  - The audit summary column is `summary VARCHAR(1000)` (V4; V18 only drops NOT NULL). It is filled with templates that embed the subject DN: "The directory published a certificate for %s, expiring %s", "The directory stopped publishing the certificate for %s, expiring %s", and "The certificate for %s went from %s to %s".
  - `AuditEvent.chain()` clips the actor, target and source IP, but not the summary.
  - Swept entry DNs longer than 512 are not checked either. `DistinguishedNames.MAX_LENGTH` is only applied to typed base DNs.
- **Root cause:** The clipping policy documented at DirectoryPersistenceService.java:286-289 ("one entry with an over-long title would otherwise fail its whole batch on every sweep") is applied to LDAP attributes but not to certificate contents or audit summaries.
- **Reproduce / conditions:** A published certificate with a subject DN of roughly 920-1000 characters, or a serial longer than 50 bytes. In many directories a user can publish their own userCertificate.
  - On an existing entry, the CERTIFICATE_CACHED summary overflows. The batch fails, the one-at-a-time retry fails for that entry, and none of that entry's certificates or attributes are ever updated again. DirectorySyncService.java:160-175 logs an error every night.
  - A certificate cached through a newly created entry with a DN of about 945-1000 characters: when it later crosses a threshold, the refresh page's status-change audit overflows. The page rolls back, and CertificateRefreshService.java:75-79 rethrows. Every hourly run then fails at that page, and certificates with higher ids never get hourly alerts. The sweep fails for that entry too, so the stale status never clears.
- **Impact:** Certificates silently go unmonitored for the affected entry. In the narrow band above, hourly alerting for part of the estate is lost indefinitely.
- **Evidence:** `certificate.getSerialNumber().toString(16), certificate.getSubjectX500Principal().getName(), certificate.getIssuerX500Principal().getName(),` (CertificateParser.java:58-60); `"The certificate for %s went from %s to %s".formatted(certificate.getSubjectDn(), previous, current)` (CertificateRefreshPageProcessor.java:138-139).
- **Remediation:**
  - Clip in CertificateParser (reuse the existing truncate/clip helper), and clip the summary to 1000 in AuditEvent's constructor or `about()`.
  - Optionally widen subject_dn, issuer_dn and summary with an expand migration (on PostgreSQL, widening a VARCHAR is metadata-only).
  - Skip, with a warning, entries whose DN is longer than 512.
- **Effort:** S. **Regression risk:** low. Note that the fingerprint, not the DN, is the identity. **Test:** a sweep of an entry with a certificate whose subject DN is 990 characters and whose serial is 60 bytes. Assert the entry is cached and the refresh completes.

#### DB-4: The SSO sign-in holds a database transaction and pooled connection across an LDAP lookup
- **Category:** Performance / reliability (connection management)
- **Severity | Confidence:** Low | High
- **Location:** security/sso/SsoIdentityResolver.java:77-110 (the LDAP calls are at :95, :160-183 and :186-199). Configuration: application-postgres.yml:15, :19; application.yml:104.
- **Problem:** `@Transactional(readOnly = true) public Optional<DirectoryPrincipal> resolve(...)`
  - It first queries the cache (`resolver.findByDn` / `cachedByUid`), which acquires a connection.
  - For an uncached user it then calls `entryAt(value)` / `entryForUid(value)` (an LDAP lookup, or a `FilterBasedLdapUserSearch`) while still inside the transaction.
  - The project states the opposite principle in NoTransactionAcrossNetworkTest ("None of them holds a database transaction (and so a pooled connection) while it waits"). That test does not cover this path.
- **Root cause:** The transaction boundary is on the whole method instead of on the two cache reads.
- **Reproduce / conditions:** The LDAP server is slow or hung (read timeout 60 s, `com.sun.jndi.ldap.read.timeout`), and several first-time SSO users (new hires not yet swept, or DN-matched users not in the cache) sign in. Ten such sign-ins hold all 10 pooled connections for up to 60 s each.
- **Impact:** Other requests, the JDBC session store, outboxes and ShedLock renewals wait 10 s (`connection-timeout: 10000`) and then fail. The whole replica degrades because of an LDAP problem that should only affect SSO sign-ins.
- **Evidence:** `@Transactional(readOnly = true)` at :77; `entry = match == SsoProperties.Match.DN ? entryAt(value) : entryForUid(value);` at :95.
- **Remediation:** Remove the method-level `@Transactional`. The repository calls (`resolver.findByDn`, `users.findByIdentifier`) each run in their own short transaction, or wrap them in a TransactionTemplate. Do the LDAP lookup with no transaction open.
- **Effort:** S. **Regression risk:** low. `principalFor` reads lazy collections, so check that it only touches fetched or batch-fetched data, or keep it inside a short template. **Test:** extend NoTransactionAcrossNetworkTest with a spy on the LDAP template, asserting `isActualTransactionActive()` is false during the SSO lookup.

Not reported: CertificateCleanupProcessor.clean (:106, LDAP read at :153 and modify at :181 inside the transaction). The class Javadoc documents this as a deliberate per-entry trade-off.

#### DB-5: An optimistic-lock collision on an owner summary aborts the whole hourly refresh run
- **Category:** Reliability / concurrency
- **Severity | Confidence:** Low | Potential
- **Location:** service/CertificateRefreshPageProcessor.java:204-227; service/CertificateRefreshService.java:63-79; domain/DirectoryEntry.java:67, :83-88
- **Problem:** `refreshOwnerSummaries` loads the owners (`select distinct u from DirectoryUser u left join fetch u.certificates ...`) and calls `saveAll`. DirectoryEntry is `@Version`ed, and every sweep bumps the version of every entry (`markSynced` always sets lastSyncedAt).
  - If a sweep batch or a changelog upsert commits the same owner between the page's SELECT and its commit, the page throws ObjectOptimisticLockingFailureException.
  - The run loop has only `catch (RuntimeException e) { runRecorder.failed(...); throw e; }`. The remaining pages are skipped until the next hour.
- **Root cause:** No retry or isolation of version conflicts per page.
- **Conditions:** The refresh overlaps a sweep (always, for sweeps longer than 15 minutes). The window is short, so this is probably rare.
- **Impact:** Alerts for certificates on later pages are delayed by one hour. The refresh is recorded as failed, which could page operators.
- **Evidence:** `users.forEach(DirectoryUser::refreshCertificateSummary); userRepository.saveAll(users);` (:215-216).
- **Remediation:** Catch `ObjectOptimisticLockingFailureException` around `refreshPage` and retry the page once (it is idempotent: statuses already moved are skipped, and alerts are dispatched only after commit). Alternatively, update the summaries with a version-less JPQL update. Leaving them to the sweep would also work.
- **Effort:** S. **Regression risk:** low. **Test:** stub `userRepository.saveAll` to throw once, as CertificateCleanupTest.java:323 already does for cleanup. Assert that the run completes and later pages are processed.

#### DB-6: The contact filter wraps already-lowercased columns in lower(), so its indexes cannot be used; free-text searches use '%term%' with no trigram index
- **Category:** Performance
- **Severity | Confidence:** Low | Potential (needs EXPLAIN on PostgreSQL with production-sized data)
- **Location:**
  - repository/DirectorySpecifications.java:216-225, :228-241, :304
  - domain/ServerContact.java:92, :136
  - domain/DirectoryServer.java:204
  - web/DirectoryDataTablesController.java:156-168
  - web/DataTablesRequests.java:27, :32
  - inventory/CertificateSpecifications.java:102, :112, :136, :173
- **Problem:**
  - "Servers this person is a contact for" (pocUserId, and the API at InventoryApiController:131) uses `builder.lower(contacts).in(values)` and `builder.lower(contact.get("email")).in(values)`. Both columns are stored lowercased (`poc.trim().toLowerCase(Locale.ROOT)`; `ServerContact.normalise`). Because of the function call, idx_server_poc_value and the server_contact email index cannot serve the lookup. Each draw runs EXISTS OR EXISTS with a scan of the POC/contact tables, three times per draw (count, page, filtered count).
  - Separately, the DataTables global search (about 8 text columns on users and servers), the certificate q filter (12 `lower(x) like '%t%'` columns including joined owners) and namedAsPointOfContactBy are all non-sargable, and there is no pg_trgm index.
  - `lower(keyAlgorithm|hashAlgorithm|pqcKey) in (...)` bypasses the (key_algorithm, key_size), hash_algorithm and pqc indexes.
- **Root cause:** Defensive lower() on values that are already normalised, and no trigram indexes. The README and code document the trigram trade-off only for `searchByIdentifier` (DirectoryUserRepository.java:75-79).
- **Conditions:** 100k+ users or servers, or certificates; interactive typing (searchDelay 400 ms).
- **Impact:** Hundreds of milliseconds to seconds per draw, holding a pooled connection each time. Users feel it as slow tables and it adds pool pressure. Not a correctness issue.
- **Evidence:** `.where(builder.equal(server, root), builder.lower(contacts).in(values)));` (:224); `matches.add(builder.lower(contact.get("email")).in(values));` (:240).
- **Remediation:**
  - Use `contacts.in(values)` and `contact.get("email").in(values)`. If you are unsure older rows are lowercase, first run a one-off lowercasing backfill in batches.
  - Add pg_trgm GIN indexes on the most-searched columns with a Java CONCURRENTLY migration in the style of V42 (PostgreSQL only; skip on H2).
  - Canonicalise the algorithm filter values instead of applying lower() to the column.
- **Effort:** S for lower(); M for trigram. **Regression risk:** low. **Test:** a PostgreSQL EXPLAIN test (alongside PostgresMigrationTest) asserting an index scan for pointOfContactOf.

#### DB-7: The export's keyset "following" predicate is OR-shaped, so reading 200k rows in 500-row chunks can be quadratic
- **Category:** Performance
- **Severity | Confidence:** Low | Potential (needs EXPLAIN ANALYZE)
- **Location:** inventory/CertificateInventory.java:129-151, :157, :172-207, :219-238
- **Problem:** Each chunk adds `(a > v OR a IS NULL) OR (a = v AND (id > w OR id IS NULL))` and then ORDER BY sort columns, id LIMIT 500. PostgreSQL cannot use this as a single index range.
  - On the default sort (not_after, id) it either scans the not_after index from the beginning, filtering, or uses a BitmapOr followed by a top-N sort of every remaining row.
  - For other sort columns (no index) every chunk is a full scan plus sort.
  - Export limits are 200000 rows (exports) and 50000 (reports), which means 400 chunks × O(N) rows.
- **Root cause:** Nulls-last handling expressed as OR at every level; there is no (not_after, id) index.
- **Conditions:** Large exports or scheduled reports.
- **Impact:** Exports take minutes and each chunk holds a connection for longer. The design itself (short transactions per chunk) is sound.
- **Evidence:** `here.add(builder.or(beyond, builder.isNull(path)));` … `return builder.or(any.toArray(Predicate[]::new));` (:230, :237).
- **Remediation:**
  - When the first sort column is NOT NULL (not_after, id), emit a sargable leading bound, `not_after >= v AND (not_after > v OR id > w)`.
  - Add an index on (not_after, id), or use a row-value comparison where H2 also supports it.
  - Handle the null phase as a separate pass.
- **Effort:** M. **Regression risk:** medium (ordering edge cases with nulls and descending sorts). **Test:** an export over 3+ chunks with ties and nulls on each sortable column, comparing the output against an OFFSET-based read.

#### DB-8: TIMESTAMP-without-time-zone columns are only correct when the postgres profile's connection-init-sql is active
- **Category:** Data correctness / configuration
- **Severity | Confidence:** Low | Potential
- **Location:**
  - src/main/resources/application-postgres.yml:24-30
  - application.yml:44-50
  - V15, V30 and V32 (revocation_checked_at, revoked_at, revocation_found_at, cleanup_attempted_at are plain TIMESTAMP); V21 shedlock TIMESTAMP(3)
  - repository/MetricsRepository (extract year/month)
- **Problem:** `connection-init-sql: SET TIME ZONE 'UTC'` lives only in the postgres profile. The Flyway comment in application.yml says the transactional-lock setting is in the base file "so that it holds wherever the datasource is PostgreSQL, profile or not", which anticipates PostgreSQL without the profile.
  - Without the profile, the session time zone is the JVM's. Those four columns drift by its offset, as the profile's own comment says ("drifted by its offset - the cleanup's revoked-after cutoff and the staleness figures with them").
  - The metrics bucket by month and year also shifts.
- **Root cause:** A correctness setting scoped to a profile.
- **Impact:** Wrong cleanup cutoffs and staleness figures on a non-UTC host that uses PostgreSQL without the profile.
- **Remediation:** Move `connection-init-sql` to the base datasource configuration only for PostgreSQL. A Hikari setting cannot be conditional, so instead use `options=-c TimeZone=UTC` in the JDBC URL guidance, or check the session time zone at startup and fail. Longer term, contract-migrate those columns to TIMESTAMPTZ. With the session in UTC, `ALTER ... TYPE timestamptz` still rewrites the table, so do it as expand/contract.
- **Effort:** S. **Regression risk:** low.

#### DB-9: Uniqueness is checked case-insensitively in the application but enforced case-sensitively in the database
- **Category:** Concurrency / data integrity
- **Severity | Confidence:** Low | High
- **Location:**
  - service/ProjectService.java:87-110 (`existsByNameIgnoreCase`, `findByNameIgnoreCase`)
  - service/ServerAttributeService.java:364-375
  - V8__create_project.sql:16 `CONSTRAINT uk_project_name UNIQUE (name)`, plus a redundant `idx_project_name` at :19
  - V10__create_server_attribute.sql:26; V11:18
- **Problem:** Two concurrent creates of "Payroll" and "payroll" both pass the check. The case-sensitive unique constraint lets both in, which breaks the "names are unique regardless of case" rule the service enforces.
- **Impact:** Duplicate projects or attribute definitions differing only in case. Later `findByNameIgnoreCase` calls return two rows, giving IncorrectResultSizeDataAccessException on those pages.
- **Remediation:** Add a unique index on lower(name) / lower(ldap_attribute) (PostgreSQL functional, H2 via a generated column), and map the violation to the existing "already exists" response. Drop the redundant idx_project_name.
- **Effort:** S. **Regression risk:** low (check existing data for case-duplicates first).

#### DB-10: Outbox status transitions rewrite multi-megabyte rows in full
- **Category:** Performance
- **Severity | Confidence:** Low | High
- **Location:** domain/OutboundEmail.java:35, :87-122, :180-195; service/MailOutbox.java:428, :465-473
- **Problem:** `markSent` (and the failure recording) does `outbox.findById(id)` then `row.sent(now)`. Without `@DynamicUpdate`, Hibernate rebinds text_body and html_body (up to 1,000,000 characters each) and the attachment byte[]. PostgreSQL stores freshly bound large values as new TOAST data, so each state change rewrites megabytes and the WAL with them. The same pattern applies to webhook_delivery payloads and job_run results on their entity-based transitions.
- **Impact:** I/O and WAL amplification on scheduled reports with attachments. Not a correctness issue: the claims are atomic.
- **Remediation:** Use `@DynamicUpdate` on OutboundEmail, WebhookDelivery and JobRun, or JPQL `update ... set state = SENT, sent_at = :t where id = :id`.
- **Effort:** S. **Regression risk:** low.

#### DB-11: A failed non-transactional V42/V43 migration needs `flyway repair`, which is not documented; the README names the wrong file for transactional-lock
- **Category:** Operability / documentation
- **Severity | Confidence:** Informational | Potential
- **Location:** src/main/java/db/migration/V42__Index_owner_columns_and_notification_lookups.java:43-67; V43__Index_lowercase_dn.java; application.yml:44-50; README.md around lines 3704-3745
- **Problem:** `canExecuteInTransaction()` is false, and the statements are idempotent (they drop invalid indexes and use `CREATE INDEX CONCURRENTLY IF NOT EXISTS`). However, if a run fails partway (lock timeout, cancel), Flyway records a failed history row. Startup then refuses to continue until someone runs `flyway repair`, and the README never mentions "repair". The README says transactional-lock is set in application-postgres.yml; it is actually in application.yml:50.
- **Remediation:** Add a README runbook line (repair, then restart) and fix the file reference.
- **Effort:** S.

### Checked and found sound
- **Session and Hibernate settings:**
  - `open-in-view: false` (application.yml:18) and `ddl-auto: validate`.
  - `hibernate.jdbc.time_zone: UTC`, `batch_size: 50`, `order_inserts` and `order_updates`, and `default_null_ordering: last`, which the keyset code relies on.
  - All 20 sequence `allocationSize` values match their migration INCREMENT.
- **N+1:**
  - Element collections and certificate collections are LAZY with `@BatchSize(200)`.
  - The sweep loads with an entity graph (`findAllByDnIn`).
  - DataTables DTO mapping is scalar-only.
  - The PQC table uses a fetchOwners specification.
  - Counting queries avoid fetch joins.
- **Indexes:**
  - V42 owner and collection indexes cover every cascade and foreign key.
  - The V43 lower(dn) index matches `lower(u.dn) = :dn`.
  - The notification, outbox, webhook, job_run, ShedLock, saml, audit-delivery and scheduled_report queries are all index-backed.
  - `findStale` keyset by id is sound.
  - IN lists are chunked (500/1000).
  - The prune runs in chunks.
- **Outboxes and alerting:**
  - Outbox and webhook claims, `releaseLapsed`, and JobRun start/abandon/beat are atomic conditional updates.
  - MailOutbox and audit forwarding send outside transactions.
  - AlertDispatcher dispatches after commit, with each channel in its own transaction.
- **Metrics and retention:** MetricsService caches the grouped full scans for one minute behind a lock. Notification retention handles address-only rows.
- **Migrations:**
  - The H2 CHECK constraints in V20, V40 and V41 avoid IN-list incompatibility.
  - The long-lock migrations (V5, V13, V18, V40) are acknowledged in the README's expand/contract section.
  - The version gaps V33-V36 and V38 are documented as reserved and unused. With `outOfOrder` off they carry no risk.
  - PostgresMigrationTest verifies that the CONCURRENTLY indexes are valid and that a re-run is a no-op.
- **Connection pool and sessions:**
  - The Hikari connection timeout is 10 s, and the pool-sizing guidance is documented. Leak detection is off by documented choice.
  - The SessionStoreConfig attribute upsert works on both PostgreSQL and H2.
  - DataTablesConfig repository factory scoping is correct.
  - The DataTables column allow-list and page-length bound are in place.
- **Other:**
  - The AuditDeliveryRepository `PESSIMISTIC_WRITE` claim is sound.
  - `@Version` on DirectoryEntry is used correctly; the sweep retries one entry at a time.
  - Entities use identity equality, so there are no id-based equals/hashCode problems with Sets.

### Test coverage gaps
- PostgreSQL tests only run when `CERT_ALERT_TEST_POSTGRES_URL` is set. There are no plan/EXPLAIN tests for the contact filter, global search or export keyset, and no time-zone test without the profile.
- No test for a sweep running past a refresh (DB-1) or for lost updates between concurrent writers on cached_certificate (DB-2).
- No test with over-long subject DNs, serials or audit summaries (DB-3).
- NoTransactionAcrossNetworkTest does not cover SsoIdentityResolver (DB-4).
- I found no test class for the refresh page processor's optimistic-lock handling (DB-5). CertificateCleanupTest:323 shows the pattern to copy.
- I searched the test tree by name and keyword but did not read every test, so some coverage may exist inside DirectorySyncServiceTest or ExpiryNotificationJourneyTest.

### Not reviewed / needs runtime validation
- The EXPLAIN ANALYZE plans on PostgreSQL for DB-6 and DB-7 (and for the admin audit table's per-draw count and `count(distinct actor)` with retention off, which I rated low because it is admin-only), at 100k+ rows.
- How often the DB-1 and DB-2 interleavings happen in production: sweep durations, and whether the changelog connector is enabled.
- Whether every alert channel (webhooks, operator channels) dedupes repeats the way NotificationService's repeat-after does.
- `PqcReportRepository.findClassifiedOtherwise` / `countClassifiedOtherwise` (`pqcPolicy is null or <> key`) is probably a full scan every hour. Low; needs a plan check.
- pgjdbc `reWriteBatchedInserts` is not set. This is informational: it could speed up batched inserts during sweeps.

