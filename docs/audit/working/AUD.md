## Slice AUD: audit trail, licensing library, observability

The chain's core is sound: forks and duplicate sequence numbers are prevented, the license check fails closed, and the algorithm cannot be confused.

The most important problems are:
- **Readiness:** the database is back in the readiness group, silently reverted by a merge (AUD-2).
- **Poison audit events:** an oversized failed-login username permanently stops UDP syslog delivery and retention. A NUL character or a very long name makes the audit insert fail (AUD-1).
- **Token revocation:** a revoked pull-API token can come back to life through a lost update (AUD-3).
- **Licensing:** a single forward clock jump on any replica permanently moves the time licenses are checked at, for every replica, with no way to reset it (AUD-4).
- **Write amplification:** unauthenticated requests can drive about 10,000 synchronous audit writes per minute per replica through the global chain lock (AUD-5).

This was a read-only review: no project file was changed and Gradle was not run. The only file written is the throwaway test <scratch>/AUD/Udp.java.

### Files reviewed
- All 33 files in src/main/java/com/winllc/certalert/audit/
- All 4 files in src/main/java/com/winllc/certalert/observability/ (EnsGauges, EnsMetrics, ManagementEndpoints, AuditedLoggers)
- src/main/java/com/winllc/certalert/service/AuditService.java and AuditActors.java
- src/main/java/com/winllc/certalert/config/AuditProperties.java
- src/main/java/com/winllc/certalert/domain/AuditEvent.java and AuditAction.java
- src/main/java/com/winllc/certalert/repository/AuditEventRepository.java, AuditDeliveryRepository.java, AuditApiTokenRepository.java and AuditSpecifications.java
- All 12 files in src/main/java/com/enssolutions/license/, and the schema files under src/main/resources/com/enssolutions/
- All 9 files in src/main/java/com/winllc/certalert/license/
- Supporting files:
  - src/main/java/com/winllc/certalert/cluster/JobLocks.java
  - src/main/java/com/winllc/certalert/security/SecurityConfig.java (exception handling)
  - src/main/java/com/winllc/certalert/web/AuditController.java
  - src/main/java/com/winllc/certalert/web/LicenseScreenController.java
  - src/main/java/com/winllc/certalert/api/ApiTokens.java and ApiTokenRepository.java (for comparison)
  - src/main/java/com/winllc/certalert/service/AllowedBaseDnService.java (for comparison)
- Migrations: src/main/resources/db/migration/ V4, V18, V25, V37 and V39
- Configuration: src/main/resources/application.yml and application-postgres.yml, and deploy/helm/cert-alert/values.yaml
- README sections in README.md: Licensing (L61 on), FIPS 140-3 (L778), Metrics, health and logs (L832), Audit logging (L3928 on)
- Tests in src/test/java for audit, license, observability and enssolutions

### Findings

#### AUD-1: The username typed at a failed login goes into the audit trail without a length limit or cleaning, creating poison events
- **Category:** Reliability / Security (audit integrity, DoS)
- **Severity:** Medium | **Confidence:** High. The UDP size limit was Confirmed by experiment; the PostgreSQL NUL rejection is standard PostgreSQL behaviour, not run here.
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuthenticationAudit.java L151-154 and L173
  - src/main/java/com/winllc/certalert/audit/AuditRecord.java L106-107
  - src/main/java/com/winllc/certalert/domain/AuditEvent.java L141-142 and L207/L214
  - src/main/java/com/winllc/certalert/audit/SyslogForwarder.java L110-118
  - src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java L182-198
- **Problem:**
  - The actor id of a failed sign-in is the raw username from the login form. Detail, reason and target values are clipped to 1000 characters and redacted; the actor id and name are not.
  - The id is written in full into the `line` column (VARCHAR(100000)). Only the `actor_id` and `actor` columns are clipped, to 320 characters, and they are not cleaned of control characters.
  - This has three consequences:
    1. A username of about 22,000 CJK characters (more than 65,507 bytes in UTF-8, but fewer than 100,000 characters) is stored. UDP syslog delivery then throws "Message too long" on that event forever. The cursor never moves, every event before it in the batch is re-sent on each retry, and retention stays blocked, because it only prunes up to the lowest forwarding cursor.
    2. A username longer than about 100,000 characters makes the INSERT fail with "value too long". The failed login then goes unaudited, and an ERROR is logged.
    3. On PostgreSQL, a username containing an embedded NUL makes the INSERT fail ("invalid byte sequence 0x00"), with the same result. The line itself escapes NUL as \u0000; the raw `actor_id` column does not.
- **Root cause:**
  - `Actor.anonymous(attempted)` does not clip or clean its input.
  - No forwarder can skip an event it can never deliver, or put it aside.
  - The UDP path has no size cap.
- **Reproduce / conditions:**
  - Unauthenticated POST to the form login with `username=<22k CJK characters>` while `ENS_AUDIT_SYSLOG_PROTOCOL=udp`.
  - Or `username=a%00b` on PostgreSQL.
  - Or a username longer than 100k characters. Tomcat's default 2 MB form limit allows all of these.
- **Execution path:**
  1. Spring Security publishes an AuthenticationFailure event.
  2. AuthenticationAudit (L151-173) calls `AuditLog.recordQuietly`, which writes in a REQUIRES_NEW transaction.
  3. AuditLog.write, then append, then AuditFormat.body (the actor id is serialised in full).
  4. The event is persisted.
  5. AuditDeliveryService.deliverBatch passes it to SyslogForwarder.send, which sends one UDP datagram.
- **Impact:**
  - Unauthenticated users can stop SIEM forwarding over UDP for good. The alert fires once, after `failureAlertAfter`.
  - Retention stops, so the table grows without bound.
  - Or the failed login is never audited (log noise and an audit gap).
- **Evidence:**
  ```java
  // AuthenticationAudit.java L151-154
  String attempted = attempt == null ? null : attempt.getName();
  AuditRecord record = AuditRecord.of(AuditRecord.Category.AUTHENTICATION, "auth.login")
          .outcome(AuditRecord.Outcome.FAILURE)
          .actor(AuditRecord.Actor.anonymous(attempted))
  // AuditRecord.java L106-107
  public static Actor anonymous(String attempted) {
      return new Actor(ActorType.ANONYMOUS, attempted, null, List.of());
  // AuditEvent.java L141-142, L207
  @Column(length = 100000)
  private String line;
  this.actorId = clip(actorId, 320);
  // SyslogForwarder.java L113-115
  for (StoredEvent event : events) {
      byte[] bytes = message(event).getBytes(StandardCharsets.UTF_8);
      datagrams.send(new DatagramPacket(bytes, bytes.length, address, port));
  // AuditDeliveryService.java L191-197
  try {
      forwarder.send(batch);
  } catch (Exception e) {
      failed(name, e);
      throw e;
  }
  succeeded(name, batch.getLast().seq());
  ```
  - Experiment, using the throwaway <scratch>/AUD/Udp.java: payloads of 60,000 and 65,507 bytes were sent; 65,508 and 70,000 bytes threw `java.net.SocketException: Message too long`.
- **Remediation:**
  ```java
  public static Actor anonymous(String attempted) {
      return new Actor(ActorType.ANONYMOUS, clip(stripControls(attempted)), null, List.of()); // clip to 320
  }
  // AuditRecord.Actor constructor: clip and strip id and name for every actor type
  // SyslogForwarder UDP: cap each message at about 8 KB (RFC 5426 suggests 2048/8192), shortening the
  // JSON line with a "truncated":true marker; or send a stub {seq,id,hash,"truncated":true}
  // AuditFormat.line: refuse or clip any line over a ceiling (for example 64 KB) before persisting
  ```
  Also add a poison-event policy to deliverBatch: after N failures on the same first seq, send the events before it, record `audit.delivery-skipped` with that seq, and move the cursor past it.
- **Effort:** S (clipping), M (skip policy). **Regression risk:** Low.
- **Test:**
  - Post a failed form login with a 70 KB multi-byte username and a username containing NUL, then assert that an `auth.login` FAILURE row exists with an actor_id of 320 characters or fewer.
  - Run SyslogForwarder over UDP with a 70 KB event and assert that it does not throw.

#### AUD-2: The database is back in the readiness group, contradicting the README and Helm; a merge silently reverted the fix
- **Category:** Availability / Configuration regression
- **Severity:** Medium | **Confidence:** Confirmed
- **Location:**
  - src/main/resources/application.yml L201-207
  - README.md L845-852
  - deploy/helm/cert-alert/values.yaml L110-114
- **Problem:**
  - Commit 1ed0ca4 (2026-12-05, "...keep the database out of readiness") changed the group to `readinessState,auditLog`.
  - Merge e050c9c ("Merge the review's database and data-access fixes"; parents c9fcff9 with `db` and d25f263 without) kept c9fcff9's side.
  - HEAD therefore has `db` in readiness again, and the comment above it says the opposite of the README. 1ed0ca4 is an ancestor of HEAD, so this was lost in the merge, not dropped on purpose.
- **Root cause:** The merge conflict was resolved the wrong way, and no test pins which indicators the readiness group contains.
- **Reproduce / conditions:** With several replicas sharing one PostgreSQL, the database slows down or the Hikari pool saturates; connection-timeout is 10 s (application-postgres.yml L19). The `db` indicator then reports DOWN on every pod.
- **Execution path:** The kubelet readiness probe calls /actuator/health/readiness. The group runs the `db` indicator, which needs a JDBC connection; it is DOWN, so every pod is removed from the Service.
- **Impact:** A slow database causes a full outage, including certificate sign-in served from the cache. This is exactly what the README says the design avoids ("turning slow into down").
- **Evidence:**
  ```yaml
  # application.yml L201-207
  # What it cannot serve without: the database, and an audit log it can write (a
  ...
  readiness:
    include: readinessState,db,auditLog
  ```
  - README L846-848: "The database is not in readiness: every replica shares it, so a slow database or a busy connection pool would take every replica out of the load balancer at once".
  - values.yaml L112: "Readiness is the audit log; not the database".
  - `git show c9fcff9:.../application.yml` shows `readinessState,db,auditLog`; d25f263 shows `readinessState,auditLog`; e050c9c shows `readinessState,db,auditLog`.
- **Remediation:** Set `include: readinessState,auditLog` and restore the comment from 1ed0ca4.
- **Effort:** S. **Regression risk:** Low.
- **Test:** In ObservabilityTest, assert that the readiness group's members exclude `db`, for example by checking that `HealthEndpointGroups.get("readiness")` returns false from `isMember("db")`.

#### AUD-3: Revoking a pull-API token can be lost: authenticate rewrites the whole row
- **Category:** Security / Concurrency
- **Severity:** Medium | **Confidence:** High (by reasoning about Hibernate's default full-row UPDATE; not reproduced)
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditTokens.java L60-70 and L79-90
  - src/main/java/com/winllc/certalert/audit/AuditApiToken.java L102-109 (no @Version and no @DynamicUpdate)
- **Problem:**
  - Every pull request loads the token and sets `lastUsedAt` in a REQUIRES_NEW transaction. Hibernate's dirty-checking UPDATE then writes every column, including `revoked_at` and `revoked_by` as they were read (null).
  - If an administrator's `revoke` commits between that read and that commit, the pull's UPDATE (under READ COMMITTED it waits for the row lock and then proceeds) writes `revoked_at` back to null.
  - The `audit.token-revoked` event stays in the trail, but the token works again.
  - Every pull also writes to the database.
- **Root cause:** A read-modify-write of the whole entity, with no optimistic lock. The main API avoids this with a targeted update throttled to one write a minute.
- **Reproduce / conditions:** A SIEM polling continuously (the README tells consumers to loop) while an administrator revokes the token. The window is milliseconds per request, so it needs a busy poller or several of them.
- **Execution path:**
  1. Thread 1: AuditApiSecurityConfig BearerTokenFilter, then AuditTokens.authenticate, which reads the token (revoked_at = null) and calls `used()`.
  2. Thread 2: AuditTokens.revoke sets revoked_at and commits.
  3. Thread 1 commits: `UPDATE audit_api_token SET ..., revoked_at=null, revoked_by=null, last_used_at=? WHERE id=?`.
- **Impact:** A credential the administrator believes revoked keeps granting read access to the whole audit trail, and the audit trail itself says it was revoked.
- **Evidence:**
  ```java
  // AuditTokens.java L79-89
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public Optional<AuditApiToken> authenticate(String bearer) {
      ...
      return tokens.findByTokenHash(AuditFormat.sha256Hex(bearer))
              .filter(token -> !token.isRevoked())
              .map(token -> {
                  token.used(Instant.now(clock));
  // AuditApiToken.java L102-108
  void used(Instant at) { this.lastUsedAt = at; }
  void revoke(String by, Instant at) { this.revokedAt = at; this.revokedBy = by; }
  // For comparison, ApiTokenRepository.java L23-26
  @Modifying
  @Query("update ApiToken t set t.lastUsedAt = :at, t.lastUsedFrom = :from where t.id = :id")
  int markUsed(...)
  ```
- **Remediation:**
  ```java
  // AuditApiTokenRepository
  @Modifying @Query("update AuditApiToken t set t.lastUsedAt = :at where t.id = :id and t.revokedAt is null")
  int markUsed(@Param("id") Long id, @Param("at") Instant at);
  // authenticate: read-only lookup; call markUsed only if lastUsedAt is older than 1 minute (as ApiTokens does)
  ```
  Alternatively, add `@Version` to AuditApiToken, or put `@DynamicUpdate` on the entity.
- **Effort:** S. **Regression risk:** Low.
- **Test:** Take two EntityManagers. Load the token in the first, revoke and commit in the second, then call `used()` and commit in the first. Assert the token is still revoked.

#### AUD-4: A forward clock jump on any replica permanently moves the license-check time for every replica, with no reset
- **Category:** Availability / Licensing robustness (vendored library)
- **Severity:** Medium | **Confidence:** High
- **Location:**
  - src/main/java/com/enssolutions/license/LicenseManager.java L360-382 (CLOCK_TOLERANCE is 1 day at L341; the sample interval is 1 hour at L343)
  - src/main/java/com/enssolutions/license/JdbcLicenseStore.java L271-292
  - src/main/java/com/enssolutions/license/FileLicenseStore.java L185-203 (same behaviour)
  - Migration V39
- **Problem:**
  - Each replica raises the shared `latest_seen_ms` to its own wall-clock time once an hour. The value can only go up, and nothing bounds it.
  - If one replica's clock is ever more than a day ahead at a sample (bad RTC or NTP, a VM restored from a snapshot, a test that sets the clock forward), every replica afterwards checks licenses as of `latestSeen - 1 day`.
  - Licenses that expire before that future time are then treated as expired, so the product drops to read-only or unlicensed until real time catches up. That can be months.
  - Neither the code nor the README offers a way to reset the value. The README does not document this behaviour.
- **Root cause:** The replica's own clock is trusted as the high-water mark, rather than the database's `now()`, and the value has no plausibility bound or administrator reset.
- **Reproduce / conditions:** Set one pod's clock forward by 30 days for an hour, then correct it. Every pod logs "The clock reads ..., before ..." and checks licenses 29 days in the future.
- **Execution path:**
  1. LicenseManager.now() calls store.raiseLatestTimeSeen(wall).
  2. That runs `UPDATE ... SET latest_seen_ms = ? WHERE ... latest_seen_ms < ?`.
  3. On later calls, `clockSetBack` is true and now() returns `latestSeen - 1 day`.
  4. LicensePolicy evaluates the license at that time.
- **Impact:** An installation-wide loss of licensed features with no remedy short of manual SQL. Anti-rollback protection turns into a denial of service.
- **Evidence:**
  ```java
  // LicenseManager.java L367, L381-382
  latestSeen = store.raiseLatestTimeSeen(wall).orElse(null);
  clockSetBack = latestSeen != null && wall.isBefore(latestSeen.minus(CLOCK_TOLERANCE));
  return clockSetBack ? latestSeen.minus(CLOCK_TOLERANCE) : wall;
  // JdbcLicenseStore.java L275-276
  "UPDATE ens_license_installation SET latest_seen_ms = ? "
      + "WHERE product = ? AND (latest_seen_ms IS NULL OR latest_seen_ms < ?)"
  ```
- **Remediation:** These are vendored files ("copied unchanged"), so fix them upstream:
  - In the JDBC store, use the database clock: `SET latest_seen_ms = GREATEST(COALESCE(latest_seen_ms,0), <db epoch ms>)`.
  - Refuse to raise the value by more than (elapsed since the last raise + tolerance).
  - Add a support-only reset, for example an `ENS_LICENSE_RESET_LATEST_TIME` startup flag that is itself audited.
  - Document the behaviour in the README Licensing section.
- **Effort:** M (upstream). **Regression risk:** Medium, because it weakens anti-rollback if done carelessly.
- **Test:** With a fake clock, set it to now+30d, call now(), then set it back to now and call now() again. Expect the wall clock, or a bounded value, plus an operator-visible warning.

#### AUD-5: Unauthenticated requests drive synchronous, chain-locked audit writes at high rates
- **Category:** DoS / Resource exhaustion
- **Severity:** Medium | **Confidence:** High
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AccessDenials.java L48-61, L67-76 and L83-102
  - src/main/java/com/winllc/certalert/audit/AuditingAccessDeniedHandler.java L42
  - src/main/java/com/winllc/certalert/security/SecurityConfig.java L275-278
  - src/main/java/com/winllc/certalert/audit/AuthenticationAudit.java L167-173
- **Problem:**
  - **CSRF denials:** every 403 on the main chain, including CSRF failures from anonymous clients, opens a collapsing window keyed by actor, method and path. The first event in each window is written synchronously, in its own transaction, under the global `audit_chain_head` lock. An anonymous client that varies the path gets a new window and a new write for every request, up to MAX_WINDOWS = 10,000 open windows. Windows expire after 60 s, so the steady state is about 10,000 writes a minute per replica.
  - **Bad pull-API tokens:** these open one window per remote address, so many source addresses get the same treatment.
  - **Failed form/LDAP logins:** these are not collapsed at all; every one is a write.
  - There is no rate limit for anonymous requests (ApiRateLimiter is per API token), and retention is off by default (`ENS_AUDIT_RETENTION_DAYS:0`).
- **Root cause:** Anonymous denials are keyed by path. Memory is bounded but write volume is not, and all writers serialise on one row lock.
- **Reproduce / conditions:** Without a session, loop over `POST /x/<random>`. Each request gets a CSRF 403 and an audit write.
- **Execution path:**
  1. CsrfFilter raises the exception and calls AuditingAccessDeniedHandler.handle.
  2. That calls AccessDenials.denied and then collapse. A new key opens a window and calls `audit.recordQuietly`.
  3. recordQuietly runs AuditLog.write in a REQUIRES_NEW transaction, taking the PESSIMISTIC_WRITE lock on the chain head.
- **Impact:**
  - The audit table and the forwarders grow by up to about 14 million rows a day per replica.
  - Contention on the chain-head lock delays every legitimate audited write, including sign-ins and administrator actions.
  - The forwarder backlog grows.
- **Evidence:**
  ```java
  // AccessDenials.java L59-60
  String actor = event.actor().type().id() + "|" + event.actor().id();
  collapse(actor + "|" + request.getMethod() + " " + path + "|" + reason, actor + "|*|" + reason, event);
  // L75
  collapse("auth.login|api-token|" + request.getRemoteAddr(), "auth.login|api-token", event);
  // L87, L100-101
  String k = open.size() >= maxWindows && !open.containsKey(key) ? whenFull : key;
  if (first[0]) {
      audit.recordQuietly(event.detail("count", 1));
  // AuditingAccessDeniedHandler.java L42
  denials.denied(request, denied instanceof CsrfException ? "csrf" : "role_required", denied.getMessage());
  ```
- **Remediation:**
  ```java
  // For anonymous actors, key by reason and source address only (the path goes into a sampled detail), and cap
  // anonymous windows separately, for example at 1000. Once the cap is reached, collapse everything into one key per reason.
  boolean anonymous = event.actor().id() == null;
  String key = anonymous ? "anon|" + request.getRemoteAddr() + "|" + reason : actor + "|" + method + " " + path + "|" + reason;
  ```
  Also collapse repeated failed logins per (source address, username) the way x509 failures already are, and consider a per-address token bucket in front of form login and the audit API.
- **Effort:** M. **Regression risk:** Low to Medium (fewer anonymous denial rows, which is the intent).
- **Test:** Send 20,000 anonymous POSTs to distinct paths and assert that the number of `access.denied` rows written is at most the anonymous cap.

#### AUD-6: Audit queries scale poorly on a large trail (a count per page, an unindexable LIKE over 100 KB lines, a distinct-count on an unindexed column)
- **Category:** Performance
- **Severity:** Low | **Confidence:** High (timings need runtime validation)
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditStore.java L90-91
  - src/main/java/com/winllc/certalert/audit/AuditQuery.java L65-66
  - src/main/java/com/winllc/certalert/audit/AuditAdminController.java L170
  - src/main/java/com/winllc/certalert/web/AuditController.java L155-166
  - src/main/java/com/winllc/certalert/repository/AuditEventRepository.java L34-35
- **Problem:**
  - Every page of `/admin/audit` uses `findAll(spec, pageable)`, which also runs a COUNT over the filtered set.
  - The free-text filter is `lower(line) LIKE '%x%'` over a column of up to 100,000 characters, which needs a full scan of the table.
  - The export also counts first.
  - `/api/v1/audit/summary`, which admin.js L41 calls on every load of the admin page, runs `count(*)`, two range counts and `count(distinct actor)`. The `actor` column has no index (V18 indexes `actor_id`, not `actor`).
- **Root cause:** Offset paging with an exact total, and substring search with no full-text or trigram index.
- **Reproduce / conditions:** A trail of millions of rows (retention is off by default), then open the admin page or search text.
- **Impact:** Slow admin pages and database load, and these queries compete with the chain-head writers for I/O.
- **Evidence:**
  ```java
  // AuditStore.java L90-91
  Pageable pageable = PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, 200), Sort.by(Sort.Direction.DESC, "seq"));
  return repository.findAll(query.toSpecification(), pageable);
  // AuditQuery.java L66
  where.add(builder.like(builder.lower(root.get("line")), like(text)));
  // AuditEventRepository.java L34-35
  @Query("select count(distinct e.actor) from AuditEvent e")
  long countDistinctActors();
  ```
- **Remediation:**
  - Use keyset paging on seq (`seq < :before`) with a Slice, so no count is needed, or an approximate count.
  - Require a time range for free-text search, or add a pg_trgm GIN index on PostgreSQL.
  - Cache the summary for a minute, as EnsGauges does, or drop the distinct-actor figure.
- **Effort:** M. **Regression risk:** Low.
- **Test:** Seed 1 million rows on PostgreSQL in a performance test, then assert latency budgets and check EXPLAIN plans.

#### AUD-7: LIKE patterns built from user search terms are not escaped
- **Category:** Correctness
- **Severity:** Low | **Confidence:** Confirmed (by the LIKE semantics of H2 and PostgreSQL)
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditQuery.java L111-114
  - src/main/java/com/winllc/certalert/repository/AuditSpecifications.java L50 and L64
- **Problem:**
  - Terms are lowercased and wrapped in `%`, but `%`, `_` and backslash are passed through.
  - `_` and `%` behave as wildcards.
  - Backslash is the default LIKE escape character in both H2 and PostgreSQL. Searching for a DN exactly as LDAP renders it, such as `cn=Smith\, John`, therefore matches a literal comma where the stored value has `\,`, and finds nothing.
  - This is not SQL injection: the pattern is passed as a parameter.
- **Root cause:** There is no escape helper. AllowedBaseDnService already has one (`escapeLike` with `escape '!'`, L250 and L262-264).
- **Evidence:**
  ```java
  // AuditQuery.java L111-113
  private static String like(String value) {
      String escaped = value.trim().toLowerCase(Locale.ROOT);
      return "%" + escaped + "%";
  // AuditSpecifications.java L50
  String pattern = "%" + term.trim().toLowerCase(Locale.ROOT) + "%";
  ```
- **Remediation:**
  ```java
  static String contains(String v) {
      String t = v.trim().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_");
      return "%" + t + "%";
  }
  builder.like(builder.lower(root.get("subjectDn")), contains(term), '!');
  ```
- **Effort:** S. **Regression risk:** Low.
- **Test:** Store an event whose subjectDn contains `\,` and search with that exact DN. Search for `_` and assert it matches only literal underscores.

#### AUD-8: Running integrity verification while retention prunes reports a false "broken" at ALERT severity
- **Category:** Correctness / False alarm
- **Severity:** Low | **Confidence:** High
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditVerifier.java L66-109 and L148-149
  - src/main/java/com/winllc/certalert/audit/AuditAdminController.java L272-284
  - src/main/java/com/winllc/certalert/audit/AuditRetention.java L169-184
- **Problem:**
  - verify() pages forward from the anchor in pages of 1000 and does not hold the retention lock.
  - If retention deletes rows ahead of the verifier's cursor during the walk, the next page starts after a gap, and check() reports "seq N is missing".
  - Only the anchor is re-judged against a fresh chain state (L86-90). Gaps found mid-walk are not.
  - The controller records `audit.verified` with outcome FAILURE and severity ALERT, which pages the SIEM.
- **Root cause:** The verifier and retention are not coordinated; they use different ShedLock names (`audit-verify` and `audit-retention`).
- **Reproduce / conditions:** Retention is enabled and a verify of a large trail is running when the daily prune fires.
- **Evidence:**
  ```java
  // AuditVerifier.java L148-149
  if (previousHash != null && event.seq() != previousSeq + 1) {
      return "seq " + (previousSeq + 1) + " is missing";
  // AuditAdminController.java L277
  .severity(result.intact() ? AuditRecord.Severity.INFO : AuditRecord.Severity.ALERT)
  ```
- **Remediation:** Either:
  - on a gap, re-read `store.chainState()` and, if `prunedThroughSeq >= event.seq() - 1` and `prunedThroughHash` equals the event's prevHash, restart the walk from this event as the new anchor; or
  - run verify and prune under the same lock name.
- **Effort:** S. **Regression risk:** Low.
- **Test:** Call verify with an AuditStore stub that deletes rows between pages, and assert the result is intact.

#### AUD-9: The chain-head lock has no lock timeout and the whole persistence context is flushed while holding it
- **Category:** Concurrency
- **Severity:** Low | **Confidence:** Potential
- **Location:** src/main/java/com/winllc/certalert/audit/AuditLog.java L191-211
- **Problem:**
  - In beforeCommit, `write()` locks the head row with `refresh(PESSIMISTIC_WRITE)` and then calls `entityManager.flush()`. That flush also pushes the caller's not-yet-flushed business changes, so their row locks are taken after the head lock.
  - Another transaction that already flushed changes to the same business row and is now waiting for the head lock produces a lock-order inversion. PostgreSQL resolves it as a deadlock, and one user action fails.
  - No lock timeout hint is set, so on PostgreSQL (lock_timeout 0) waiters behind a long holder wait indefinitely. One such long holder is the one-time history chaining (AUD-13).
  - The sweep path flushes before commit (DirectoryPersistenceService), so I found no concrete pair of colliding callers. That is why this is marked Potential.
- **Evidence:**
  ```java
  // AuditLog.java L196, L210
  entityManager.refresh(head, LockModeType.PESSIMISTIC_WRITE);
  ...
  entityManager.flush();
  ```
- **Remediation:** Call `entityManager.flush()` before taking the head lock, so business locks come first. Pass a lock timeout hint: `entityManager.refresh(head, PESSIMISTIC_WRITE, Map.of("jakarta.persistence.lock.timeout", 10_000))`.
- **Effort:** S. **Regression risk:** Low.
- **Test:** In a PostgreSQL integration test, two transactions update the same entity in opposite flush orders and each record an audit event. Assert that neither deadlocks.

#### AUD-10: A license is installed before it is audited, and if the audit write fails the administrator is told it was not saved
- **Category:** Correctness / Audit completeness
- **Severity:** Low | **Confidence:** High
- **Location:**
  - src/main/java/com/winllc/certalert/web/LicenseScreenController.java L109-134
  - src/main/java/com/winllc/certalert/audit/LicenseAudit.java L101-113
- **Problem:**
  - `licensing.manager().install(license)` persists the license through the vendored store, which commits on its own connection.
  - Only then does `audit.installed(check)` call `audit.record(...)`. The controller method is not @Transactional, so the write uses its own transaction, and it is fail-closed: on failure it throws.
  - If that audit write fails (database hiccup, lock timeout), the license stays installed but unaudited. The catch block then flashes "The license could not be saved", and the LicenseInstalled event is never published.
- **Evidence:**
  ```java
  // LicenseScreenController.java L110, L123, L131-133
  LicenseCheck check = licensing.manager().install(license);
  audit.installed(check);
  } catch (IOException | RuntimeException e) {
      log.error("Could not install the uploaded license", e);
      flash.addFlashAttribute("error", "The license could not be saved: " + e.getMessage());
  ```
- **Remediation:** Record a `license.install-requested` event before calling install, and treat a failure of the post-install audit write separately: use recordQuietly, flash "installed, but the audit record failed", and still publish LicenseInstalled.
- **Effort:** S. **Regression risk:** Low.
- **Test:** Make AuditLog.record throw after install. Assert the flash message says the license was installed and that LicenseInstalled was published.

#### AUD-11: The delivery panel's backlog for the stdout and file outputs is wrong after a restart or with several replicas
- **Category:** Observability correctness
- **Severity:** Low | **Confidence:** Confirmed
- **Location:**
  - src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java L262-268
  - src/main/java/com/winllc/certalert/audit/AuditSinks.java L182-210
- **Problem:** The backlog is `head - sink.lastSeq()`. lastSeq is a per-replica, in-memory value that starts at 0 and only advances for events this replica wrote. A freshly started replica, or one that wrote nothing recently, shows a backlog equal to the whole trail (or to other replicas' events), although these outputs write synchronously after commit and have no backlog.
- **Evidence:**
  ```java
  // AuditDeliveryService.java L266-267
  rows.add(new Status(sink.name(), sink.enabled(), sink.lastSeq(), sink.deliveredAt(),
          sink.enabled() ? Math.max(0, head - sink.lastSeq()) : 0, ...
  ```
- **Remediation:** Report a backlog of 0, or "n/a (per replica)", for stdout and file outputs.
- **Effort:** S. **Regression risk:** None.
- **Test:** Restart with events present, then assert the stdout backlog is 0.

#### AUD-12: Anonymous web requesters are recorded with actor type `system`
- **Category:** Audit accuracy
- **Severity:** Low | **Confidence:** Confirmed
- **Location:** src/main/java/com/winllc/certalert/audit/AuditContext.java L63-68
- **Problem:** `actorOf` maps a null, anonymous or unauthenticated user to `Actor.system(null)`. Access denials from anonymous clients (AUD-5) are therefore attributed to "system", so they are mixed with the application's own jobs and slip past filters on `actor.type=anonymous`.
- **Evidence:**
  ```java
  if (authentication == null
          || authentication instanceof AnonymousAuthenticationToken
          || !authentication.isAuthenticated()) {
      return AuditRecord.Actor.system(null);
  ```
- **Remediation:** When the call is inside an HTTP request (RequestContextHolder has attributes), return `Actor.anonymous(null)`; keep `system` for background threads.
- **Effort:** S. **Regression risk:** Low (the SIEM content changes for anonymous 403s).
- **Test:** An anonymous CSRF 403 should produce `actor.type == "anonymous"`.

#### AUD-13: The one-time chaining of pre-V18 history runs in one transaction under the lock and keeps every line in memory
- **Category:** Reliability (upgrade path)
- **Severity:** Low | **Confidence:** Potential (memory use not measured)
- **Location:** src/main/java/com/winllc/certalert/audit/AuditLog.java L242-268 (MIGRATION_CHUNK = 500, L63)
- **Problem:**
  - All ids where `seq is null` are loaded at once.
  - Rows are processed in chunks of 500, but every serialised line is added to one `List<String> lines` and returned, to be emitted after commit, all inside a single transaction that holds the chain-head lock.
  - An installation upgrading with millions of legacy rows, with the Helm limit at 1536Mi and the heap at 75% of it, risks OutOfMemoryError. That causes a restart, a retry and a crash loop, and every audit writer blocks for the duration.
- **Evidence:**
  ```java
  List<String> lines = new ArrayList<>(ids.size());
  for (int start = 0; start < ids.size(); start += MIGRATION_CHUNK) {
      ...
      lines.add(append(head, fromEntry(row, true), row, from));
  ```
- **Remediation:** Chain history in separate committed batches, for example 10,000 rows each in a TransactionTemplate, each taking the head lock. Emit each batch's lines after its commit and do not accumulate them.
- **Effort:** M. **Regression risk:** Medium (upgrade path).
- **Test:** Seed 200,000 pre-V18 rows with a small heap and assert that startup completes.

#### AUD-14: ShedLock contention logs at INFO on every delivery poll on the replicas that do not hold the lock
- **Category:** Operability (log noise)
- **Severity:** Low | **Confidence:** Confirmed
- **Location:**
  - src/main/java/com/winllc/certalert/cluster/JobLocks.java L134-136
  - src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java L168 and L311-312
- **Problem:** Each delivery worker calls `runExclusively("audit-delivery-<name>")` about every 5 s. While another replica holds the lock (during a backlog, or a slow or failing send with 30 s timeouts), every other replica logs "Not running audit-delivery-splunk: it is already running" at INFO, once per output every 5 s.
- **Evidence:**
  ```java
  if (lock.isEmpty()) {
      log.info("Not running {}: it is already running", job);
  ```
- **Remediation:** Add a quiet variant of runExclusively that logs at DEBUG, and use it for audit delivery.
- **Effort:** S. **Regression risk:** None.
- **Test:** None needed; a log-level assertion is optional.

#### AUD-15: AuditLog.origin() caches a failed installation-id lookup for the life of the JVM
- **Category:** Audit accuracy
- **Severity:** Low | **Confidence:** Potential
- **Location:** src/main/java/com/winllc/certalert/audit/AuditLog.java L145-162
- **Problem:** If `licenses.installationId()` throws the first time it is asked (for example, the license store is momentarily unreachable), `installation` is null, and the resulting Origin is stored in `origin` permanently. Every later event from that JVM carries no installationId.
- **Evidence:**
  ```java
  try {
      installation = licenses.installationId();
  } catch (RuntimeException e) {
      installation = null;
  }
  ...
  origin = current;
  ```
- **Remediation:** Cache the Origin only when the installation id is non-null; otherwise rebuild it on the next call.
- **Effort:** S. **Regression risk:** None.
- **Test:** Make installationId throw once, then succeed, and assert the second event carries the id.

#### AUD-16 (Informational): notes for design and documentation
- **The chain proves less than "tamper-evident" may suggest.** The chain hash is unkeyed (`sha256(prev + "\n" + body)`). Someone with database write access can rewrite events and the `audit_chain_head` row consistently. The external copies (SIEM or file) are the real tamper evidence. Consider documenting this in the README, or anchoring the head periodically to the SIEM.
- **The health indicator's comment is misleading.** src/main/java/com/winllc/certalert/audit/AuditHealthIndicator.java L12-13 says "A sign-in is refused if its audit record cannot be written". Sign-in auditing depends on the database, not on the JSONL file this indicator checks.
- **Retention ignores pull-API consumers.** Retention waits only for the forwarding outputs (as the README L4001 table documents), so a slow puller can lose events. Because seq is gapless, a consumer can detect the jump, but the API sends no explicit signal of a gap. Consider adding `prunedThrough` to the JSON response.
- **Stdout and file lines are not in seq order across threads.** AuditSinks.emit runs after commit per batch, so lines from concurrent transactions can interleave out of seq order. The seq field in each line allows reordering.
- **Shutdown can be slow.** SyslogForwarder.close is synchronized, like send, so shutdown can wait for an in-flight send (about 30 s timeouts plus a reconnect).

### Checked and found sound
- **Chain serialisation:**
  - Every append takes `PESSIMISTIC_WRITE` on the single `audit_chain_head` row in beforeCommit.
  - `AuditChainHead.advance` checks `seq == lastSeq + 1`.
  - V18 adds `uk_audit_event_seq UNIQUE (seq)`.
  - Together these prevent forked chains and duplicate seq numbers across threads and replicas. Seq is assigned under the lock and committed while holding it, so readers never see a committed gap.
- **Failure mode:**
  - `record()` joins the caller's transaction and fails it (fail-closed), as the README documents.
  - `recordQuietly()` uses REQUIRES_NEW and logs (fail-open).
  - There is no in-memory buffer, so nothing unbounded is held and nothing is lost on shutdown beyond uncommitted transactions.
  - Forwarders resume from the database cursor.
- **Retention:**
  - It prunes only up to `min(deliveredEverywhere, head - 1)` and is chunked.
  - `prunedThroughSeq/Hash` is written in the same transaction as the delete, so the trail stays verifiable from the anchor.
  - It runs under ShedLock `audit-retention` and is off by default.
- **Delivery:**
  - The cursor only moves forward (`max`).
  - Each batch runs under ShedLock per output, and the cursor row is updated under `lockByOutput`.
  - Backoff is capped at 5 minutes, and the alert is deduplicated with an `alerted` flag.
  - Duplicates are possible only for a re-sent batch (at-least-once delivery, by design).
- **Splunk HEC:** `insecure` applies per connection (`https.setSSLSocketFactory`/`setHostnameVerifier` on that HttpsURLConnection), not globally. Timeouts are set.
- **Syslog:**
  - TCP and TLS use RFC 6587/5425 octet counting, and the JSON escaping covers control characters and U+2028/U+2029, so a message cannot inject newlines.
  - Write deadline, peer-closed detection and idle reconnect are present.
- **Pull API:**
  - Tokens are stored as SHA-256 hashes, are unique, and are looked up by hash; the bearer length is capped at 200.
  - The chain is stateless, with no CSRF and no anonymous access.
  - `limit` is clamped to 1..1000 and `after` to at least 0.
  - Queries use the Criteria API with parameters, so there is no SQL injection.
  - The seq, occurred_at and action filters are indexed (V4, V18).
- **Memory:** The collapsing maps are bounded: RecentlySeen holds 10,000 and AccessDenials holds 10,000 windows.
- **Data in records:**
  - Secrets are redacted by key name (AuditRecord L308-350).
  - Session ids are hashed (AuditContext L116-123).
  - The user agent is clipped to 512.
  - CSV export neutralises formula injection.
- **License verification:**
  - The trusted key id determines the algorithm (Ed25519 or ECDSA P-256), so there is no algorithm confusion.
  - There is a 64 KB input cap, and JSON is parsed only after the signature verifies.
  - The signature is verified on reload, not on every request.
  - `Licensing.reading()` uses tryLock to avoid queuing behind `current()`.
  - LicenseInterceptor fails closed, and the audit paths are deliberately excluded.
  - Upload size is capped (MAX_LICENSE_BYTES).
  - JdbcLicenseStore's insert-if-absent and raise-only updates are safe across replicas.
  - FileLicenseStore writes a temp file and moves it atomically.
  - EnsKeys holds public keys only.
- **Observability:**
  - EnsGauges caches its readings for a minute, and its counts are backed by indexes.
  - EnsMetrics tags are bounded (no user, DN or host values).
  - Prometheus is exposed only when a management port is set.
  - Logger level changes are audited before they are applied.
  - `open-in-view: false`.

### Test coverage gaps
- No test appends concurrently from several threads or replicas to the chain (AuditChainTest is sequential).
- No test races revoke against use for audit API tokens (AuditPullApiTest revokes sequentially) (AUD-3).
- SyslogForwarderTest covers TCP only: nothing covers UDP, oversized events, poison events or skipping them (AUD-1).
- No test covers oversized or NUL actor ids in failed logins (AUD-1).
- Nothing asserts which indicators the readiness group contains (ObservabilityTest checks only 200/UP) (AUD-2).
- No test jumps the license clock forward and then back (AUD-4).
- No test covers anonymous denial volume or the window cap with distinct paths (AUD-5).
- No test runs verify concurrently with retention (AUD-8).
- No test checks LIKE escaping for DNs containing `\,`, `_` or `%` (AUD-7).
- No test covers an audit failure after the license was installed (AUD-10).

### Not reviewed / needs runtime validation
- PostgreSQL lock and deadlock behaviour of the chain-head lock combined with business flushes, and Hibernate's exact `FOR UPDATE` SQL and timeout handling (AUD-9).
- Real query plans and timings of the audit search, export and summary on a trail of several million rows (AUD-6).
- Peak memory of the pre-V18 history chaining on a large legacy table (AUD-13).
- How SyslogForwarder's peer-closed detection behaves on TLS 1.3 with real receivers, and Splunk HEC's limits on very large events.
- That CsrfConfigurer picks up the custom AccessDeniedHandler for anonymous POSTs. This was inferred from SecurityConfig L275-278 and the handler's explicit CsrfException branch; no request was run.
- Spring's AuthenticationFailure events for usernames containing NUL or extremely long values on the deployed LDAP provider (AUD-1).
