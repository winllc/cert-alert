## NOTIFY slice audit: notifications, expiry round-up, mail outbox, email-template sandbox

The serious problem is in the email-template sandbox, and I reproduced it. It blocks code execution properly, but it does not limit memory or CPU. A 1.5 KB template draft passes the sandbox's checks. Previewing it kills the JVM, because the Dockerfile runs with `-XX:+ExitOnOutOfMemoryError`. Previewing drafts is open to the read-only AUDITOR role. In a demo the `demo.admin` password is published, so anyone can do it.

The second-worst problem is a multi-replica lost update in the template editor. Everything else is Medium or Low.

### Files reviewed
- **service/**: NotificationService (all 1,257 lines), NotificationMailer, NotificationRecipients, NotificationSettingsService, MailOutbox, ExpiryDigest, DigestPreviews, EmailMarking, Renewals, AllowedBaseDnService, AllowedBaseDnStartup.
  - Also DistinguishedNames, which holds the DN matching rule.
- **alert/**: AlertDispatcher, AlertNotifier, CertificateAlert, EmailAlertNotifier, EmailAlertProperties, LoggingAlertNotifier, NotificationAlertNotifier.
- **mailtemplate/**: EmailRenderer, EmailTemplate, EmailTemplateService, EmailTemplateSources, EmailTemplateVersion(+Repository), RenderBudget, SandboxExpressionEvaluator, SandboxPolicy, SandboxStrings, TemplateRejectedException, web/EmailTemplateAdminController.
- **config/**: NotificationProperties, MailOutboxProperties, EmailTemplateConfig.
- **domain/**: Notification, NotificationSetting, NotificationKind, OutboundEmail, AllowedBaseDn.
- **repository/**: Notification, NotificationSetting, OutboundEmail, AllowedBaseDn.
- **web/NotificationController**.
- **Resources and other context**:
  - `templates/email/*`
  - Migrations V7, V9, V19, V27, V41, V42, V44
  - The round-up queries in CachedCertificateRepository
  - The rules for these endpoints in SecurityConfig, ReadOnlyRoleFilter and DemoSecurityConfig
  - The cron in DirectoryJobScheduler
  - application.yml and application-postgres.yml
  - The Dockerfile's `JAVA_OPTS`
  - README "Notifications" through "Editing the directory"
  - The relevant tests

**How I tested (no Gradle, no network):**
- Sandbox: I copied SandboxPolicy, SandboxExpressionEvaluator, SandboxStrings, RenderBudget and EmailTemplate unchanged into `<scratch>/NOTIFY/`.
  - The harness builds the engine exactly as `EmailRenderer.engine()` does, with a stub ExpiryDigest.
  - It runs on spring-expression 7.0.9 and thymeleaf 3.1.5 from the Gradle cache, the versions Boot 4.1.1 pins.
  - Harness: `<scratch>/NOTIFY/src/com/winllc/certalert/mailtemplate/Harness.java`. Proof-of-concept templates: `<scratch>/NOTIFY/t4.html` (CPU) and `<scratch>/NOTIFY/t11.html` (memory).
- DN matching: I compiled DistinguishedNames on its own and ran the edge cases against it.
- Mail headers: I checked how angus-mail 2.0.5 handles CRLF in subjects and addresses.

### Findings

#### NOTIFY-1: The template sandbox does not limit memory or CPU, so a 1.5 KB draft previewed by an auditor terminates the JVM
- Category: Security (DoS) / Memory
- Severity: High (bordering on Critical: one request stops a replica, and it can be repeated on every replica) | Confidence: Confirmed (reproduced)
- Location:
  - `mailtemplate/RenderBudget.java:29-45`: the budget counts expression evaluations and characters written, nothing else.
  - `mailtemplate/SandboxExpressionEvaluator.java:74,99`: one budget unit per evaluation, whatever the evaluation does.
  - `mailtemplate/SandboxStrings.java:27-36`: `listJoin` has no size limit.
  - `mailtemplate/SandboxPolicy.java:101,104,108-109`: inline lists, Selection and Projection are allowed, and SpEL's default limit of 10,000 operations per evaluation applies.
  - Reached through `web/EmailTemplateAdminController.java:97-100` → `EmailTemplateService.preview:280-321` → `EmailRenderer.preview:114-121`.
  - The same work runs in `EmailRenderer.validate:128-161` (save and revert) and `EmailRenderer.render:99-106` (the round-up).
  - Who may call preview: `security/SecurityConfig.java:186-187`, `security/ReadOnlyRoleFilter.java:56`, `demo/DemoSecurityConfig.java:181-182`, `api/ApiEndpoints.java:120`.
  - Why it is fatal: `Dockerfile:182`.
- Problem:
  - The budget's limits are 2M evaluations and 32M characters written per rendering. It does not see how much work happens inside one SpEL evaluation, or how big the values it produces are.
  - It also does not see values kept alive in nested `th:with` scopes.
  - `#strings.listJoin(list, sep)` builds `n × |sep|` characters in a single operation, with no cap.
  - An inline list `{1,1,…}` of about 400 elements fits inside the 1,000-character expression limit.
  - Two chained joins therefore grow 256 characters to 41 MB, and each nested `th:with` can keep another ~490 MB alive.
  - Spring's own guards (256-character string repeat, 100K concatenation, 10K operations) do not apply to `listJoin`.
  - CPU has the same gap. An evaluation can cost up to ~10,000 SpEL operations and still counts as 1, so the full budget allows about 2×10^10 operations.
- Root cause: the budget measures Thymeleaf-level events. Work and allocation inside SpEL evaluation, and in the app's own `SandboxStrings`, are not measured.
- Reproduce / conditions: POST `/api/v1/admin/email-templates/expiring-user/preview` with `{"html": <this>}`, as an ADMIN or AUDITOR, with an admin-scope API token, or as `demo.admin` in a demo. `SandboxPolicy.problems` returns `[]` for it.
  ```html
  <html lang="en"><body><div th:with="l=${ {1,1,…400 ones…} },m=${ {1,1,1,1,1,1,1,1,1,1,1,1} },a=${'x' * 256}">
  <div th:with="b=${#strings.listJoin(l, a)}"><div th:with="c=${#strings.listJoin(l, b)}">
  <div th:with="d1=${#strings.listJoin(m, c)}"> … d2 … d8 (same expression) …
  <p th:text="${#strings.isEmpty(d8)}">x</p> …closing tags…
  ```
  - The space in `${ {` is required: `${{` is Thymeleaf's conversion syntax.
  - With `-Xmx3g -XX:+ExitOnOutOfMemoryError` the harness printed `Terminating due to java.lang.OutOfMemoryError: Java heap space`, exit code 3, in under a second.
  - Adding nesting levels scales it to any heap size, at about 60 bytes of template per ~490 MB kept alive.
  - CPU variant (`t4.html`): 90×90×10 loops around `th:if="${#root.l.?[#root.l.?[false].size() > 0].size() > 0}"` gave 81,000 evaluations in 11.2 s with nothing written. Extrapolated to the full budget, that is about 4.6 minutes per rendering.
    - `validate` renders 4 times and preview twice.
    - Nothing limits how many previews run at once. The dry run, by contrast, is held to one at a time by `DRY_RUN_LOCK` in `NotificationController:199-210`.
- Execution path: `EmailTemplateAdminController.preview` → `EmailTemplateService.preview` (policy check passes) → `EmailRenderer.preview` → `RenderBudget.process` → `SandboxExpressionEvaluator.evaluate` → `SandboxStrings.listJoin` → OutOfMemoryError → JVM exit.
- Impact:
  - A read-only role, or any demo visitor, can terminate any replica at will, and keep doing it after Kubernetes restarts the pod.
  - A saved template that only blows up on real data, for example behind `${digest.total > 3}` (the samples have at most 2 entries), passes `validate`. It would then kill whichever replica runs the nightly round-up.
- Evidence:
  - `SandboxStrings.java:31-33`: `String between = separator == null ? "" : separator.toString(); ... return collection.stream().map(SandboxStrings::text).collect(Collectors.joining(between));`
  - `RenderBudget.java:39-41`: `static void evaluating() { long[] left = EVALUATIONS_LEFT.get(); if (left != null && --left[0] < 0) {`
  - `SecurityConfig.java:186-187`: `.requestMatchers(HttpMethod.POST, EmailTemplateAdminController.PREVIEW).hasAnyRole("ADMIN", "AUDITOR")`
  - `Dockerfile:182`: `ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"`
- Remediation:
  1. Give the sandbox parser a small operation limit. The 7th constructor argument is `maximumOperations` (verified by `javap`):
     ```java
     new SpelParserConfiguration(SpelCompilerMode.OFF, null, false, false, 0, MAX_EXPRESSION_CHARS, 500)
     ```
  2. Charge the size of what is produced to the budget:
     ```java
     // RenderBudget
     static void produced(Object v) {
         long n = v instanceof CharSequence s ? s.length() : v instanceof Collection<?> c ? c.size() : 0;
         // subtract n from a per-rendering allowance of a few million; throw "does too much" when it runs out
     }
     // SandboxExpressionEvaluator.evaluate, after getValue:
     RenderBudget.produced(result);
     ```
     Also have `listJoin`, `toUpperCase` and `toLowerCase` build with a StringBuilder and throw past a cap such as 64K characters.
  3. Drop `InlineList` from `ALLOWED`. Neither the packaged templates nor the tests use it.
  4. Put preview and validate behind a small per-replica semaphore and answer 429 or 409 when it is busy.
- Effort: M ; Regression risk: Low to Medium (a deployment's own template that legitimately joins large lists).
- Test: in `EmailSandboxTest`, add `aTemplateThatBuildsHugeValuesIsStopped`. It feeds the template above to `validate` and `preview`, and expects "does too much" within a few seconds and a heap increase under 64 MB. Add a nested-selection CPU test with a time limit as well.

#### NOTIFY-2: On a replica that did not make the edit, the template editor shows the old text under the new version number, and saving from it silently overwrites the newer edit
- Category: Concurrency (multi-replica) / Bug
- Severity: Medium | Confidence: High
- Location:
  - `mailtemplate/EmailTemplateSources.java:85-91` (`current` reads the snapshot) and `:134-155` (`refresh`).
  - `mailtemplate/EmailTemplateService.java:449-470` (`view`), `:384-389` (`draft`), `:432` (the only refresh, local to the saving replica).
  - `service/NotificationMailer.java:166-171`: the only other refresh, at the start of a round-up or rehearsal on that replica.
  - `web/EmailTemplateAdminController.java:52`: `SaveRequest` carries no base version.
- Problem:
  - Template text comes from a per-replica snapshot. `view()` takes the version number and `updatedBy` from the database, but the content from that snapshot.
  - After admin A saves version N+1 on replica 1, replica 2 still serves version N's text labelled "version N+1 by A".
  - Saving from that editor stores version N+2 with version N's text, so A's change is reverted without any warning.
  - When a half is omitted from the save request ("null keeps what it says now"), the stale snapshot fills it in.
  - Previews and test emails on replica 2 also use the stale templates.
- Root cause: the snapshot is refreshed only on a local write or at the start of a round-up. The round-up runs on a single replica (ShedLock), so other replicas can stay stale indefinitely. There is no optimistic-concurrency check on save.
- Reproduce / conditions:
  - Two replicas. Spring Session JDBC means requests are not sticky, so one admin can alternate between replicas.
  - Save on replica 1, GET on replica 2: new version number, old text.
  - PUT from replica 2: the edit is lost.
- Execution path: `GET /api/v1/admin/email-templates/{id}` → `get()` → `view()` → `sources.current()`, which returns the stale snapshot. Then PUT → `save()` → `write()` stores the stale content.
- Impact:
  - Edits are lost.
  - The page misreports what is live, and an admin "fixing" a template on one replica reverts another admin's change.
  - The README says (2794-2796) that an edit "reaches the others without a restart", but only through a round-up on that replica.
- Evidence:
  - `EmailTemplateService.java:450`: `versions.findFirstByTemplateOrderByVersionDesc(template.id())`, read from the database.
  - `EmailTemplateService.java:458`: `PartView.of(sources.current(template, Part.HTML))`, read from the snapshot.
  - `EmailTemplateService.java:385`: `String htmlBody = html != null ? html : sources.current(template, Part.HTML).content();`
- Remediation:
  - Call `sources.refresh()` at the start of `list`, `get`, `preview`, `sendTest`, `save` and `revert`. It costs one small query plus at most 5 file reads.
  - Add optimistic concurrency: `SaveRequest(..., Integer baseVersion)`. In `write()`, answer 409 when the newest version is not `baseVersion`.
- Effort: S ; Regression risk: Low.
- Test: two `EmailTemplateSources` over one repository standing in for two replicas. Save through A, then `get()` through B returns the new text, and a save with a stale `baseVersion` returns 409.

#### NOTIFY-3: Alert delivery holds the committed transaction's connection while each channel opens a second one
- Category: Concurrency / Database
- Severity: Medium | Confidence: Potential (needs a load test)
- Location: `alert/AlertDispatcher.java:85-90` (`afterCommit`) and `:101-126` (`independent.executeWithoutResult(status -> notifier.send(alert))`, `PROPAGATION_REQUIRES_NEW`).
- Problem:
  - `afterCommit` runs before Spring's cleanup step. With Spring's default `DELAYED_ACQUISITION_AND_HOLD`, the outer EntityManager still holds its JDBC connection at that point.
  - Each channel, plus the audit write, opens a REQUIRES_NEW transaction on a second connection.
  - That second-connection pattern lasts for the whole loop over every alert raised by the page.
- Reproduce / conditions:
  - The pool is 10 connections (`application-postgres.yml:15`), with 8 scheduler threads, 2 manual-job workers and the request threads.
  - If several sweep, refresh or revocation threads deliver alerts at the same moment, for example during a mass transition, they can hold half the pool while waiting for the rest. Waits end at the 10 s `connection-timeout` (`application-postgres.yml:18`).
- Impact: a channel that times out is recorded as ALERT_FAILED and is not retried, because the state change has already committed. Its notifications and emails are lost.
- Remediation: in `afterCommit`, hand the alerts to a small dedicated executor, the way `MailOutbox.nudge()` does, so the committing thread releases its connection first. The Javadoc already accepts the "process dies, alert lost" window.
- Effort: S ; Regression risk: Low.
- Test: a pool of 2, two threads each dispatching alerts inside a transaction; assert neither alert is recorded ALERT_FAILED for a connection timeout.

#### NOTIFY-4: A template change is committed before, and separately from, its audit record
- Category: Reliability (audit integrity)
- Severity: Low | Confidence: High
- Location: `mailtemplate/EmailTemplateService.java:195-200, 222-227, 242-248` (`auditLog.record` called after `write()`), and `:424-433` (`write()` commits in its own `TransactionTemplate`).
- Problem: `AuditLog.record` joins the caller's transaction, but there is none here, so the version is already committed and refreshed before the audit row is written. If the audit write fails, the change is live and unaudited, while the client receives a 500.
  - Elsewhere the code says "a change that cannot be audited is not made" (`AllowedBaseDnService:96-100`, `NotificationSettingsService:86-90`).
- Remediation: write the version and the audit record in the same `transactions.execute(...)`, then call `sources.refresh()`.
- Effort: S ; Regression risk: Low.
- Test: make `AuditLog.record` throw; assert no new `email_template_version` row.

#### NOTIFY-5: The template cache can keep serving the old template after an edit
- Category: Concurrency
- Severity: Low | Confidence: Potential (the race is real; the window is narrow)
- Location: `mailtemplate/EmailRenderer.java:238-249`.
- Problem: `resolveTemplate` reads the content (line 238) and the generation (line 249) separately, and the sandbox check on the content runs in between. If `refresh()` changes the generation in that window, the old text is cached under the new generation. The engine then keeps rendering the old text until the next change, and since the snapshot already matches, later `refresh()` calls do not bump the generation.
- Remediation: read `long loaded = generation.getAsLong()` before `content.apply(named)`. The worst case then becomes an unnecessary reload rather than a stale entry.
- Effort: S ; Regression risk: Low.
- Test: a `content` function that triggers `refresh()` mid-resolve; assert the next render shows the new text.

#### NOTIFY-6: Previewing against a real directory entry shows certificates the round-up would never send
- Category: Bug
- Severity: Low | Confidence: High
- Location: `service/DigestPreviews.java:138-149`.
  - The real round-up selects in `NotificationService.java:488-545`, using `findExpiringPage` / `findLapsedPage` with `REPLACED`, the look-back and `stillDependedOn`.
- Problem: `due = sorted.stream().filter(c -> !c.getNotAfter().isAfter(horizon))` takes every certificate the entry holds up to the horizon. That includes renewed ones, ones that expired years ago, and a server's non-standing certificates, while the Javadoc says "built the way the round-up builds it".
- Impact:
  - Headline counts and rows differ from what is actually sent.
  - The "nothing of theirs is due" note never appears for an entry that still publishes old expired certificates.
- Remediation: apply the same filters (`Renewals.replaced`, `standingCertificates()` for servers, `expired-look-back`, `include-expired`), ideally through a shared helper.
- Effort: S ; Regression risk: Low.
- Test: an entry with a renewed certificate and one that expired 200 days ago; assert the preview's entries match a dry run's.

#### NOTIFY-7: `trim()` removes read notifications inside `repeat-after`, and removes unchanged round-ups
- Category: Bug
- Severity: Low (retention is opt-in) | Confidence: High
- Location: `service/NotificationService.java:979-995` and `repository/NotificationRepository.java:128-130`.
- Problem: `deleteReadBefore(now.minus(retention.getAfter()))` ignores both `repeatAfter` and the kind.
  - With `after < repeat-after` (7d), the dedup record is deleted and the next sweep notifies again.
  - A read round-up that has stayed unchanged for longer than `after` (90d) is deleted and recreated as unread. This breaks the README's "read stays read". It happens with a long lead window or unlimited look-back.
- Remediation: use `max(after, repeatAfter)` as the cutoff, and add `n.kind <> EXPIRY_DIGEST` to the delete; the round-up already removes its own stale rows.
- Effort: S ; Regression risk: Low.
- Test: extend `NotificationRetentionTest` with a read round-up 100 days old and a read CERTIFICATE_STATUS notification inside `repeat-after`; both must survive.

#### NOTIFY-8: The round-up reports deferred messages as emailed
- Category: Bug (reporting)
- Severity: Low | Confidence: High
- Location: `service/NotificationService.java:271-272`: `emailed = delivery.deferred() ? prepared.queued().size() : delivery.sent();`
- Problem: when another replica holds the `mail-outbox` lock, nothing has been sent yet. Even so, `emailsSent` and the log say N were emailed, and the note is empty. The MailOutbox Javadoc says the background "says so", but the result never does.
- Remediation: report the deferred messages as queued, for example by adding `deferred` to `DigestResult` and wording the note "N queued; another replica is sending".
- Effort: S ; Regression risk: Low.

#### NOTIFY-9: Rehearsals increment the truncation metric meant for real runs
- Category: Bug (observability)
- Severity: Low | Confidence: High
- Location: `service/NotificationService.java:495` (called for dry runs too) and `:812-816` (`counting.digestTruncated()`).
- Problem: background dry runs from the page, or a deployment with `email.dry-run: true`, inflate `ens_certalert_digest_truncated_total`. The README says rehearsals record no metric and that this metric is there to alert on.
- Remediation: pass `dryRun` in and skip the counter for rehearsals.
- Effort: S.

#### NOTIFY-10: Values from the directory are logged without `LogSafe`
- Category: Security (log injection)
- Severity: Low | Confidence: High
- Location:
  - `alert/LoggingAlertNotifier.java:22,24` (`log.error("{}", alert.summary())`, which contains `ownerName`)
  - `alert/AlertDispatcher.java:115-116, 123-124`
  - `alert/EmailAlertNotifier.java:52,66`
  - `service/NotificationMailer.java:322`
  - `service/MailOutbox.java:478-509` (subject and recipients)
- Problem: `cn`, `displayName` and `mail` values come from the directory and can contain CR/LF. With the plain console pattern they can forge log lines. `LogSafe.oneLine` exists and is used by other classes, but not on these paths.
- Remediation: wrap these values in `LogSafe.oneLine(...)`.
- Effort: S.

#### NOTIFY-11: Every visit to the notifications page runs two unindexed full-table counts
- Category: Performance
- Severity: Low | Confidence: High
- Location: `service/AllowedBaseDnService.java:239-258` (`replace(lower(e.dn), ', ', ',') ... like '%,' || base`), `web/NotificationController.java:155-158`, `static/js/notifications.js:206`.
- Problem: any signed-in user opening the page triggers scans of `directory_user` and `directory_server` with per-row string functions and a leading-wildcard LIKE, once per base. That is costly at 100K+ entries.
- Remediation: cache the `Outside` result for a minute or two (it is labelled "an indication" anyway), or compute it only for administrators.
- Effort: S.

### Checked and found sound
- **Code-execution sandbox:**
  - Expressions run in a `SimpleEvaluationContext` with no bean resolver, type locator or constructors (`SandboxExpressionEvaluator:121-130`).
  - Methods resolve only on `SandboxStrings`, plus `size()`/`isEmpty()` on collections (`:247-262`).
  - Properties are read only from ExpiryDigest, its entries and IterationStatusVar, through their own declared getters (`:213-239`).
  - The policy refuses types, constructors, beans, functions, assignment, regex and other variables (`SandboxPolicy:210-237`).
  - It also refuses preprocessing (`:112, 150-167`), `th:utext` and `[(…)]` in HTML, in any letter case (`:119-121, 160-163, 179-182`), and fragments from anywhere except `email/fragments`, with fragments inserting from nothing (`:270-291`).
  - Links and messages throw (`EmailRenderer:307-335`).
  - The resolver serves only the 5 names, re-checks the policy on load, and refuses relative resources (`:229-289`).
  - Harness confirmed: `T(...)`, `getClass()` and `#ctx` are refused, and `${#root}` only prints the Scope and EngineContext variable names.
- **Every render path** (`render`, `preview`, `validate`) uses the sandboxed engine (`EmailRenderer:99-161, 201-210`). Nothing else in `src/main/java` processes Thymeleaf templates.
- **Roles:**
  - Save, reset, revert and test are ADMIN-only through `/api/v1/admin/**` (`SecurityConfig:188-189`). Project admins have no access. Demo mode never saves.
  - The preview iframe has `sandbox=""` (`templates/email-templates.html:167-168`).
- **Mail headers:**
  - Jakarta Mail folds CRLF in Subject into continuation lines and rejects CRLF in addresses (verified on angus-mail 2.0.5). `MimeMessageHelper.setTo` takes one address per entry.
  - Round-up subjects are the configured prefix plus a numeric headline (`NotificationMailer:286`).
- **MailOutbox:**
  - Compare-and-set claim from PENDING to SENDING with a 10-minute lease (`OutboundEmailRepository:61-78`), plus a database lock and a fair in-process lock.
  - SMTP connect, read and write timeouts are 30 s (`application.yml:111-116`).
  - Capped exponential backoff (`MailOutbox:517-523`), give-up after 3 days (`:497-505`).
  - Batches of 50, and a pass stops after 3 failures in a row.
  - Supersede retires only PENDING messages.
  - Finished rows are deleted after `keep` (`:332-334`).
  - Indexes exist (V19).
- **Allowed base DNs:**
  - Matching is component by component, rightmost first, through LdapName (`DistinguishedNames:79-119`).
  - Verified: `dc=badexample`, `ou=OtherServers`, an escaped comma, case and whitespace, and an extra rightmost RDN all behave correctly.
  - One small quirk: `ou=servers\ ` (escaped trailing space) is treated as equal to `ou=servers`, because of `strip()`.
  - The list is applied on every path through NotificationRecipients (`:94-103, 139-163`): round-up, alerts, revocations and previews. Test sends are exempt, as documented.
- **Dry run:**
  - Reads in a read-only transaction (`NotificationService:411-417`).
  - Writes no round-ups and clears none (`:621, 643`).
  - The mailer builds into nothing (`NotificationMailer:288-302`), and nothing is passed to the outbox.
- **Round-up correctness:**
  - Upcoming and lapsed certificates are read with keyset paging, back-to-back boundaries at `now`, and truncation detection.
  - Existing round-ups are not cleared when a read was truncated (`:701-709`).
  - One round-up per recipient, left alone when unchanged (`:677-692`).
  - The cron runs in UTC (`DirectoryJobScheduler:138`); scheduled and manual runs share a lock; dry runs have their own lock.
  - `@BatchSize(200)` on the collections avoids per-entry N+1 queries.
- **Constraints and indexes:** unique constraints exist on `email_template_version(template, version)` (V41) and on the normalised DN (V44); notification lookup indexes are in V7 and V42.
- **Bounded state:**
  - The expression cache is capped at 2,000.
  - The Thymeleaf cache is invalidated by generation.
  - The RenderBudget ThreadLocal is restored in a `finally`.
  - Drafts use a non-caching engine.

### Test coverage gaps
- `EmailSandboxTest` only covers many cheap evaluations (40 nested loops) and output size. Nothing tests the cost or size of a single evaluation (`listJoin`, nested Selection or Projection, retained `th:with` values), or concurrent previews.
- No test for how stale another replica's template view is, or for lost updates on save (`EmailTemplateAdminTest` calls `refresh` explicitly).
- No test for the content-versus-generation race in the resolver.
- No test that previewing against a real entry matches the round-up (renewed, past the look-back, non-standing certificates).
- `NotificationRetentionTest` does not cover read notifications inside `repeat-after`, or standing round-ups.
- No test that rehearsals leave `digestTruncated` alone, or that a deferred delivery is reported as queued.
- `AlertDispatcherTest` has no test of connection usage or pool exhaustion.

### Not reviewed / needs runtime validation
- NOTIFY-3 depends on Hibernate's connection handling under Spring Boot 4.1 and on how many threads deliver alerts at once. It needs a load test with a small pool.
- The CPU figure (~4.6 minutes per render) is extrapolated from 81,000 evaluations measured in 11.2 s on this container. The OOM result was reproduced directly.
- I did not check the size limit on the preview request body. It is a global Jackson/Tomcat setting outside this slice.
- README drift (informational): "Templates of your own" still says `EmailTemplateConfig` registers a text-template resolver. It no longer does; it only supplies the template directory.

