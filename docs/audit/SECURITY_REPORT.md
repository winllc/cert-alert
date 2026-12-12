# cert-alert security report

> Defensive security review of the whole cert-alert repository (Spring Boot 4.1 / Java 21) at commit 6c83737, tag v0.0.8.
> Ten reviewers each audited one slice read-only: no repository file was changed and Gradle was not run; throwaway reproduction harnesses lived outside the repository.
> The lead auditor added runtime checks in an isolated harness: HEAD in a scratch worktree, a throwaway local PostgreSQL 16.15, a generated synthetic directory of 4,007 entries, curl and Playwright probes.
> Nothing touched production: no production system, real directory, real certificate or real credential was used.
> The consolidated finding register is authoritative for IDs, merges, severity and confidence; findings homed in BUG_REPORT.md, PERFORMANCE_REPORT.md, FRONTEND_PLUGIN_AUDIT.md or ARCHITECTURE_REVIEW.md are referenced here by ID only.

**How to read this report**

- Severity: Critical, High, Medium, Low, Informational.
- Confidence: **Confirmed** (reproduced, measured at runtime, or verified in library bytecode or by experiment); **High confidence** (mechanism established from the code, not reproduced end to end); **Potential** (plausible, needs validation).
- Status column: Confirmed confidence reads "Confirmed vulnerability"; High confidence reads "Confirmed vulnerability (code evidence)"; Potential reads "Potential, needs validation".
- "Lead verification" in field 20 is evidence gathered by the lead auditor, quoted from the register. Everything else in field 20 comes from the reviewer reports.
- Locations are relative to the repository root. Java line numbers are those of commit 6c83737.

## Summary table

| ID | Title | Severity | Confidence | Status | Affected component |
|---|---|---|---|---|---|
| OUT-1 | Der.parse integer overflow and unbounded recursion; a published certificate makes the JVM exit | Critical | Confirmed | Confirmed vulnerability | Revocation DER parser, reached from the directory sweep and changelog |
| NOTIFY-1 | Email-template sandbox does not limit memory or CPU; a 1.5 KB draft previewed by an auditor terminates the JVM | High | Confirmed (end to end) | Confirmed vulnerability | Email-template sandbox and preview API |
| OUT-2 | CRL cache is bounded by DER bytes while parsed CRLs take 12-15x that on the heap; in-flight downloads are not counted | High | High confidence | Confirmed vulnerability (code evidence) | Revocation CRL cache and fetcher |
| SEC-1 | Certificate and SSO sign-in still accept directory entries that were deleted, disabled or locked | High | High confidence | Confirmed vulnerability (code evidence) | X.509 and SSO sign-in |
| WEB-2 | DataTables requests are only partly bounded; duplicate columns multiply predicates, bad order and filter values cause 500s | High | Confirmed | Confirmed vulnerability | DataTables endpoints |
| AUD-1 | Failed-login username enters the audit trail unclipped and uncleaned, creating poison events | Medium | High confidence | Confirmed vulnerability (code evidence) | Authentication audit, syslog forwarding, retention |
| AUD-3 | Revoking a pull-API audit token can be lost because authenticate rewrites the whole row | Medium | High confidence | Confirmed vulnerability (code evidence) | Audit pull-API tokens |
| AUD-4 | A forward clock jump on any replica permanently moves the license-check time for every replica | Medium | High confidence | Confirmed vulnerability (code evidence) | Vendored licensing library |
| AUD-5 | Unauthenticated requests drive synchronous, chain-locked audit writes at high rates | Medium | High confidence | Confirmed vulnerability (code evidence) | Access-denial and failed-login auditing |
| FE-2 | DataTables columns with no `render` insert raw directory attributes as HTML | Medium | Confirmed | Confirmed vulnerability | Users and servers tables (frontend JS) |
| OUT-4 | Server endpoint probe has no concurrency, rate or cooldown limit | Medium | High confidence | Confirmed vulnerability (code evidence) | Server TLS endpoint probe |
| OUT-5 | Revocation fetches named by published certificates reach internal hosts, and the result is shown back as an oracle | Medium | High confidence | Confirmed vulnerability (code evidence) | Revocation fetch policy, OCSP, issuer lookup |
| PQX-1 | Demo embedded LDAP server listens on every interface and accepts unauthenticated writes | Medium | Confirmed | Confirmed vulnerability | Demo mode directory |
| PQX-2 | Demo read-only rule does not cover `/actuator/**` for the published admin account; POST /actuator/loggers works | Medium | High confidence | Confirmed vulnerability (code evidence) | Demo security chain, actuator |
| SYNC-7 | Entries deleted by the changelog leave no audit record; their hand-entered data goes unrecorded | Medium | Confirmed | Confirmed vulnerability | Changelog applier, audit trail |
| AUD-7 | LIKE patterns built from user search terms are not escaped | Low | Confirmed | Confirmed vulnerability | Audit search |
| AUD-12 | Anonymous web requesters are recorded with actor type `system` | Low | Confirmed | Confirmed vulnerability | Audit context |
| NOTIFY-10 | Values from the directory are logged without `LogSafe` | Low | High confidence | Confirmed vulnerability (code evidence) | Alerting and mail logging |
| OPS-8 | Health details are shown to any signed-in user, not only administrators | Low | Confirmed | Confirmed vulnerability | Actuator health configuration |
| OPS-10 | Third-party images are pinned by tag only and nothing verifies Gradle dependencies | Low | Confirmed | Confirmed vulnerability | Release bundle, Helm chart, CI, build |
| OPS-12 | JAVA_OPTS is word-split by an unquoted `sh -c`, and the truststore password ends up on the java command line | Low | Confirmed | Confirmed vulnerability | Container entrypoint, Helm helpers, release env template |
| OUT-6 | Log injection via CDP URLs and directory host names | Low | Confirmed | Confirmed vulnerability | Revocation, probe and PQC test logging |
| OUT-7 | Slack and Teams payloads embed directory-controlled text without escaping | Low | High confidence | Confirmed vulnerability (code evidence) | Webhook publisher |
| OUT-8 | The three outbound address guards are inconsistent | Low | Potential | Potential, needs validation | Probe, PQC test and revocation address policies |
| PQX-6 | No concurrency cap on heavy exports (200k-row PDF, XLSX or CSV per request) | Low | Potential | Potential, needs validation | Certificate and PQC exports |
| PQX-7 | CSV formula neutralisation can be bypassed in locales whose list separator is `;` | Low | Potential | Potential, needs validation | CSV export writer |
| SEC-4 | HEAD requests bypass the GET-only ADMIN/AUDITOR rules on three sync endpoints | Low | High confidence | Confirmed vulnerability (code evidence) | Main security chain URL rules |
| SEC-5 | The forwarded-certificate proxy secret is saved into the session store through the saved request | Low | High confidence | Confirmed vulnerability (code evidence) | Header-mode client-certificate filter |
| WEB-5 | A managed server attribute can name any LDAP attribute, which gets around the certificate-cleanup switch | Low | High confidence | Confirmed vulnerability (code evidence) | Server attribute administration |
| WEB-11 | Audit export is a state-changing GET | Low | High confidence | Confirmed vulnerability (code evidence) | Audit admin API |
| AUD-16 | Design and documentation notes on the audit trail | Informational | Confirmed | Informational | Audit trail |

Six further informational notes from the SEC slice (no IDs) are listed under "Informational / hardening notes".

---

## Confirmed vulnerabilities

### OUT-1: Der.parse integer overflow and unbounded recursion; a published certificate makes the JVM exit

| Field | Value |
|---|---|
| 1. ID | OUT-1 |
| 2. Title | Der.parse integer overflow and unbounded recursion; a published certificate makes the JVM exit |
| 3. Category | Security / Availability (denial of service) through parsing of untrusted certificate content |
| 4. Severity | Critical |
| 5. Confidence | Confirmed (reproduced by the reviewer; re-run by the lead auditor) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/revocation/Der.java:66-80` (length overflow; allocation at :79); `src/main/java/com/winllc/certalert/revocation/Der.java:48` and `:116` (unbounded recursion); reached through `src/main/java/com/winllc/certalert/revocation/RevocationEndpoints.java:47-48, 67-68`; called from `src/main/java/com/winllc/certalert/service/CertificateParser.java:82-84`; made fatal by `Dockerfile:182` and `deploy/helm/cert-alert/values.yaml:637` (`-XX:+ExitOnOutOfMemoryError`) |
| 7. Class / method / plugin | `Der.parse(byte[])`, `Der.Tlv.children()`, `Der.collectContext(List<Tlv>, int)`; callers `RevocationEndpoints.of` / `authorityKeyId`, `CertificateParser.parse`, `DirectoryPersistenceService.parseAll` |
| 8. Description | Lengths of up to 4 octets are accepted, and the bounds check `at + length > der.length` is computed in `int`. A length near 2^31 overflows to a negative sum, passes the check, and `new byte[length]` requests about 2 GB. Separately, `children()` and `collectContext` recurse once per nesting level with no depth limit, copying each level's bytes. The callers catch only `CertificateParseException` or `RuntimeException`, so `OutOfMemoryError` and `StackOverflowError` escape. |
| 9. Root cause | No overflow-safe comparison (`length > der.length - at`); 4-octet lengths allowed; no depth limit; no caller catches `Error`. DirectoryPersistenceService.java:526 catches only `CertificateParseException`; DirectorySyncService.java:85, :161, :171 and ChangelogConnector :193, :262 catch only `RuntimeException`; there is no catch of `Throwable` or `Error` anywhere in src/main. |
| 10. Conditions to reproduce | Publish a certificate whose non-critical CRL Distribution Points (2.5.29.31) or Authority Key Identifier (2.5.29.35) extension value is `30 84 7F FF FF FF`. It can be self-signed; no CA is needed, because the JDK keeps a malformed non-critical extension as an UnparseableExtension and `getExtensionValue` returns the raw bytes. Recursion variant: about 5,000 nested SEQUENCEs (about 25 KB) inside the CDP extension. Anyone who can write a userCertificate or server certificate attribute that the sweep reads can do this. In Active Directory, userCertificate is in the Personal-Information property set, which SELF can write by default (verify for each deployment); server entries managed by their owners also count. |
| 11. Affected execution path | Scheduled sweep or changelog apply (DirectorySyncService / ChangelogConnector.applyAndAdvance, 256-275) -> DirectoryPersistenceService.parseAll (520-531) -> CertificateParser.parse (82-84) -> RevocationEndpoints.of / authorityKeyId -> Der.unwrapExtension and Der.collectContext -> Der.parse:79 allocates, or :48 / :116 recurse. The same parser runs on sign-in client certificates (SignInRevocation.java:214, :235) and configured issuers (IssuerCertificates.java:56); those need a CA-issued certificate or administrator configuration, so exposure there is lower. |
| 12. User-facing / operational impact | With the shipped `-XX:+ExitOnOutOfMemoryError` the JVM exits. The changelog cursor advances only after a change is applied, and full sweeps re-read the entry, so after each restart the same certificate is parsed again: a likely crash loop (inferred from code, not run). StackOverflowError is not covered by the flag; it aborts every sweep or changelog apply at that entry, so every later entry stops being refreshed and expiry and revocation monitoring is silently blinded. |
| 13. Behaviour under increased load | Not load-dependent: one certificate in the directory triggers it on every sweep or changelog apply that reads the entry, on whichever replica runs the job. The allocation size is fixed by the attacker-chosen length, not by traffic or heap size. |
| 17. Estimated effort | S |
| 18. Regression risk | Low: real CDP, AIA and AKI extensions are a few hundred bytes with nesting of about 6. |
| 19. Validation / regression test | In RevocationEndpointsTest: a certificate with CDP `30 84 7F FF FF FF`, one with AKI `30 84 7F FF FF FF`, and one with 20,000-deep nesting. All must give empty endpoints and no `Error`. |
| 20. Supporting evidence | Reviewer harness `der/Huge.java` (outside the repository) built a 290-byte certificate; CertificateFactory accepts it and `getExtensionValue` returns `040630847fffffff`. Run with `-Xmx1g -XX:+ExitOnOutOfMemoryError` it printed "Terminating due to java.lang.OutOfMemoryError: Requested array size exceeds VM limit" and exited with code 3. Without the flag and with a length of 0x7FFFFFFA it threw OutOfMemoryError at Der.java:79. Recursion (`der/Nest.java`, `der/Depth.java`): depth 100 and 2000 parse; 5000 (about 25 KB) and 20000 (about 100 KB) throw StackOverflowError; with -Xss1m after JIT warm-up, 6000 (about 24 KB) and 12000 (about 48 KB) levels still overflow. **Lead verification:** the lead re-ran the reviewer harness `der/Huge.java` (not committed): 288-byte self-signed certificate, CDP or AKI value `30 84 7F FF FF FF`, `-Xmx1g -XX:+ExitOnOutOfMemoryError` -> "Terminating due to java.lang.OutOfMemoryError: Requested array size exceeds VM limit". The repository's Der.parse is byte-identical to the harness copy. A control certificate with a well-formed value survives. The crash loop after restart is inferred, not run. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/revocation/Der.java
47        List<Tlv> children() {
48            return isConstructed() ? parse(value) : List.of();
49        }
...
66                int octets = first & 0x7F;
67                // Indefinite length, or a length longer than anything in a certificate.
68                if (octets == 0 || octets > 4 || at + octets > der.length) {
69                    return values;
70                }
71                length = 0;
72                for (int i = 0; i < octets; i++) {
73                    length = (length << 8) | (der[at++] & 0xFF);
74                }
75            }
76            if (length < 0 || at + length > der.length) {      // int overflow passes
77                return values;
78            }
79            byte[] value = new byte[length];
80            System.arraycopy(der, at, value, 0, length);
...
115            if (value.isConstructed()) {
116                found.addAll(collectContext(value.children(), number));   // no depth limit
117            }
```

**15. Recommended remediation** - Make the length check overflow-safe and refuse 4-octet lengths (a certificate never needs a value over 16 MB). Add a depth limit to `collectContext`, and ideally parse with offsets instead of copying each level. In CertificateParser, wrap the RevocationEndpoints calls so that a malformed extension yields "no endpoints", and have `parseAll` catch `RuntimeException` as well as `CertificateParseException`. Separately, keep `-XX:+ExitOnOutOfMemoryError` (fail fast) but bound every allocation that untrusted input can size (see cross-cutting root cause 1).

**16. Proposed code change**
```java
// Der.parse
if (octets == 0 || octets > 3 || octets > der.length - at) {   // a certificate never needs > 16 MB
    return values;
}
...
if (length < 0 || length > der.length - at) {                  // overflow-safe
    return values;
}

// Der.collectContext with a depth limit
static List<byte[]> collectContext(List<Tlv> values, int number) {
    return collectContext(values, number, 0);
}

private static List<byte[]> collectContext(List<Tlv> values, int number, int depth) {
    if (depth > 16) {
        return List.of();
    }
    List<byte[]> found = new ArrayList<>();
    for (Tlv value : values) {
        if (value.isContext(number) && !value.isConstructed()) {
            found.add(value.value());
        }
        if (value.isConstructed()) {
            found.addAll(collectContext(value.children(), number, depth + 1));
        }
    }
    return found;
}

// CertificateParser: a malformed extension means "no endpoints", never a failed sweep
try {
    // RevocationEndpoints.of(...) / authorityKeyId(...)
} catch (RuntimeException e) {
    // no endpoints
}
```

### NOTIFY-1: The template sandbox does not limit memory or CPU, so a 1.5 KB draft previewed by an auditor terminates the JVM

| Field | Value |
|---|---|
| 1. ID | NOTIFY-1 |
| 2. Title | The template sandbox does not limit memory or CPU, so a 1.5 KB draft previewed by an auditor terminates the JVM |
| 3. Category | Security (denial of service) / Memory |
| 4. Severity | High (the reviewer noted it borders on Critical: one request stops a replica and can be repeated on every replica; the register keeps High) |
| 5. Confidence | Confirmed (end to end): reproduced by the reviewer on the sandbox component and by the lead auditor in the running application |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/mailtemplate/RenderBudget.java:29-45`; `src/main/java/com/winllc/certalert/mailtemplate/SandboxExpressionEvaluator.java:74, 99`; `src/main/java/com/winllc/certalert/mailtemplate/SandboxStrings.java:27-36`; `src/main/java/com/winllc/certalert/mailtemplate/SandboxPolicy.java:101, 104, 108-109`; entry `src/main/java/com/winllc/certalert/mailtemplate/web/EmailTemplateAdminController.java:97-100` -> `src/main/java/com/winllc/certalert/mailtemplate/EmailTemplateService.java:280-321` -> `src/main/java/com/winllc/certalert/mailtemplate/EmailRenderer.java:114-121`; same work in `EmailRenderer.java:128-161` (validate) and `:99-106` (render); access rules `src/main/java/com/winllc/certalert/security/SecurityConfig.java:186-187`, `src/main/java/com/winllc/certalert/security/ReadOnlyRoleFilter.java:56`, `src/main/java/com/winllc/certalert/demo/DemoSecurityConfig.java:181-182`, `src/main/java/com/winllc/certalert/api/ApiEndpoints.java:120`; `Dockerfile:182` |
| 7. Class / method / plugin | `RenderBudget.evaluating()`, `SandboxExpressionEvaluator.evaluate`, `SandboxStrings.listJoin`, `EmailTemplateAdminController.preview`, `EmailTemplateService.preview`, `EmailRenderer.preview` / `validate` / `render` (Thymeleaf 3.1.5 with Spring Expression 7.0.9) |
| 8. Description | The sandbox blocks code execution correctly but its budget counts only expression evaluations (2M) and characters written (32M) per rendering. It does not see the work or allocation inside one SpEL evaluation, values kept alive in nested `th:with` scopes, or the size of what `#strings.listJoin` builds: n times the separator length, in one operation, with no cap. An inline list of about 400 elements fits inside the 1,000-character expression limit, so two chained joins grow 256 characters to 41 MB, and each nested `th:with` can keep another ~490 MB alive. Spring's own guards (256-character string repeat, 100K concatenation, 10K operations) do not apply to `listJoin`. CPU has the same gap: one evaluation can cost up to ~10,000 SpEL operations and still counts as 1, so the full budget allows about 2x10^10 operations. |
| 9. Root cause | The budget measures Thymeleaf-level events. Work and allocation inside SpEL evaluation, and in the application's own `SandboxStrings`, are not measured. Inline lists, Selection and Projection are allowed, and SpEL's default limit of 10,000 operations per evaluation applies. |
| 10. Conditions to reproduce | POST `/api/v1/admin/email-templates/expiring-user/preview` with `{"html": <draft>}` as ADMIN or AUDITOR, with an admin-scope API token, or as the demo administrator (the demo publishes its administrator credentials). The draft nests `th:with` attributes that chain `#strings.listJoin` over an inline list of about 400 elements with a 256-character separator, eight levels deep (reviewer template `t11.html`). `SandboxPolicy.problems` returns `[]` for it. |
| 11. Affected execution path | `EmailTemplateAdminController.preview` -> `EmailTemplateService.preview` (policy check passes) -> `EmailRenderer.preview` -> `RenderBudget.process` -> `SandboxExpressionEvaluator.evaluate` -> `SandboxStrings.listJoin` -> OutOfMemoryError -> JVM exit (ExitOnOutOfMemoryError). |
| 12. User-facing / operational impact | A read-only role, or any demo visitor, can terminate any replica at will and keep doing it after Kubernetes restarts the pod. A saved template that only blows up on real data (for example behind `${digest.total > 3}`; the samples have at most 2 entries) passes `validate` and would kill whichever replica runs the nightly round-up. |
| 13. Behaviour under increased load | Memory variant: not load-dependent; one request (0.79 s in the lead's end-to-end run) exhausts the heap, and adding nesting levels scales it to any heap size (about 60 bytes of template per ~490 MB kept alive). CPU variant: scales with concurrent previews, because nothing limits how many run at once (the dry run, by contrast, is held to one at a time by `DRY_RUN_LOCK` in NotificationController:199-210); `validate` renders 4 times and `preview` twice per request. |
| 17. Estimated effort | M |
| 18. Regression risk | Low to Medium (a deployment's own template that legitimately joins large lists). |
| 19. Validation / regression test | In `EmailSandboxTest`, add `aTemplateThatBuildsHugeValuesIsStopped`: feed the template to `validate` and `preview` and expect "does too much" within a few seconds and a heap increase under 64 MB. Add a nested-selection CPU test with a time limit. |
| 20. Supporting evidence | Reviewer harness: SandboxPolicy, SandboxExpressionEvaluator, SandboxStrings, RenderBudget and EmailTemplate copied unchanged; engine built exactly as `EmailRenderer.engine()`; spring-expression 7.0.9 and thymeleaf 3.1.5 (the versions Boot 4.1.1 pins). With `-Xmx3g -XX:+ExitOnOutOfMemoryError` it printed "Terminating due to java.lang.OutOfMemoryError: Java heap space", exit code 3, in under a second. CPU variant (`t4.html`): 90x90x10 loops gave 81,000 evaluations in 11.2 s with nothing written; extrapolated (not measured) to about 4.6 minutes per rendering at the full budget. Code: SandboxStrings.java:31-33, RenderBudget.java:39-41, SecurityConfig.java:186-187, Dockerfile:182 (excerpts below). **Lead verification (end to end):** in the running application (harness JVM `-Xmx1g`, without `-XX:+ExitOnOutOfMemoryError`), signed in as the demo administrator, one POST to `/api/v1/admin/email-templates/expiring-user/preview` with the reviewer's 1,465-byte proof-of-concept template returned HTTP 500 after 0.79 s, and the harness log shows `jakarta.servlet.ServletException: Handler dispatch failed: java.lang.OutOfMemoryError: Java heap space`. A control preview of a one-paragraph template returned 200 in 0.07 s. The harness JVM survived only because it lacks `-XX:+ExitOnOutOfMemoryError`; with the shipped flag the JVM would terminate. Severity stays High. Exploitation requires an ADMIN or AUDITOR session, an admin-scope API token, or the demo's published administrator credentials. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/mailtemplate/SandboxStrings.java
27    public String listJoin(Object items, Object separator) {
...
31        String between = separator == null ? "" : separator.toString();
32        if (items instanceof Collection<?> collection) {
33            return collection.stream().map(SandboxStrings::text).collect(Collectors.joining(between));   // no size cap

// src/main/java/com/winllc/certalert/mailtemplate/RenderBudget.java
29    static final long MAX_EVALUATIONS = 2_000_000;
32    static final long MAX_OUTPUT_CHARS = 32L * 1024 * 1024;
39    static void evaluating() {
40        long[] left = EVALUATIONS_LEFT.get();
41        if (left != null && --left[0] < 0) {       // one unit per evaluation, whatever it costs

// src/main/java/com/winllc/certalert/security/SecurityConfig.java
185                // Rendering an email template, saved or as drafted, sends and saves nothing.
186                .requestMatchers(HttpMethod.POST, EmailTemplateAdminController.PREVIEW)
187                .hasAnyRole("ADMIN", "AUDITOR")
```
```dockerfile
# Dockerfile
182 ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError" \
```

**15. Recommended remediation** - (1) Give the sandbox parser a small per-evaluation operation limit (the 7th `SpelParserConfiguration` constructor argument is `maximumOperations`, verified with `javap`). (2) Charge the size of what each evaluation produces to the rendering budget, and make `listJoin`, `toUpperCase` and `toLowerCase` build with a StringBuilder that throws past a cap such as 64K characters. (3) Drop `InlineList` from the allowed node types; neither the packaged templates nor the tests use it. (4) Put preview and validate behind a small per-replica semaphore and answer 429 or 409 when it is busy.

**16. Proposed code change**
```java
// SandboxExpressionEvaluator: small operation limit per evaluation
new SpelParserConfiguration(SpelCompilerMode.OFF, null, false, false, 0, MAX_EXPRESSION_CHARS, 500);

// RenderBudget: charge produced size
static void produced(Object v) {
    long n = v instanceof CharSequence s ? s.length() : v instanceof Collection<?> c ? c.size() : 0;
    // subtract n from a per-rendering allowance of a few million; throw "does too much" when it runs out
}
// SandboxExpressionEvaluator.evaluate, after getValue:
RenderBudget.produced(result);

// SandboxStrings.listJoin: bounded build
private static final int MAX_JOINED = 64 * 1024;
public String listJoin(Object items, Object separator) {
    if (items == null) {
        return "";
    }
    String between = separator == null ? "" : separator.toString();
    if (items instanceof Collection<?> collection) {
        StringBuilder out = new StringBuilder();
        for (Object item : collection) {
            if (!out.isEmpty()) {
                out.append(between);
            }
            out.append(text(item));
            if (out.length() > MAX_JOINED) {
                throw new TemplateProcessingException("This template does too much: a joined list is too long");
            }
        }
        return out.toString();
    }
    return text(items);
}

// EmailTemplateService.preview / validate: admission control
private final Semaphore renders = new Semaphore(2);
if (!renders.tryAcquire()) {
    throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "A preview is already running");
}
try {
    // render
} finally {
    renders.release();
}
```

### WEB-2: DataTables requests are only partly bounded; duplicate columns multiply predicates, and bad order/filter values cause 500s

| Field | Value |
|---|---|
| 1. ID | WEB-2 |
| 2. Title | DataTables requests are only partly bounded; duplicate columns multiply predicates, and bad order/filter values cause 500s |
| 3. Category | Security (authenticated denial of service) / Server-side validation / Bug |
| 4. Severity | High (raised from the reviewer's Medium by the register: any reader can make one request cost about 27 s) |
| 5. Confidence | Confirmed (lead runtime checks of both the 500s and the duplicate-column amplification) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/DataTablesRequests.java:65-90` (`bounded`), `:93-98` (`checked`); callers `src/main/java/com/winllc/certalert/web/DirectoryDataTablesController.java:87, 115`, `src/main/java/com/winllc/certalert/web/AuditController.java:131`, `src/main/java/com/winllc/certalert/pqc/web/PqcDataTablesController.java:100`; `src/main/java/com/winllc/certalert/repository/DirectorySpecifications.java:100-102` (`expiringWithinDays`) |
| 7. Class / method / plugin | `DataTablesRequests.bounded`, `DataTablesRequests.checked`, `DirectorySpecifications.expiringWithinDays`; library spring-data-jpa-datatables 8.0.0 (`DataTablesRepositoryImpl.findAll`, `SpecificationBuilder$DataTablesSpecification.initPredicatesRecursively`, `AbstractPredicateBuilder.addChild`) |
| 8. Description | `bounded()` caps `length`, refuses SearchPanes and neutralises unknown column names. It does not limit: (a) the number of columns or duplicates; the library adds one predicate per leaf with no de-duplication, so tens of thousands of `{"data":"dn","searchable":true}` entries with one global search value produce as many OR'd `LIKE '%...%'` predicates (column search values produce AND'd ones), in both the page query and the count query; (b) the order index and direction; an index past the end or an invalid `dir` throws inside the library, which stores it in `output.error`, and `checked()` turns it into `IllegalStateException` -> 500 with an ERROR log; (c) filter parameters; `expiringWithinDays` (unbounded Integer) becomes `now.plus(days, DAYS)` and huge values give a timestamp outside the database range -> 500. |
| 9. Root cause | Input validation in `bounded()` covers length and column names only. No DB statement timeout is configured and the JSON body size is not limited. |
| 10. Conditions to reproduce | Any signed-in user, including auditors (READS_BY_POST allows `/api/v1/datatables/**`): POST `/api/v1/datatables/users` with `order:[{column:999,dir:"asc"}]` -> 500; with `dir:"x"` -> 500; `?expiringWithinDays=2147483647` -> 500; with ~10-50k duplicated `dn` columns and `search.value=a` for the amplification case. |
| 11. Affected execution path | Controller -> `DataTablesRequests.bounded()` -> `repository.findAll(input, spec...)` -> `initPredicatesRecursively` (one `List.add` per leaf) -> SQL with N predicates; or `createPageable` -> `input.getColumns().get(order.getColumn())` throws -> `output.setError` -> `checked()` -> IllegalStateException -> GlobalExceptionHandler catch-all -> 500. |
| 12. User-facing / operational impact | Any signed-in role, including auditors, can make one request cost about 27 s (measured with 20,000 duplicated columns), during which it holds a Tomcat thread and, during the queries, a pooled database connection. By the lead's estimate from the measurement, about 10 such requests in parallel would occupy the default 10-connection pool and stall every database-backed request. Above ~65k bind parameters the driver fails (500). Malformed but harmless input gives 500s and ERROR stack traces in the log (see WEB-1, BUG_REPORT.md). |
| 13. Behaviour under increased load | Amplification variant: measured roughly linear in the number of duplicated columns in one body, about 1.3 ms per extra column (71 ms for a normal draw; 1,361 ms at 1,000; 7,038 ms at 5,000; 26,861 ms at 20,000, on a users table of 3,004 rows). Cost multiplies with concurrent requests, with no statement timeout to cut it off, and each request pins one pooled connection while it queries; every draw also runs an unfiltered count (GEN-7, PERFORMANCE_REPORT.md). 500 variants: not load-dependent; each request produces one 500 and one ERROR log entry. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (the DataTables client sends at most ~15 distinct columns). |
| 19. Validation / regression test | Extend DataTablesRequestsTest: duplicated columns made unsearchable; 1000 columns -> 400; order index out of range or `dir:"x"` -> 400; `expiringWithinDays` above the cap -> 400. |
| 20. Supporting evidence | Reviewer: javap of the 8.0.0 jar shows `AbstractPredicateBuilder.addChild` -> `Node.addChild(new Node(name, filter))` (no de-duplication), `initPredicatesRecursively` -> one `List.add` per leaf, and `DataTablesRepositoryImpl.findAll` catching `java/lang/Exception` into `DataTablesOutput.setError(e.toString())`. Code excerpts below. **Lead verification:** curl against the harness: order column 999 -> 500 (IndexOutOfBoundsException); dir "x" -> 500; expiringWithinDays=2147483647 -> 500 with PostgreSQL "timestamp out of range: 5881637-06-21" then UnexpectedRollbackException. Amplification probe (`tools/dupcols.js`; users table of 3,004 rows; global search `zzq`; N duplicated `dn` columns; sequential single requests): 0 extra -> 71 ms (2 KB body); 1,000 -> 1,361 ms (106 KB); 5,000 -> 7,038 ms (524 KB); 20,000 -> 26,861 ms (2 MB); all HTTP 200. Roughly linear, about 1.3 ms per extra column. The split between Hibernate SQL construction and database execution was not profiled. Reachable by any signed-in role including auditors; each request holds a Tomcat thread and, during the queries, a pooled connection. The register raised severity to High / Confirmed: any reader can make one request cost about 27 s, and about 10 in parallel would occupy the default 10-connection pool (estimate from the measurement). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/web/DataTablesRequests.java
77        if (input.getColumns() != null) {
78            for (Column column : input.getColumns()) {          // no count cap, no de-duplication
79                String path = column.getData() == null ? null : columns.get(column.getData());
80                if (path == null) {
81                    column.setSearchable(false);
82                    column.setOrderable(false);
83                    column.setSearchValue("");
84                } else {
85                    column.setData(path);
86                }
87            }
88        }
89        return input;                                             // no order or filter checks
...
94        if (output.getError() != null) {
95            throw new IllegalStateException("The table could not be read: " + output.getError());

// src/main/java/com/winllc/certalert/repository/DirectorySpecifications.java
100    public static <T extends DirectoryEntry> Specification<T> expiringWithinDays(int days, Instant now) {
101        Instant cutoff = now.plus(days, ChronoUnit.DAYS);
```

**15. Recommended remediation** - In `bounded()`, cap the number of columns and sort orders, make duplicate columns unsearchable, cap search-value length, check every order index and direction, and reject deep `start` values against `PageLimits.DEEPEST_ROW`; answer these with IllegalArgumentException (400). Clamp `expiringWithinDays` in the controller (for example 0..3650). Consider a `jakarta.persistence.query.timeout` hint or a PostgreSQL `statement_timeout` for web requests.

**16. Proposed code change**
```java
static final int MAX_COLUMNS = 64, MAX_ORDERS = 8, MAX_SEARCH = 256;
List<Column> cols = input.getColumns();
if (cols == null || cols.size() > MAX_COLUMNS) throw new IllegalArgumentException("Too many columns");
Set<String> seen = new HashSet<>();
for (Column c : cols) {
    String path = c.getData() == null ? null : columns.get(c.getData());
    if (path == null || !seen.add(path)) { c.setSearchable(false); c.setOrderable(false); c.setSearchValue(""); }
    else c.setData(path);
    if (c.getSearch() != null && c.getSearch().getValue() != null
            && c.getSearch().getValue().length() > MAX_SEARCH) throw new IllegalArgumentException("Search too long");
}
if (input.getOrder() != null) {
    if (input.getOrder().size() > MAX_ORDERS) throw new IllegalArgumentException("Too many sort columns");
    for (var o : input.getOrder())
        if (o.getColumn() == null || o.getColumn() >= cols.size()
                || !("asc".equalsIgnoreCase(o.getDir()) || "desc".equalsIgnoreCase(o.getDir())))
            throw new IllegalArgumentException("Bad sort");
}
if (input.getStart() != null && input.getStart() > PageLimits.DEEPEST_ROW) throw new IllegalArgumentException("Page too deep");
// also cap the global search length, and clamp expiringWithinDays to e.g. 0..3650 in the controller
```

### FE-2: DataTables columns with no `render` insert raw directory attributes as HTML (stored HTML injection; only the CSP keeps script from running)

| Field | Value |
|---|---|
| 1. ID | FE-2 |
| 2. Title | DataTables columns with no `render` insert raw directory attributes as HTML (stored HTML injection; only the CSP keeps script from running) |
| 3. Category | Security (stored HTML injection; stored XSS when the CSP is not enforced) |
| 4. Severity | Medium |
| 5. Confidence | Confirmed (raised from High by the register after the lead's runtime check) |
| 6. Location (file:lines) | `src/main/resources/static/js/directory-table.js:540-542` (shared column mapping); `src/main/resources/static/js/users-table.js:143, 144, 146, 163` (`title`, `employeeType`, `countryOfAffiliation`, `dn`); `src/main/resources/static/js/servers-table.js:225, 226, 242, 243, 259` (`serverUrl`, `icServerAddress`, `atoStatus`, `dutyOrganization`, `dn`); defence in depth only (server-computed values): `src/main/resources/static/js/pqc.js:108-110`, `src/main/resources/static/js/audit-table.js:84`; CSP `src/main/java/com/winllc/certalert/security/SecurityHeaders.java:24-27`; report-only switch `src/main/resources/application.yml:791` |
| 7. Class / method / plugin | `initTable` column mapping in directory-table.js; column definitions in users-table.js and servers-table.js; DataTables 3.0.4 (webjar) |
| 8. Description | Nine directory columns have no `render`, so DataTables writes the raw JSON string into the cell as HTML. The values are LDAP attributes copied verbatim into DirectoryUserRow and DirectoryServerRow. All of them are `visible: false` by default, but DataTables builds the cells for hidden columns too, the Columns menu shows them with one click, and column-chooser saves that choice in localStorage. Every other column in these tables escapes through `CertAlert.text` or `escapeHtml`. |
| 9. Root cause | `initTable` only adds `defaultContent: ''`. There is no safe default renderer, so every column has to opt into escaping, and these do not. |
| 10. Conditions to reproduce | Set a server's `ATOStatus`, or a user's `title`, to HTML such as a full-page fixed-position `<a>` reading "Session expired - sign in" that links to an external site. Sync, open /servers or /users, and switch the column on in Columns. With `ENS_CSP_REPORT_ONLY=true`, an `<img src=x onerror=...>` value executes. |
| 11. Affected execution path | LDAP -> sync -> DirectoryServer / DirectoryUser -> DirectoryDataTablesController -> DirectoryServerRow.atoStatus (or DirectoryUserRow.title) -> JSON -> DataTables cell, inserted as HTML. |
| 12. User-facing / operational impact | With the default CSP (`script-src 'self'`) script does not run, but markup and CSS do, because `style-src` allows `'unsafe-inline'`: a full-page overlay or phishing link inside the application's origin, shown to administrators and other readers. It becomes stored XSS whenever the CSP is report-only. The SecurityHeaders Javadoc presents the CSP as a backstop "where escaping has been got wrong"; here it is the only defence. |
| 13. Behaviour under increased load | Not load-dependent; every render of a table page with the column shown inserts the payload. Reach grows with the number of users who enable the column (the choice persists per user). |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A MockMvc-plus-Playwright UI test that seeds a server with `atoStatus = '<b id=x>y</b>'`, shows the column, and asserts that `#x` does not exist and the cell text is literal. A small JS unit test of the column mapping. |
| 20. Supporting evidence | Reviewer: unrendered cell data is written as HTML by DataTables (documented library behaviour; DataTables recommends `DataTable.render.text()` for untrusted data); the reviewer could not observe it because the webjars were not available offline. Code excerpts below. **Lead verification:** Playwright run: an atoStatus value `<b id="fe2-probe">` became a real element after showing the column; an inline onerror handler was blocked only by the CSP ("Executing inline event handler violates ... script-src 'self'"). |

**14. Existing code excerpt**
```js
// src/main/resources/static/js/directory-table.js
540            columns: config.columns.map(function (column) {
541                return $.extend({defaultContent: ''}, column);
542            }),

// src/main/resources/static/js/servers-table.js
242                {data: 'atoStatus', visible: false},

// src/main/resources/static/js/users-table.js
143                {data: 'title', visible: false},
```

**15. Recommended remediation** - Escape by default in `initTable`: any column without its own `render` gets a text renderer for the `display` type, so new columns are safe unless they opt out. Apply the same default in pqc.js. `DataTable.render.text()` is an equivalent alternative. Keep the CSP enforcing in production; report-only mode turns this into script execution.

**16. Proposed code change**
```js
columns: config.columns.map(function (column) {
    var c = $.extend({defaultContent: ''}, column);
    if (!c.render) {
        c.render = function (v, type) { return type === 'display' ? text(v) : v; };
    }
    return c;
}),
```

### PQX-1: The demo's embedded LDAP server listens on every interface and accepts unauthenticated writes

| Field | Value |
|---|---|
| 1. ID | PQX-1 |
| 2. Title | The demo's embedded LDAP server listens on every interface and accepts unauthenticated writes |
| 3. Category | Security (broken access control on an exposed service; privilege escalation in demo deployments) |
| 4. Severity | Medium |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/demo/DemoDirectoryServer.java:53-60`; default port `src/main/resources/application-demo.yml:38-40`; `docker-compose.demo.yml` (demo network) |
| 7. Class / method / plugin | `DemoDirectoryServer` constructor; UnboundID `InMemoryDirectoryServerConfig`, `InMemoryListenerConfig.createLDAPConfig(name, port)` |
| 8. Description | The demo directory listens on all network interfaces. It permits ADD, MODIFY, DELETE and MODIFY_DN and requires authentication for none of them. Anyone who can reach the port (default 18390) can change the directory the demo signs people in against, for example by adding an account to the admin group. This breaks the README promise "Nothing changes, whoever you are" (README.md about line 1557). |
| 9. Root cause | `InMemoryListenerConfig.createLDAPConfig(name, port)` uses a null listen address, which means all interfaces, and `InMemoryDirectoryServerConfig` allows every operation type by default. |
| 10. Conditions to reproduce | Run the demo profile (`--spring.profiles.active=demo`) on a host with a LAN or public interface, then connect anonymously to port 18390 and modify an entry. With docker-compose.demo.yml, any container on the `demo` network can also reach it, because `expose` is not needed between containers. |
| 11. Affected execution path | DemoDirectoryServer constructor builds the config -> `startListening()` on all interfaces -> DemoDirectoryLoader seeds it with `server.add`; remote LDAP clients then write to it directly. |
| 12. User-facing / operational impact | A visitor's changes persist for the life of the process. Directory attributes the application renders become attacker-controlled (which also feeds FE-2 and OUT-1 style payloads into a demo). On a demo run on a shared network, outsiders can change who is an administrator. |
| 13. Behaviour under increased load | Not load-dependent; one anonymous LDAP connection is enough. |
| 17. Estimated effort | S |
| 18. Regression risk | Low. Any demo feature that relied on remote LDAP writes would break; none was found. |
| 19. Validation / regression test | In DemoModeTest, open an LDAP connection to the demo port, attempt a modify, and assert result code 53 (unwilling to perform). |
| 20. Supporting evidence | Reviewer `Check.java` printed `listenAddress=null`, `allowed=[ABANDON, ADD, BIND, COMPARE, DELETE, EXTENDED, MODIFY, MODIFY_DN, SEARCH, UNBIND]` and `authRequired=[]`. `Check3.java`, configured exactly like DemoDirectoryServer, modified `uid=demo.admin` over an anonymous remote connection: "anonymous remote modify via 127.0.0.1 ok: owned". `Check2.java` verified the fix: the loader's in-process `server.add(...)` still succeeds and a remote add is refused with 53. **Lead verification:** the lead saw the demo LDAP listener bound on 0.0.0.0:18390 in the harness (`/proc/net/tcp` entry `00000000:47D6`). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/demo/DemoDirectoryServer.java
53            InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(baseDn);
...
57            config.setSchema(null);
58            config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("demo", port));
59            this.server = new InMemoryDirectoryServer(config);
60            this.server.startListening();
```

**15. Recommended remediation** - Bind the listener to the loopback address and allow only read operations over LDAP; the loader writes in-process and is unaffected. If remote demo access to the directory is ever wanted, require a bind for it.

**16. Proposed code change**
```java
config.setListenerConfigs(
        InMemoryListenerConfig.createLDAPConfig("demo", InetAddress.getLoopbackAddress(), port, null));
config.setAllowedOperationTypes(
        OperationType.BIND, OperationType.SEARCH, OperationType.COMPARE,
        OperationType.ABANDON, OperationType.UNBIND, OperationType.EXTENDED);
```

### SYNC-7: Entries deleted by the changelog leave no audit record, and their hand-entered data goes immediately and unrecorded

| Field | Value |
|---|---|
| 1. ID | SYNC-7 |
| 2. Title | Entries deleted by the changelog leave no audit record, and their hand-entered data goes immediately and unrecorded |
| 3. Category | Security (audit completeness / repudiation) |
| 4. Severity | Medium |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java:94-110` (apply: DELETE and MODRDN), `:141`, `:145-167` (removed); compare `src/main/java/com/winllc/certalert/service/DirectoryPruneService.java:77-89` (ENTRY_PRUNED) |
| 7. Class / method / plugin | `DirectoryChangeApplier.apply`, `DirectoryChangeApplier.removed`, `DirectoryChangeApplier.reread`; called from `ChangelogConnector.applyAndAdvance` |
| 8. Description | `removed()` bulk-deletes user and server rows with JPQL. Through ON DELETE CASCADE (V3, V6, V8) that also removes their certificates, hand-added contacts, email aliases and project memberships. It writes no AuditEvent. That covers an LDAP delete, every modrdn (the old name is always removed), an entry that stops matching the filter, and, because of SYNC-1 (BUG_REPORT.md), any DN containing "/" on every modify. The prune does the same deletion with an ENTRY_PRUNED record and safety guards; README.md:3954 lists "every entry change" in the data category of the audit stream. |
| 9. Root cause | The changelog path was not given the audit step the prune has. |
| 10. Conditions to reproduce | Enable the changelog connector, delete or rename a cached entry in LDAP, then query `audit_event` for the subject: only the earlier events exist and there is no deletion. |
| 11. Affected execution path | ChangelogConnector.applyAndAdvance -> DirectoryChangeApplier.apply (DELETE / MODRDN, or ADD / MODIFY that falls through to `removed(dn)` at :141) -> removed -> `userRepository.deleteByDn` / `serverRepository.deleteByDn` -> cascade. |
| 12. User-facing / operational impact | The audit trail cannot answer "where did this entry, its contacts or its project membership go". Hand-entered data is lost with no trace. Combined with SYNC-1, data disappears repeatedly with no record (cross-cutting root cause 7). |
| 13. Behaviour under increased load | Scales with the changelog change rate: one unaudited deletion per DELETE or MODRDN, per entry that stops matching, and (with SYNC-1) per modify of a "/" DN. |
| 17. Estimated effort | M |
| 18. Regression risk | Low |
| 19. Validation / regression test | Delete and rename an entry through LDAP, poll, and assert one removal audit event per deleted row with actor `changelog`. |
| 20. Supporting evidence | `grep audit service/DirectoryChangeApplier.java` finds nothing. Code excerpts below (DirectoryChangeApplier.java:96, :100, :150). No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/service/DirectoryChangeApplier.java
94    public Outcome apply(ChangelogEntry change, Instant now) {
95        return switch (change.changeType()) {
96            case DELETE -> removed(change.targetDn());
97            case ADD, MODIFY -> reread(change.targetDn(), now);
...
99            case MODRDN -> {
100                Outcome removed = removed(change.targetDn());
...
146    private Outcome removed(String dn) {
147        Set<String> names = new LinkedHashSet<>(List.of(asTheSweepNamesIt(dn), dn));
148        Integer deleted = transaction.execute(status -> {
149            int count = 0;
150            for (String name : names) {
151                count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
152            }
...
163        if (deleted != null && deleted > 0) {
164            log.debug("Removed '{}' from the cache", dn);     // no audit record
```
(Line numbers read at 6c83737; the reviewer cited `:150` for the delete loop, which sits at lines 150-152.)

**15. Recommended remediation** - Inside the same `transaction.execute`, select id, DN and name of the rows about to be deleted, delete them, and record one removal event per row with the changelog as actor, in the same way the prune records ENTRY_PRUNED. Consider updating the DN in place for MODRDN instead of delete plus insert, which would preserve hand-entered data. Fix SYNC-1 (BUG_REPORT.md) at the same time.

**16. Proposed code change**
```java
Integer deleted = transaction.execute(status -> {
    List<PrunableEntry> going = new ArrayList<>();
    int count = 0;
    for (String name : names) {
        going.addAll(userRepository.findPrunableByDn(name));
        going.addAll(serverRepository.findPrunableByDn(name));
        count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
    }
    auditService.recordAll(going.stream()
            .map(e -> AuditEvent.about(ref(e), AuditAction.ENTRY_REMOVED,
                    "Deleted: the directory reported it %s".formatted(change.changeType()), now)
                    .by(AuditActors.CHANGELOG))
            .toList());
    return count;
});
```

### AUD-7: LIKE patterns built from user search terms are not escaped

| Field | Value |
|---|---|
| 1. ID | AUD-7 |
| 2. Title | LIKE patterns built from user search terms are not escaped |
| 3. Category | Correctness of input handling in queries (not SQL injection: the pattern is passed as a bind parameter) |
| 4. Severity | Low |
| 5. Confidence | Confirmed (by the LIKE semantics of H2 and PostgreSQL) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditQuery.java:111-114`; `src/main/java/com/winllc/certalert/repository/AuditSpecifications.java:50, 64`; existing helper for comparison `src/main/java/com/winllc/certalert/service/AllowedBaseDnService.java:250, 262-264` (`escapeLike` with `escape '!'`) |
| 7. Class / method / plugin | `AuditQuery.like(String)`, `AuditSpecifications` term predicates |
| 8. Description | Terms are lowercased and wrapped in `%`, but `%`, `_` and backslash pass through. `_` and `%` act as wildcards. Backslash is the default LIKE escape character in both H2 and PostgreSQL, so searching for a DN exactly as LDAP renders it, such as `cn=Smith\, John`, matches a literal comma where the stored value has `\,`, and finds nothing. |
| 9. Root cause | No escape helper is used on these paths, although AllowedBaseDnService already has one. |
| 10. Conditions to reproduce | Store an audit event whose subject DN contains `\,` and search for that exact DN; or search for `_` and observe matches on any single character. |
| 11. Affected execution path | Audit search request -> AuditQuery / AuditSpecifications -> `"%" + term + "%"` -> `builder.like(builder.lower(...), pattern)` -> database LIKE with default escape. |
| 12. User-facing / operational impact | Searches for escaped DNs return nothing, and wildcard characters broaden searches unexpectedly; an investigator may wrongly conclude that no event exists for a subject. |
| 13. Behaviour under increased load | Not load-dependent; affects the correctness of each search. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Store an event whose subjectDn contains `\,` and search with that exact DN; search for `_` and assert it matches only literal underscores. |
| 20. Supporting evidence | Code excerpts below. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/audit/AuditQuery.java
111    private static String like(String value) {
112        String escaped = value.trim().toLowerCase(Locale.ROOT);
113        return "%" + escaped + "%";

// src/main/java/com/winllc/certalert/repository/AuditSpecifications.java
50        String pattern = "%" + term.trim().toLowerCase(Locale.ROOT) + "%";
```

**15. Recommended remediation** - Use one shared helper that escapes `!`, `%` and `_` with an explicit escape character, and pass that escape character to every `like(...)` call, as AllowedBaseDnService already does.

**16. Proposed code change**
```java
static String contains(String v) {
    String t = v.trim().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_");
    return "%" + t + "%";
}
builder.like(builder.lower(root.get("subjectDn")), contains(term), '!');
```

### AUD-12: Anonymous web requesters are recorded with actor type `system`

| Field | Value |
|---|---|
| 1. ID | AUD-12 |
| 2. Title | Anonymous web requesters are recorded with actor type `system` |
| 3. Category | Audit accuracy (attribution) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditContext.java:63-68` |
| 7. Class / method / plugin | `AuditContext.actorOf` |
| 8. Description | `actorOf` maps a null, anonymous or unauthenticated user to `Actor.system(null)`. Access denials from anonymous clients (AUD-5) are therefore attributed to "system", mixed with the application's own jobs, and slip past filters on `actor.type=anonymous`. |
| 9. Root cause | No distinction between "no user because this is a background job" and "no user because the HTTP caller is anonymous". |
| 10. Conditions to reproduce | Send an anonymous POST that fails CSRF (for example to any path without a session) and read the resulting `access.denied` record: actor type is `system`. |
| 11. Affected execution path | AuditingAccessDeniedHandler / AccessDenials -> AuditContext.actorOf(anonymous authentication) -> `Actor.system(null)` -> AuditLog.write. |
| 12. User-facing / operational impact | Anonymous probing is hidden among system events in the SIEM; detection rules keyed on anonymous actors miss it. |
| 13. Behaviour under increased load | The number of misattributed records grows with anonymous denial volume, which AUD-5 shows can reach about 10,000 per minute per replica. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (SIEM content changes for anonymous 403s). |
| 19. Validation / regression test | An anonymous CSRF 403 should produce `actor.type == "anonymous"`. |
| 20. Supporting evidence | Code excerpt below. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/audit/AuditContext.java
        if (authentication == null
                || authentication instanceof AnonymousAuthenticationToken
                || !authentication.isAuthenticated()) {
            return AuditRecord.Actor.system(null);
```

**15. Recommended remediation** - When the call happens inside an HTTP request (RequestContextHolder has attributes), return `Actor.anonymous(null)`; keep `system` for background threads.

**16. Proposed code change**
```java
if (authentication == null
        || authentication instanceof AnonymousAuthenticationToken
        || !authentication.isAuthenticated()) {
    return RequestContextHolder.getRequestAttributes() != null
            ? AuditRecord.Actor.anonymous(null)
            : AuditRecord.Actor.system(null);
}
```

### OPS-8: Health details are shown to any signed-in user, not only administrators

| Field | Value |
|---|---|
| 1. ID | OPS-8 |
| 2. Title | Health details are shown to any signed-in user, not only administrators |
| 3. Category | Security / information disclosure (misconfiguration) |
| 4. Severity | Low |
| 5. Confidence | Confirmed (actuator bytecode) |
| 6. Location (file:lines) | `src/main/resources/application.yml:186-188` (`show-details: when-authorized`, no `management.endpoint.health.roles`); `src/main/java/com/winllc/certalert/security/SecurityConfig.java:130-131` (`/actuator/health/**` permitAll); `README.md:853`; detail source example `src/main/java/com/winllc/certalert/audit/AuditHealthIndicator.java:50` |
| 7. Class / method / plugin | Spring Boot Actuator 4.1.1 `Show.isAuthorized`; health endpoint configuration |
| 8. Description | In spring-boot-actuator 4.1.1, `Show.isAuthorized` returns false when there is no principal, then returns true when the configured roles are empty, before any role check. With `when-authorized` and no roles configured, every signed-in user is "authorized" to see health details. |
| 9. Root cause | `management.endpoint.health.roles` is missing. |
| 10. Conditions to reproduce | Sign in as a non-admin user and GET `/actuator/health`. |
| 11. Affected execution path | GET /actuator/health (permitAll) -> HealthEndpoint -> `Show.isAuthorized(principal, roles=[])` -> true -> component details rendered. |
| 12. User-facing / operational impact | Any signed-in user sees every component's details, including the audit file's absolute path, the database product, disk space figures and directory health. This contradicts README.md:853 ("Details are shown only to administrators.") and gives reconnaissance data to ordinary users. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S (reviewer: XS) |
| 18. Regression risk | Low |
| 19. Validation / regression test | In AuthenticationTest, assert that a non-admin user gets no `components` in `/actuator/health` and an admin does. |
| 20. Supporting evidence | Bytecode of `Show.isAuthorized`: `getPrincipal()` -> `ifnonnull` ...; `CollectionUtils.isEmpty(roles)` -> `iconst_1; ireturn`. No `roles:` key appears anywhere in application*.yml. No lead runtime verification in the register. |

**14. Existing code excerpt**
```yaml
# src/main/resources/application.yml
183    web:
184      exposure:
185        include: health,info,metrics,loggers,prometheus
186  endpoint:
187    health:
188      show-details: when-authorized
```

**15. Recommended remediation** - Add `management.endpoint.health.roles: ADMIN`. Check whether this Spring Boot version expects `ADMIN` or `ROLE_ADMIN` against the authorities the application grants, and pin the behaviour with a test.

**16. Proposed code change**
```yaml
  endpoint:
    health:
      show-details: when-authorized
      roles: ADMIN   # confirm ADMIN vs ROLE_ADMIN for Spring Boot 4.1.1
```

### OPS-10: Third-party images that ship or run in CI are pinned by tag only, and nothing verifies Gradle dependencies

| Field | Value |
|---|---|
| 1. ID | OPS-10 |
| 2. Title | Third-party images that ship or run in CI are pinned by tag only, and nothing verifies Gradle dependencies |
| 3. Category | Supply chain / reproducibility (vulnerable and tampered dependencies) |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `scripts/release-bundle.sh:31` (POSTGRES_IMAGE by tag), `:84-87` (pulled at release time); `deploy/helm/cert-alert/values.yaml:426-428` (embedded postgres `tag: 17.11-alpine`, no digest); `docker-compose.yml` (postgres `17-alpine`); `docker-compose.demo.yml` (`busybox:1.37`); `.github/workflows/ci.yml:224` (kubeconform CRDs-catalog from the `main` branch), `:392` (Trivy only on the app image); no `gradle/verification-metadata.xml`, no dependency locking |
| 7. Class / method / plugin | Release bundle script, Helm chart values, compose files, CI workflow, Gradle build |
| 8. Description | The PostgreSQL image saved into the customer release bundle is pulled by tag at release time and is not Trivy-scanned (Trivy runs only on the app image). The chart's embedded database image and the compose images are tag-pinned. kubeconform reads CRD schemas from an unpinned branch. Gradle dependencies have no verification metadata or locking (the wrapper does have `distributionSha256Sum`). By contrast, the CI test-postgres job pins `postgres:17.11-alpine` by digest. |
| 9. Root cause | Digest pinning and scanning were applied to the application image and CI actions but not to the third-party images that ship in the bundle and chart, nor to Gradle artifacts. |
| 10. Conditions to reproduce | Run `scripts/release-bundle.sh` twice after the upstream `17.11-alpine` tag moves: the two bundles contain different, unscanned database images. |
| 11. Affected execution path | Release workflow -> `release-bundle.sh` -> `docker pull ${POSTGRES_IMAGE}` -> image saved into the bundle -> customer install; Helm install -> embedded postgres by tag; Gradle build -> unverified artifacts. |
| 12. User-facing / operational impact | Customers can receive an unscanned database image that changes between two releases built by the same script; a compromised or broken upstream tag goes straight into customer bundles. Builds are not bit-for-bit reproducible. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A `check-release-bundle.sh` assertion that every bundled image is referenced by digest; a CI step that Trivy-scans the bundled PostgreSQL image. |
| 20. Supporting evidence | `scripts/release-bundle.sh:31` and `values.yaml:426-428` excerpts below; ci.yml:57 pins the CI test database by digest (`postgres:17.11-alpine@sha256:b0f9...`). No lead runtime verification in the register. |

**14. Existing code excerpt**
```sh
# scripts/release-bundle.sh
31 POSTGRES_IMAGE=${POSTGRES_IMAGE:-docker.io/library/postgres:17.11-alpine}
```
```yaml
# deploy/helm/cert-alert/values.yaml
426      repository: docker.io/library/postgres
427      tag: 17.11-alpine
428      pullPolicy: IfNotPresent
```

**15. Recommended remediation** - Pin `POSTGRES_IMAGE` and the chart's embedded image by digest and let Dependabot's docker ecosystem bump them; Trivy-scan the bundled image in the image job before `release-bundle.sh`; pin the CRDs-catalog to a commit SHA; consider `./gradlew --write-verification-metadata sha256` and dependency locking.

**16. Proposed code change**
```sh
# scripts/release-bundle.sh (digest placeholder; take the value from the scanned image)
POSTGRES_IMAGE=${POSTGRES_IMAGE:-docker.io/library/postgres:17.11-alpine@sha256:<digest>}
```
```yaml
# deploy/helm/cert-alert/values.yaml
      repository: docker.io/library/postgres
      tag: 17.11-alpine
      digest: sha256:<digest>   # rendered as repository@digest by the template
```

### OPS-12: JAVA_OPTS is word-split by an unquoted `sh -c`, and the truststore password ends up on the java command line

| Field | Value |
|---|---|
| 1. ID | OPS-12 |
| 2. Title | JAVA_OPTS is word-split by an unquoted `sh -c`, and the truststore password ends up on the java command line |
| 3. Category | Security hygiene (secret exposure) / robustness |
| 4. Severity | Low |
| 5. Confidence | Confirmed |
| 6. Location (file:lines) | `Dockerfile:205`; `deploy/helm/cert-alert/templates/_helpers.tpl:316-325` (password at :321); `deploy/helm/cert-alert/templates/deployment.yaml:166-168`; `deploy/release/env.template:353-356` |
| 7. Class / method / plugin | Container ENTRYPOINT; Helm helper `cert-alert.javaOpts`; release bundle environment template |
| 8. Description | `exec java $JAVA_OPTS -jar ...` expands JAVA_OPTS unquoted, so it is word-split and glob-expanded. The chart builds `-Djavax.net.ssl.trustStorePassword=$(CA_TRUSTSTORE_PASSWORD)`, which Kubernetes expands from the secret environment variable, and env.template tells bundle users to put the password in JAVA_OPTS. |
| 9. Root cause | A secret is passed as a JVM system property on the command line, and the entrypoint relies on shell word-splitting for JAVA_OPTS. |
| 10. Conditions to reproduce | Configure a CA truststore with a password; inspect `/proc/1/cmdline`, `ps`, or `jcmd <pid> VM.command_line` inside the pod. Separately, a password containing a space, `*` or `?` breaks or alters startup. |
| 11. Affected execution path | Helm render -> JAVA_OPTS with `$(CA_TRUSTSTORE_PASSWORD)` -> Kubernetes env expansion -> `sh -c "exec java $JAVA_OPTS ..."` -> process argv. |
| 12. User-facing / operational impact | The truststore password is readable by anything in the pod's PID namespace and in diagnostic output; passwords with shell-special characters break startup. |
| 13. Behaviour under increased load | Not load-dependent. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | A container test that starts with a truststore password containing a space, and asserts that the password does not appear in `/proc/1/cmdline`. |
| 20. Supporting evidence | `Dockerfile:205` and `_helpers.tpl:321` excerpts below. No lead runtime verification in the register. |

**14. Existing code excerpt**
```dockerfile
# Dockerfile
205 ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar \"$@\"", "--"]
```
```yaml
# deploy/helm/cert-alert/templates/_helpers.tpl
320 {{- if or .Values.caTruststore.password .Values.caTruststore.passwordExistingSecret -}}
321 {{- $opts = printf "%s -Djavax.net.ssl.trustStorePassword=$(CA_TRUSTSTORE_PASSWORD)" $opts -}}
322 {{- end -}}
```

**15. Recommended remediation** - Keep JAVA_OPTS for JVM flags only. Either pass the truststore through Spring SSL bundles, or through `JDK_JAVA_OPTIONS` with an @argfile written from the mounted secret file, or use a PKCS12 truststore without a password (trust anchors need none). Update env.template so bundle users no longer put the password in JAVA_OPTS.

**16. Proposed code change**
```yaml
{{/* _helpers.tpl: no secret on the command line; the trust store is a password-less PKCS12 */}}
{{- if .Values.caTruststore.existingSecret -}}
{{- $opts = printf "%s -Djavax.net.ssl.trustStore=/etc/cert-alert/ca/%s -Djavax.net.ssl.trustStoreType=%s" $opts .Values.caTruststore.key .Values.caTruststore.type -}}
{{- end -}}
{{- /* password option removed; if a password is unavoidable, deliver it via an @argfile
       generated from the mounted secret and referenced from JDK_JAVA_OPTIONS */ -}}
```

### OUT-6: Log injection via CDP URLs and directory host names

| Field | Value |
|---|---|
| 1. ID | OUT-6 |
| 2. Title | Log injection via CDP URLs and directory host names |
| 3. Category | Security (log integrity) |
| 4. Severity | Low |
| 5. Confidence | Confirmed (CR/LF survive certificate parsing) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/revocation/CrlStore.java:271, 273`; `src/main/java/com/winllc/certalert/revocation/RevocationFetcher.java:275`; `src/main/java/com/winllc/certalert/service/ServerProbeService.java:150`; `src/main/java/com/winllc/certalert/pqc/PqcEndpointTestService.java:199`; input handling `src/main/java/com/winllc/certalert/revocation/RevocationEndpoints.java:110-114` (`fetchable`), `:118-119` (`text`) |
| 7. Class / method / plugin | `CrlStore.download`, `RevocationFetcher` URL check, `ServerProbeService.probe`, `PqcEndpointTestService`; `RevocationEndpoints.fetchable` / `text` |
| 8. Description | `RevocationEndpoints.text` only `trim()`s and `fetchable` checks only the scheme prefix, so a CDP URI containing CR/LF reaches log statements that interpolate the URL or the directory-supplied host verbatim. CachedCertificate splits stored URLs on spaces, so a forged line must use tabs, which is easy. |
| 9. Root cause | These log sites do not use the project's `LogSafe.oneLine` convention, and URLs are not checked for control characters. |
| 10. Conditions to reproduce | Publish a certificate with a CDP URI such as `http://x/a` followed by CR LF and a forged log line; wait for a revocation run that fails to fetch it. |
| 11. Affected execution path | Sweep -> CertificateParser -> RevocationEndpoints (URL kept with CR/LF) -> revocation run -> CrlStore.download -> `log.warn/info("... from {}: {}", url, ...)`. Probe path: directory host -> ServerProbeService:150 log line. |
| 12. User-facing / operational impact | Forged log lines or SIEM events with the plain console pattern; misleading incident timelines. |
| 13. Behaviour under increased load | Scales with the number of revocation fetch failures and probes that log the value; one log line per failed fetch per run. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (writer's estimate; the reviewer gave none): URLs with control characters are not usable URLs. |
| 19. Validation / regression test | RevocationEndpointsTest asserting that a URI with `\r\n` is dropped; a log-capture test that a host with CR/LF produces one log line. |
| 20. Supporting evidence | Reviewer harness `der/Crlf.java`: a CDP URI with an embedded CRLF and a forged `WARN` line survives CertificateFactory and Der extraction with the CRLF intact. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/revocation/CrlStore.java
271                log.warn("Did not fetch a CRL from {}: {}", url, describe(e));
...
273                log.info("Could not fetch a CRL from {}: {}", url, describe(e));
```

**15. Recommended remediation** - Reject any control character in `fetchable()`, and wrap the URL, host and exception-message arguments of these log statements in `LogSafe.oneLine(...)`.

**16. Proposed code change**
```java
// RevocationEndpoints.fetchable
if (url.chars().anyMatch(c -> c < 0x21 || c == 0x7f)) {
    return false;
}

// CrlStore.download
log.warn("Did not fetch a CRL from {}: {}", LogSafe.oneLine(url), LogSafe.oneLine(describe(e)));
```

---

## High-confidence findings

### OUT-2: CRL cache is bounded by DER bytes, but parsed CRLs take about 12-15x that on the heap; in-flight downloads are not counted

| Field | Value |
|---|---|
| 1. ID | OUT-2 |
| 2. Title | CRL cache is bounded by DER bytes, but parsed CRLs take about 12-15x that on the heap; in-flight downloads are not counted |
| 3. Category | Availability / resource limits (memory exhaustion) |
| 4. Severity | High |
| 5. Confidence | High confidence (heap ratio measured; a real OutOfMemoryError needs runtime validation) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/revocation/CrlStore.java:186-212` (`evictBeyondLimit`; `long total = heldBytes();` at :188), `:255-265` (download: `mine.complete` :259, `evictBeyondLimit` :264, `verify` :265); `src/main/java/com/winllc/certalert/revocation/RevocationFetcher.java:288-345` (Limited body: ByteArrayOutputStream then `toByteArray()`); `src/main/resources/application.yml:530` (`workers: 8`), `:533-534` (comment), `:535` (`crl-cache-max-bytes: 67108864`), `:537` (`max-crl-bytes: 16777216`) |
| 7. Class / method / plugin | `CrlStore.evictBeyondLimit`, `CrlStore.download`, `CrlStore.fetch`; `RevocationFetcher` Limited body; JDK `CertificateFactory.generateCRL` |
| 8. Description | The cache limit counts the DER `bytes.length`; application.yml:533-534 admits that "a parsed list is several times that on the heap", and it is 12-15x as measured. The default 64 MiB cap therefore holds about 0.8-0.9 GB, while the default container (1536Mi at 75%) gives a heap of about 1.15 GB. Downloads in progress "weigh nothing" (comment above :186): each holds the ByteArrayOutputStream (whose doubling buffer can reach about 2x), the `toByteArray()` copy and about 200 MB of parse, and distinct URLs download concurrently across the 8 workers. The CRL is cached (:259, :264) before it is verified (:265), so lists from unknown or forged issuers are held as well. |
| 9. Root cause | The heap cost is assumed to be a small multiple of the DER size; neither the parsed size nor concurrent in-flight bytes are bounded. |
| 10. Conditions to reproduce | An attacker publishes certificates whose CDPs point at their own server, serving near-16 MiB CRLs (`allowed-hosts` is empty by default, meaning anywhere). An organisation with several large real CRLs (federal bridge or DoD-scale lists) can approach the same state without any attacker. |
| 11. Affected execution path | RevocationPageProcessor workers -> RevocationChecker -> CrlStore.fetch -> download -> RevocationFetcher (Limited) -> `generateCRL` -> `mine.complete` (held) -> `evictBeyondLimit` (DER bytes) -> `verify`. |
| 12. User-facing / operational impact | OutOfMemoryError leads to JVM exit (ExitOnOutOfMemoryError), repeated on each revocation run. |
| 13. Behaviour under increased load | Scales with the number of distinct large CRL URLs fetched at once (up to the 8 revocation workers) and with the number of large CRLs the cache holds; the heap held is about 12-15x the bytes the cache counts. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium (cache hit rate). |
| 19. Validation / regression test | CrlStoreTest with a 300k-entry CRL asserting that the held estimate respects the heap budget; two concurrent large downloads asserting that the second waits. |
| 20. Supporting evidence | Reviewer measurements (harnesses `crl/Crl.java`, `crl/Crl2.java`): 750,000 minimal entries (16,467,263 bytes) -> about 220 MB retained, 14.1x, parse 779 ms; 330,000 realistic entries (128-bit serial plus reason code, 16,334,227 bytes) -> about 190 MB, 12.3x; 200,000 entries (4.37 MB) -> about 62 MB, 15x. Code excerpts below; defaults at application.yml:530-537. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/revocation/CrlStore.java
183     * fetched whatever its size: it is about to be used. Failures and downloads under way
184     * weigh nothing and are left alone.
...
188        long total = heldBytes();                     // DER bytes, not heap
...
255            byte[] bytes = with.get(url, ACCEPT);
256            X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509")
257                    .generateCRL(new ByteArrayInputStream(bytes));
258            Held fetched = new Held(crl, keepUntil(crl, clock.instant()), bytes.length);
259            mine.complete(fetched);                   // held before verification
...
264            evictBeyondLimit(url);
265            return Optional.of(verify(fetched, url, issuer));
```

**15. Recommended remediation** - Weight cache entries by estimated heap (for example entries x ~250 + bytes, or measure once per parse), or keep only a compact set of revoked serials plus validity instead of the X509CRL. Bound concurrent in-flight bytes with a semaphore (for example 2 x max-crl-bytes). Derive the default cap from `Runtime.maxMemory()` (for example 15%). Do not cache a CRL before verification when its issuer is unknown.

**16. Proposed code change**
```java
private final Semaphore inFlightBytes = new Semaphore(2 * maxCrlBytes);   // permits = bytes

private Optional<Fetched> download(String url, X509Certificate issuer, Source with, CompletableFuture<Held> mine) {
    inFlightBytes.acquireUninterruptibly(maxCrlBytes);
    try {
        byte[] bytes = with.get(url, ACCEPT);
        X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(bytes));
        int entries = crl.getRevokedCertificates() == null ? 0 : crl.getRevokedCertificates().size();
        long weight = bytes.length + 250L * entries;                 // estimated heap, not DER bytes
        Held fetched = new Held(crl, keepUntil(crl, clock.instant()), weight);
        Fetched verified = verify(fetched, url, issuer);             // verify before holding
        mine.complete(fetched);
        evictBeyondLimit(url);
        return Optional.of(verified);
    } finally {
        inFlightBytes.release(maxCrlBytes);
    }
}
// and: default crl-cache-max-bytes = 15% of Runtime.getRuntime().maxMemory()
```

### SEC-1: Certificate and SSO sign-in still accept directory entries that were deleted, disabled or locked

| Field | Value |
|---|---|
| 1. ID | SEC-1 |
| 2. Title | Certificate and SSO sign-in still accept directory entries that were deleted, disabled or locked |
| 3. Category | Security (authentication / de-provisioning; privilege retention) |
| 4. Severity | High |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/X509DirectoryUserDetailsService.java:97-136, 145-188` (`byPublishedCertificate`); `src/main/java/com/winllc/certalert/security/sso/SsoIdentityResolver.java` (resolves against the same cache); `src/main/java/com/winllc/certalert/security/DirectoryStanding.java:28-31` (the live check, used elsewhere); `src/main/resources/application.yml:284-287, 334-340`; `README.md:1045-1046` |
| 7. Class / method / plugin | `X509DirectoryUserDetailsService.loadUserDetails`, `matchedPerson`, `byPublishedCertificate`; `SsoIdentityResolver`; `DirectoryPrincipalResolver.principalFor` |
| 8. Description | Certificate sign-in is decided entirely from the local cache: `cached_certificate` leads to `DirectoryUser`. Nothing checks whether the entry still exists in the directory, whether the account is disabled or locked (nsAccountLock, AD ACCOUNTDISABLE, password-policy lockout), or how recently it was synced. Periodic sweeps never delete entries they stop seeing; only the prune job does (off by default, waits 30 days), and the changelog connector that also removes deletes is off by default. A person removed from the directory keeps signing in with their certificate indefinitely, as long as the CA has not revoked it; if `admin-identifiers` names their uid or DN they keep admin rights. The same applies to SSO sign-ins that map onto a stale cached entry. |
| 9. Root cause | Interactive sign-in trusts the cache as if it were the directory. The standing and freshness logic (`DirectoryStanding`) exists only for long-lived credentials (API tokens, scheduled reports). |
| 10. Conditions to reproduce | Default config: `require-known-certificate=true`, `prune.enabled=false`, `changelog.enabled=false`. User U has a published certificate. Delete U's entry from the directory, or set `nsAccountLock: true`, and do not revoke the certificate. Run a sweep. Present the certificate: sign-in succeeds, and the DN-based admin role still applies. |
| 11. Affected execution path | `X509AuthenticationFilter` -> `X509DirectoryUserDetailsService.loadUserDetails` -> `matchedPerson` -> `byPublishedCertificate` (fingerprint lookup; only revoked, ambiguous and the cached dates are checked) -> `resolver.principalFor`. SSO: `SsoIdentityResolver` against the same cached entries. |
| 12. User-facing / operational impact | De-provisioned or locked users keep read access to the certificate inventory, and may keep admin access, until a manual prune. The README promises that removal takes effect at once, so operators will assume access was revoked when it was not. Group-based roles do drop (DirectoryGroups fails to read a deleted DN and yields no groups); roles from uid/DN identifiers remain. |
| 13. Behaviour under increased load | Not load-dependent: every sign-in by an affected person succeeds. The fix adds one LDAP read per sign-in (cached for ACTIVE answers); keep it outside the DB transaction (see SEC-2, PERFORMANCE_REPORT.md). |
| 17. Estimated effort | M |
| 18. Regression risk | Medium: it adds an LDAP read on the sign-in path, and a directory-outage (UNREACHABLE) policy has to be chosen. |
| 19. Validation / regression test | An X.509 sign-in integration test where the cached entry exists but the stubbed directory reports it missing, and another where it reports `nsAccountLock=true`; both expect 401 and an `auth.login` failure record. The same pair for SSO. |
| 20. Supporting evidence | Code excerpts below (X509DirectoryUserDetailsService.java:145-187; application.yml:284-287 and 334-340; DirectoryStanding.java:28-31; README.md:1045-1046). `lastSyncedAt` is read only by the prune repository queries (DirectoryUserRepository.java:90-107); deletion outside prune happens only in DirectoryChangeApplier.java:145-161 (the changelog path). **Lead verification:** grep shows `DirectoryStanding.of` is called only from ApiTokens (lines 158, 266, 385) and ScheduledReports (line 326), never on sign-in; README.md:1045-1046 promises immediate effect. Not reproduced at runtime. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/security/X509DirectoryUserDetailsService.java
145    private Optional<DirectoryUser> byPublishedCertificate(X509Certificate certificate, String subject) {
146        String fingerprint = CertificateFingerprints.sha256(certificate);
147        List<CachedCertificate> matches = certificateRepository.findByFingerprint(fingerprint);
...
175        CachedCertificate cached = owned.getFirst();
176        Instant now = Instant.now(clock);
177        if (cached.getNotAfter() != null && now.isAfter(cached.getNotAfter())) {
...
187        return Optional.of(cached.getUser());          // no directory standing, no freshness check

// src/main/java/com/winllc/certalert/security/DirectoryStanding.java
28 * <p>For what acts on somebody's authority long after they signed in - an API token, a
29 * scheduled report - which must stop when the person stops: deleted, disabled, locked, or no
30 * longer an administrator. Read from the live directory with the service account, never from
31 * the cached copy (which keeps entries the sweep has stopped seeing until a prune) and never
```
```text
README.md
1045 A certificate is checked on every request it is presented with, not remembered by the
1046 session: removing it from the directory, or its authority revoking it, takes effect at once.
```

**15. Recommended remediation** - Check directory standing at sign-in for X.509 and SSO, using the existing `DirectoryStanding` (it caches ACTIVE answers and has single-flight). Do the check outside the DB transaction (see SEC-2) and choose an explicit policy for UNREACHABLE. As a cheaper or additional safeguard, refuse cached entries whose `lastSyncedAt` is older than a configurable multiple of the sweep interval after the last successful full sweep. Correct the README sentence.

**16. Proposed code change**
```java
public UserDetails loadUserDetails(PreAuthenticatedAuthenticationToken token) {
    X509Certificate certificate = certificateOf(token);
    checks.check(certificate, chainOf(token, certificate));
    DirectoryPrincipal who = (DirectoryPrincipal) readOnly.execute(s -> matchedPerson(certificate));
    DirectoryStanding.Standing standing = directoryStanding.of(who.getDirectoryDn(), signInStandingCacheFor);
    switch (standing.state()) {
        case GONE, DISABLED -> throw new DisabledException("Directory entry is gone, disabled or locked");
        case UNREACHABLE -> { if (!properties.getX509().isStandingFailOpen()) throw new DisabledException("Directory unreachable"); }
        default -> {}
    }
    return who;
}
// apply the same check in SsoIdentityResolver
```

### AUD-1: The username typed at a failed login goes into the audit trail without a length limit or cleaning, creating poison events

| Field | Value |
|---|---|
| 1. ID | AUD-1 |
| 2. Title | The username typed at a failed login goes into the audit trail without a length limit or cleaning, creating poison events |
| 3. Category | Reliability / Security (audit integrity, denial of service) |
| 4. Severity | Medium |
| 5. Confidence | High confidence (the UDP size limit was confirmed by experiment; the PostgreSQL NUL rejection is standard PostgreSQL behaviour, not run here) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuthenticationAudit.java:151-154, 173`; `src/main/java/com/winllc/certalert/audit/AuditRecord.java:106-107`; `src/main/java/com/winllc/certalert/domain/AuditEvent.java:141-142, 207, 214`; `src/main/java/com/winllc/certalert/audit/SyslogForwarder.java:110-118`; `src/main/java/com/winllc/certalert/audit/AuditDeliveryService.java:182-198` |
| 7. Class / method / plugin | `AuthenticationAudit` failure handler, `AuditRecord.Actor.anonymous`, `AuditEvent` constructor (`clip`), `SyslogForwarder.send` (UDP), `AuditDeliveryService.deliverBatch` |
| 8. Description | The actor id of a failed sign-in is the raw username from the login form. Detail, reason and target values are clipped to 1000 characters and redacted; the actor id and name are not. The id is written in full into the `line` column (VARCHAR(100000)); only the `actor_id` and `actor` columns are clipped, to 320 characters, and they are not cleaned of control characters. Consequences: (1) a username of about 22,000 CJK characters (over 65,507 bytes in UTF-8 but under 100,000 characters) is stored, and UDP syslog delivery then throws "Message too long" on that event forever: the cursor never moves, every earlier event in the batch is re-sent on each retry, and retention stays blocked because it prunes only up to the lowest forwarding cursor; (2) a username over about 100,000 characters makes the INSERT fail with "value too long", so the failed login goes unaudited and an ERROR is logged; (3) on PostgreSQL a username with an embedded NUL makes the INSERT fail ("invalid byte sequence 0x00") with the same result (the line escapes NUL as \u0000; the raw `actor_id` column does not). |
| 9. Root cause | `Actor.anonymous(attempted)` does not clip or clean its input; no forwarder can skip or set aside an event it can never deliver; the UDP path has no size cap. |
| 10. Conditions to reproduce | Unauthenticated POST to the form login with a username of about 22k CJK characters while `ENS_AUDIT_SYSLOG_PROTOCOL=udp`; or a username containing `%00` on PostgreSQL; or a username over 100k characters. Tomcat's default 2 MB form limit allows all of these. |
| 11. Affected execution path | Spring Security publishes AuthenticationFailure -> AuthenticationAudit (151-173) -> `AuditLog.recordQuietly` (REQUIRES_NEW) -> AuditLog.write -> append -> AuditFormat.body (actor id serialised in full) -> persisted -> AuditDeliveryService.deliverBatch -> SyslogForwarder.send (one UDP datagram per event). |
| 12. User-facing / operational impact | Unauthenticated users can stop SIEM forwarding over UDP for good (the alert fires once, after `failureAlertAfter`). Retention stops, so the audit table grows without bound. Or the failed login is never audited (an audit gap plus log noise). |
| 13. Behaviour under increased load | One request creates the poison event; afterwards delivery and retention stay blocked regardless of traffic, the re-sent batch prefix repeats on every retry, and the table and backlog grow with all later audit traffic. |
| 17. Estimated effort | S (clipping); M (poison-event skip policy) |
| 18. Regression risk | Low |
| 19. Validation / regression test | Post a failed form login with a 70 KB multi-byte username and one containing NUL; assert an `auth.login` FAILURE row exists with an actor_id of at most 320 characters. Run SyslogForwarder over UDP with a 70 KB event and assert it does not throw. |
| 20. Supporting evidence | Reviewer experiment (`AUD/Udp.java`, outside the repository): UDP payloads of 60,000 and 65,507 bytes were sent; 65,508 and 70,000 bytes threw `java.net.SocketException: Message too long`. Code excerpts below. Not reviewed: Spring's AuthenticationFailure events for NUL or very long usernames on the deployed LDAP provider. No lead runtime verification in the register. |

**14. Existing code excerpt**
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

**15. Recommended remediation** - Clip and strip control characters from actor id and name for every actor type (320 characters). Cap each UDP syslog message at about 8 KB (RFC 5426 suggests 2048/8192), shortening the JSON line with a `"truncated":true` marker or sending a stub `{seq,id,hash,"truncated":true}`. Refuse or clip any audit line over a ceiling (for example 64 KB) before persisting. Add a poison-event policy to `deliverBatch`: after N failures on the same first seq, send the events before it, record `audit.delivery-skipped` with that seq, and move the cursor past it.

**16. Proposed code change**
```java
public static Actor anonymous(String attempted) {
    return new Actor(ActorType.ANONYMOUS, clip(stripControls(attempted)), null, List.of()); // clip to 320
}
// AuditRecord.Actor constructor: clip and strip id and name for every actor type
// SyslogForwarder UDP: cap each message at about 8 KB, shortening the JSON line with a
// "truncated":true marker; or send a stub {seq,id,hash,"truncated":true}
// AuditFormat.line: refuse or clip any line over a ceiling (for example 64 KB) before persisting
```

### AUD-3: Revoking a pull-API token can be lost: authenticate rewrites the whole row

| Field | Value |
|---|---|
| 1. ID | AUD-3 |
| 2. Title | Revoking a pull-API token can be lost: authenticate rewrites the whole row |
| 3. Category | Security (credential revocation) / Concurrency |
| 4. Severity | Medium |
| 5. Confidence | High confidence (by reasoning about Hibernate's default full-row UPDATE; not reproduced) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditTokens.java:60-70, 79-90`; `src/main/java/com/winllc/certalert/audit/AuditApiToken.java:102-109` (no `@Version`, no `@DynamicUpdate`); comparison `src/main/java/com/winllc/certalert/api/ApiTokenRepository.java:23-26` |
| 7. Class / method / plugin | `AuditTokens.authenticate`, `AuditTokens.revoke`, `AuditApiToken.used`, `AuditApiToken.revoke`; `AuditApiSecurityConfig` BearerTokenFilter |
| 8. Description | Every pull request loads the token and sets `lastUsedAt` in a REQUIRES_NEW transaction; Hibernate's dirty-checking UPDATE then writes every column, including `revoked_at` and `revoked_by` as they were read (null). If an administrator's `revoke` commits between that read and that commit, the pull's UPDATE (under READ COMMITTED it waits for the row lock, then proceeds) writes `revoked_at` back to null. The `audit.token-revoked` event stays in the trail, but the token works again. Every pull also writes to the database. |
| 9. Root cause | Read-modify-write of the whole entity with no optimistic lock. The main API avoids this with a targeted update throttled to one write a minute. |
| 10. Conditions to reproduce | A SIEM polling continuously (the README tells consumers to loop) while an administrator revokes the token. The window is milliseconds per request, so it needs a busy poller or several. |
| 11. Affected execution path | Thread 1: BearerTokenFilter -> `AuditTokens.authenticate` reads the token (revoked_at = null) and calls `used()`. Thread 2: `AuditTokens.revoke` sets revoked_at and commits. Thread 1 commits: `UPDATE audit_api_token SET ..., revoked_at=null, revoked_by=null, last_used_at=? WHERE id=?`. |
| 12. User-facing / operational impact | A credential the administrator believes revoked keeps granting read access to the whole audit trail, and the audit trail itself says it was revoked. |
| 13. Behaviour under increased load | Likelihood grows with pull rate and the number of concurrent pollers using the token: each pull is a full-row write that opens the race window. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Two EntityManagers: load the token in the first, revoke and commit in the second, then call `used()` and commit in the first; assert the token is still revoked. |
| 20. Supporting evidence | Code excerpts below; the main API's targeted `markUsed` update is the comparison. No lead runtime verification in the register. |

**14. Existing code excerpt**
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

**15. Recommended remediation** - Make `authenticate` a read-only lookup and record use with a targeted UPDATE that cannot touch revocation columns and does nothing for a revoked token, throttled to once a minute as ApiTokens does. Alternatively add `@Version` to AuditApiToken, or `@DynamicUpdate`.

**16. Proposed code change**
```java
// AuditApiTokenRepository
@Modifying @Query("update AuditApiToken t set t.lastUsedAt = :at where t.id = :id and t.revokedAt is null")
int markUsed(@Param("id") Long id, @Param("at") Instant at);
// authenticate: read-only lookup; call markUsed only if lastUsedAt is older than 1 minute (as ApiTokens does)
```

### AUD-4: A forward clock jump on any replica permanently moves the license-check time for every replica, with no reset

| Field | Value |
|---|---|
| 1. ID | AUD-4 |
| 2. Title | A forward clock jump on any replica permanently moves the license-check time for every replica, with no reset |
| 3. Category | Availability / licensing robustness (vendored library) |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/enssolutions/license/LicenseManager.java:360-382` (CLOCK_TOLERANCE 1 day at :341; sample interval 1 hour at :343); `src/main/java/com/enssolutions/license/JdbcLicenseStore.java:271-292`; `src/main/java/com/enssolutions/license/FileLicenseStore.java:185-203` (same behaviour); migration V39 |
| 7. Class / method / plugin | `LicenseManager.now()`, `JdbcLicenseStore.raiseLatestTimeSeen`, `FileLicenseStore` equivalent; `LicensePolicy` |
| 8. Description | Each replica raises the shared `latest_seen_ms` to its own wall-clock time once an hour; the value only goes up and nothing bounds it. If one replica's clock is ever more than a day ahead at a sample (bad RTC or NTP, a VM restored from a snapshot, a test that sets the clock forward), every replica afterwards checks licenses as of `latestSeen - 1 day`. Licenses that expire before that future time are treated as expired, so the product drops to read-only or unlicensed until real time catches up, which can be months. Neither the code nor the README offers a reset, and the README does not document the behaviour. |
| 9. Root cause | The replica's own clock is trusted as the high-water mark instead of the database's `now()`, and the value has no plausibility bound or administrator reset. |
| 10. Conditions to reproduce | Set one pod's clock forward by 30 days for an hour, then correct it. Every pod logs "The clock reads ..., before ..." and checks licenses 29 days in the future. |
| 11. Affected execution path | `LicenseManager.now()` -> `store.raiseLatestTimeSeen(wall)` -> `UPDATE ... SET latest_seen_ms = ? WHERE ... latest_seen_ms < ?` -> on later calls `clockSetBack` is true and `now()` returns `latestSeen - 1 day` -> LicensePolicy evaluates the license at that time. |
| 12. User-facing / operational impact | Installation-wide loss of licensed features with no remedy short of manual SQL; the anti-rollback protection becomes a denial of service. |
| 13. Behaviour under increased load | Not load-dependent; one hourly sample from one replica with a skewed clock is enough, and the effect applies to every replica. |
| 17. Estimated effort | M (upstream) |
| 18. Regression risk | Medium: done carelessly, the fix weakens anti-rollback protection. |
| 19. Validation / regression test | With a fake clock: set it to now+30d, call `now()`, set it back to now, call `now()` again; expect the wall clock or a bounded value, plus an operator-visible warning. |
| 20. Supporting evidence | Code excerpts below. These files are vendored ("copied unchanged"). No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// LicenseManager.java L367, L381-382
latestSeen = store.raiseLatestTimeSeen(wall).orElse(null);
clockSetBack = latestSeen != null && wall.isBefore(latestSeen.minus(CLOCK_TOLERANCE));
return clockSetBack ? latestSeen.minus(CLOCK_TOLERANCE) : wall;
// JdbcLicenseStore.java L275-276
"UPDATE ens_license_installation SET latest_seen_ms = ? "
    + "WHERE product = ? AND (latest_seen_ms IS NULL OR latest_seen_ms < ?)"
```

**15. Recommended remediation** - Fix upstream (vendored files): in the JDBC store use the database clock; refuse to raise the value by more than the elapsed time since the last raise plus the tolerance; add a support-only reset (for example an `ENS_LICENSE_RESET_LATEST_TIME` startup flag that is itself audited); document the behaviour in the README Licensing section.

**16. Proposed code change**
```java
// JdbcLicenseStore: database clock, monotonic, bounded by elapsed time
"UPDATE ens_license_installation "
    + "SET latest_seen_ms = GREATEST(COALESCE(latest_seen_ms, 0), <db epoch ms>) "
    + "WHERE product = ?"
// LicenseManager: ignore a raise larger than (elapsed since last raise + CLOCK_TOLERANCE), and log it
```

### AUD-5: Unauthenticated requests drive synchronous, chain-locked audit writes at high rates

| Field | Value |
|---|---|
| 1. ID | AUD-5 |
| 2. Title | Unauthenticated requests drive synchronous, chain-locked audit writes at high rates |
| 3. Category | Denial of service / resource exhaustion |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AccessDenials.java:48-61, 67-76, 83-102`; `src/main/java/com/winllc/certalert/audit/AuditingAccessDeniedHandler.java:42`; `src/main/java/com/winllc/certalert/security/SecurityConfig.java:275-278`; `src/main/java/com/winllc/certalert/audit/AuthenticationAudit.java:167-173` |
| 7. Class / method / plugin | `AccessDenials.denied`, `AccessDenials.collapse`, `AuditingAccessDeniedHandler.handle`, `AuditLog.recordQuietly` / `write` |
| 8. Description | Every 403 on the main chain, including CSRF failures from anonymous clients, opens a collapsing window keyed by actor, method and path. The first event in each window is written synchronously, in its own transaction, under the global `audit_chain_head` lock. An anonymous client that varies the path gets a new window and a new write per request, up to MAX_WINDOWS = 10,000 open windows; windows expire after 60 s, so the steady state is about 10,000 writes a minute per replica. Bad pull-API tokens open one window per remote address. Failed form/LDAP logins are not collapsed at all. There is no rate limit for anonymous requests (ApiRateLimiter is per API token), and retention is off by default (`ENS_AUDIT_RETENTION_DAYS:0`). |
| 9. Root cause | Anonymous denials are keyed by path; memory is bounded but write volume is not, and all writers serialise on one row lock. |
| 10. Conditions to reproduce | Without a session, loop over `POST /x/<random>`; each request gets a CSRF 403 and an audit write. |
| 11. Affected execution path | CsrfFilter raises the exception -> AuditingAccessDeniedHandler.handle -> AccessDenials.denied -> collapse; a new key opens a window and calls `audit.recordQuietly` -> AuditLog.write in REQUIRES_NEW, taking PESSIMISTIC_WRITE on the chain head. |
| 12. User-facing / operational impact | The audit table and forwarders grow by up to about 14 million rows a day per replica; contention on the chain-head lock delays every legitimate audited write, including sign-ins and administrator actions; the forwarder backlog grows. |
| 13. Behaviour under increased load | Writes grow linearly with anonymous request rate until 10,000 windows are open per 60 s per replica, then stay at about 10,000 writes a minute per replica; latency of every other audited action grows with it because all writes serialise on the chain-head lock. Failed logins have no cap at all. |
| 17. Estimated effort | M |
| 18. Regression risk | Low to Medium (fewer anonymous denial rows, which is the intent). |
| 19. Validation / regression test | Send 20,000 anonymous POSTs to distinct paths and assert the number of `access.denied` rows written is at most the anonymous cap. |
| 20. Supporting evidence | Code excerpts below. Not run: that CsrfConfigurer picks up the custom AccessDeniedHandler for anonymous POSTs is inferred from SecurityConfig L275-278 and the handler's explicit CsrfException branch. No lead runtime verification in the register. Related: AUD-12 (these events are attributed to `system`). |

**14. Existing code excerpt**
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

**15. Recommended remediation** - For anonymous actors, key windows by reason and source address only (put the path in a sampled detail) and cap anonymous windows separately (for example 1000); once full, collapse everything into one key per reason. Collapse repeated failed logins per (source address, username) as x509 failures already are, and consider a per-address token bucket in front of form login and the audit API.

**16. Proposed code change**
```java
boolean anonymous = event.actor().id() == null;
String key = anonymous
        ? "anon|" + request.getRemoteAddr() + "|" + reason
        : actor + "|" + method + " " + path + "|" + reason;
// separate cap for anonymous windows (e.g. 1000); when reached, use "anon|*|" + reason
```

### OUT-4: Server endpoint probe has no concurrency, rate or cooldown limit (unlike the PQC test)

| Field | Value |
|---|---|
| 1. ID | OUT-4 |
| 2. Title | Server endpoint probe has no concurrency, rate or cooldown limit (unlike the PQC test) |
| 3. Category | Availability / abuse (denial of service; internal port scanning) |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/web/ServerProbeController.java:44-55`; `src/main/java/com/winllc/certalert/service/ServerProbeService.java:120-160`; `src/main/java/com/winllc/certalert/service/TlsEndpointProbe.java:88` (limit = connect + read); contrast `src/main/java/com/winllc/certalert/pqc/PqcEndpointTestService.java:116, 143-146, 157-169` |
| 7. Class / method / plugin | `ServerProbeController.probe`, `ServerProbeService.probe`, `ServerProbeService.resolveAndCheck`, `TlsEndpointProbe.probe` |
| 8. Description | Any point of contact of any server (`accessPolicy.mayManageContacts`), or an ADMIN-scoped API token, can call POST `/servers/{id}/probe` without limit. Each call blocks a Tomcat request thread for DNS plus connect plus read (default about 10 s) and writes an audit record. The port is caller-chosen (1-65535), so one user can loop over ports, and many requests can run in parallel. |
| 9. Root cause | The protections implemented for the PQC test (semaphore, per-server cooldown, cluster lock) were not applied to the older probe. |
| 10. Conditions to reproduce | A point of contact scripts parallel POSTs to an unresponsive host and port: request threads saturate and the audit log floods. Looping over ports gives a connect-result port scan of the directory-named host. |
| 11. Affected execution path | POST /servers/{id}/probe -> ServerProbeController.probe (mayManageContacts) -> ServerProbeService.probe -> resolveAndCheck -> TlsEndpointProbe.probe (blocking connect/read) -> audit.record(ENDPOINT_PROBED). |
| 12. User-facing / operational impact | UI and API unavailable once request threads are exhausted; audit noise; internal port scanning of hosts that directory entries name. |
| 13. Behaviour under increased load | Thread occupancy grows linearly with the caller's concurrency, each call holding a request thread for up to about 10 s; audit writes grow one per call. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | ServerProbeServiceTest with N concurrent probes against a black-hole port; at most `max-concurrent` run, the rest get 429/503. |
| 20. Supporting evidence | ServerProbeService.java:120-160 has no `tryAcquire` or cooldown anywhere in the method (excerpt below); PqcEndpointTestService.java:116, :143-169 has both. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/web/ServerProbeController.java
44    @RequiresFeature("endpoint-checks")
45    @PostMapping("/servers/{id}/probe")
46    public ProbeView probe(
47            @PathVariable Long id,
48            @RequestParam(required = false) Integer port,       // caller-chosen port
49            Authentication authentication) {
51        if (!accessPolicy.mayManageContacts(id, authentication)) {
...
54        return ProbeView.from(probeService.probe(id, port, nameOf(authentication)));

// src/main/java/com/winllc/certalert/service/ServerProbeService.java (no admission control)
145            InetAddress checked = resolveAndCheck(address.host());
146            TlsEndpointProbe.Handshake handshake = probe.probe(checked, address.host(), address.port());
```

**15. Recommended remediation** - Reuse the PQC pattern: a semaphore around the probe (fail fast with ProbeUnavailableException "Busy"), a per-server or per-user cooldown map answering 429/503, release in `finally`. Consider restricting the caller-chosen port to the ports the entry publishes.

**16. Proposed code change**
```java
private final Semaphore slots = new Semaphore(properties.getMaxConcurrent());
private final Map<Long, Instant> lastProbe = new ConcurrentHashMap<>();

public Result probe(Long serverId, Integer port, String actor) {
    Instant now = Instant.now(clock);
    Instant previous = lastProbe.get(serverId);
    if (previous != null && previous.plus(properties.getCooldown()).isAfter(now)) {
        throw new ProbeUnavailableException("Too soon", "This server was probed moments ago");
    }
    if (!slots.tryAcquire()) {
        throw new ProbeUnavailableException("Busy", "Too many probes are running; try again shortly");
    }
    try {
        lastProbe.put(serverId, now);
        // existing probe body
    } finally {
        slots.release();
    }
}
```

### OUT-5: Revocation fetches named by published certificates reach any internal host:port, and the result is shown back as an oracle (partly documented default)

| Field | Value |
|---|---|
| 1. ID | OUT-5 |
| 2. Title | Revocation fetches named by published certificates reach any internal host:port, and the result is shown back as an oracle (partly documented default) |
| 3. Category | Security (SSRF; information disclosure) |
| 4. Severity | Medium |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/revocation/FetchPolicy.java:151-185` (no private-range rule unless restricted); `src/main/java/com/winllc/certalert/revocation/RevocationFetcher.java:182-184`; `src/main/java/com/winllc/certalert/revocation/OcspCheck.java:85-87`; `src/main/java/com/winllc/certalert/revocation/RevocationChecker.java:280-286` (stored as outcome detail); `src/main/java/com/winllc/certalert/revocation/IssuerCertificates.java:84-94` (issuer chosen by AKI alone); `src/main/java/com/winllc/certalert/revocation/RevocationEndpoints.java:62-72` (every CDP URI kept); documented default `README.md:2168-2183`, `src/main/resources/application.yml:550` |
| 7. Class / method / plugin | `FetchPolicy.resolveChecked`, `RevocationFetcher.bodyOf`, `OcspCheck`, `RevocationChecker`, `IssuerCertificates.issuerOf`, `RevocationEndpoints` |
| 8. Description | "allowed-hosts empty = anywhere" is documented and deliberate (FetchPolicyTest `privateAddressesAreOrdinaryDistributionPoints`); this finding is about what that default exposes beyond the documentation. Any directory publisher's certificate makes the server send GET requests to any RFC1918, ULA or CGNAT host and port (loopback only if named); one certificate can list many CDP URIs (describeRevocationEndpoints truncates to 1000 characters, about 50 URLs). By copying a configured CA's SKI into its AKI, the same certificate gets an OCSP POST sent to an arbitrary AIA URL, because `issuerOf` returns the configured issuer by key id without checking the issuer DN. The per-URL HTTP status, refusal or connection error is stored in the revocation detail that the certificate's viewers see, which makes it a port and service scanner of the internal network. The README also documents a DNS re-resolution gap for http:// fetches (README:2179-2183). |
| 9. Root cause | Destinations come from untrusted certificate content and are allowed by default; network error text is stored verbatim. |
| 10. Conditions to reproduce | Publish a certificate whose CDP URIs name internal addresses and ports (for example `http://10.0.0.5:8080/x`); after the next revocation run, open the certificate detail and read the stored per-URL outcome. For the OCSP variant, set the AKI to a configured CA's SKI and the AIA OCSP URL to an internal address. |
| 11. Affected execution path | Sweep stores CDP/AIA URIs -> revocation run -> RevocationChecker -> CrlStore / OcspCheck -> FetchPolicy.resolveChecked (allowed when unrestricted) -> RevocationFetcher -> `IOException("HTTP " + status + " from " + uri)` or connection error -> RevocationChecker stores the detail -> certificate detail fragment. |
| 12. User-facing / operational impact | Internal network reconnaissance and blind GET/POST requests to internal services from the server's network position. |
| 13. Behaviour under increased load | Outbound requests scale with published certificates x CDP URIs per certificate (about 50 shown per certificate) on every revocation run. |
| 17. Estimated effort | M |
| 18. Regression risk | Medium (internal PKIs on private addresses will need allowed-hosts). |
| 19. Validation / regression test | FetchPolicyTest with private-network blocking; RevocationCheckerTest asserting the stored detail omits the HTTP status and host; an IssuerCertificates test where the key id matches but the issuer DN does not. |
| 20. Supporting evidence | Code excerpts below. No lead runtime verification in the register. Not reviewed: with JVM `http(s).proxyHost` set, RevocationFetcher's default ProxySelector sends traffic through the proxy, which re-resolves names and bypasses the address check (webhooks avoid this). |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/revocation/RevocationFetcher.java
182        if (response.statusCode() != 200) {
183            throw new IOException("HTTP " + response.statusCode() + " from " + uri);   // stored and shown

// src/main/java/com/winllc/certalert/revocation/IssuerCertificates.java
84    public Optional<X509Certificate> issuerOf(CachedCertificate certificate) {
85        String keyId = certificate.getAuthorityKeyId();
86        if (keyId != null) {
87            X509Certificate byKey = byKeyId.get(keyId.toLowerCase(Locale.ROOT));
88            if (byKey != null) {
89                return Optional.of(byKey);                // no issuer DN check
```

**15. Recommended remediation** - Add a `block-private-networks` option equivalent to the webhook one, at least for URLs from certificates whose issuer is not configured. Store a generic detail ("CRL distribution point did not answer") and log the specifics instead. Cap CDP URLs per certificate (for example 5). In `issuerOf`, require both the key-id match and the certificate's issuer DN to equal the subject of the found issuer.

**16. Proposed code change**
```java
// IssuerCertificates.issuerOf
X509Certificate byKey = byKeyId.get(keyId.toLowerCase(Locale.ROOT));
if (byKey != null && byKey.getSubjectX500Principal().getName().equals(certificate.getIssuerDn())) {
    return Optional.of(byKey);
}

// RevocationChecker: generic stored detail, specifics only in the log
outcomeDetail = "The CRL distribution point did not answer";
log.info("CRL fetch from {} failed: {}", LogSafe.oneLine(url), LogSafe.oneLine(describe(e)));

// FetchPolicy: optional private-range refusal for issuers that are not configured
if (properties.isBlockPrivateNetworks() && !issuerConfigured && isPrivate(address)) {
    throw new RefusedDestinationException(name + " resolves to a private address");
}
```

### PQX-2: The demo's read-only rule does not apply to /actuator/** for the published admin account, so POST /actuator/loggers works

| Field | Value |
|---|---|
| 1. ID | PQX-2 |
| 2. Title | The demo's read-only rule does not apply to /actuator/** for the published admin account, so POST /actuator/loggers works |
| 3. Category | Security (broken access control; denial of service via log flooding) |
| 4. Severity | Medium |
| 5. Confidence | High confidence (not exercised at runtime) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/demo/DemoSecurityConfig.java:157-158`, compared with the method check at `:200-202` and `:318-322`; `src/main/resources/application.yml:184-185` (`include: health,info,metrics,loggers,prometheus`) |
| 7. Class / method / plugin | `DemoSecurityConfig` filter chain; Spring Boot Actuator `LoggersEndpoint` |
| 8. Description | The `/actuator/**` matcher has no HTTP method and comes before the catch-all `anyRequest()` read-only rule, so any method by ROLE_ADMIN is authorised. application.yml exposes `loggers`, which accepts POST, and the demo administrator's credentials are printed on the sign-in page by design. Any visitor can therefore sign in as admin, take the CSRF token from any page, and `POST /actuator/loggers/ROOT {"configuredLevel":"TRACE"}`, or set OFF on a logger. The README says every method other than GET, HEAD and OPTIONS is refused (about lines 1559-1562) and lists three exemptions; the code has more: actuator with any method, the PQC export POSTs, the email-template preview, and `POST /admin/license` while the demo is unlicensed. |
| 9. Root cause | The admin-reads matcher is path-only (`"/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**"`); it was meant for reads but matches every method. |
| 10. Conditions to reproduce | Demo profile with the actuator on the application port (the default; no `management.server.port` in application-demo.yml): sign in as the demo admin; `POST /actuator/loggers/ROOT` with `X-XSRF-TOKEN` or `_csrf` and body `{"configuredLevel":"TRACE"}`; expect 204 and a changed log level. |
| 11. Affected execution path | DemoSecurityConfig chain -> `/actuator/**` rule -> `hasRole("ADMIN")` grants -> LoggersEndpoint write operation. |
| 12. User-facing / operational impact | Log flooding at TRACE (disk or CPU denial of service) or silenced loggers on a public demo; breaks the documented read-only guarantee. `/api/v1/jobs/**` and `/admin` currently have only GET handlers, so for them the gap is latent. |
| 13. Behaviour under increased load | One request changes the level; the resulting log volume then scales with all traffic the demo serves while TRACE stays on. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | Add `POST /actuator/loggers/ROOT` as admin to `everyUnsafeMethodIsRefusedEvenForTheAdministrator` (DemoModeTest about lines 295-325) and expect 403. |
| 20. Supporting evidence | Code excerpt below; DemoModeTest has no actuator case (grep for "actuator" returns nothing). **Lead verification:** not reproducible in the lead harness: the harness moved the actuator to a separate management port (18081) where the session cookie is not accepted. The code evidence stands. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/demo/DemoSecurityConfig.java
157                        .requestMatchers("/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**")
158                        .hasRole("ADMIN")
...
200                        .anyRequest()
201                        .access((authentication, context) -> new AuthorizationDecision(
202                                signedIn(authentication.get()) && isRead(context.getRequest()))))
```

**15. Recommended remediation** - Restrict that rule to GET and HEAD so writes fall through to the read-only rule. Optionally drop `loggers` from the exposure list in application-demo.yml. Update the README exemption list to match the code.

**16. Proposed code change**
```java
.requestMatchers(HttpMethod.GET, "/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**")
.hasRole("ADMIN")
.requestMatchers(HttpMethod.HEAD, "/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**")
.hasRole("ADMIN")
```
```yaml
# application-demo.yml (optional)
management:
  endpoints:
    web:
      exposure:
        include: health,info,metrics
```

### NOTIFY-10: Values from the directory are logged without `LogSafe`

| Field | Value |
|---|---|
| 1. ID | NOTIFY-10 |
| 2. Title | Values from the directory are logged without `LogSafe` |
| 3. Category | Security (log injection) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/alert/LoggingAlertNotifier.java:22, 24`; `src/main/java/com/winllc/certalert/alert/AlertDispatcher.java:115-116, 123-124`; `src/main/java/com/winllc/certalert/alert/EmailAlertNotifier.java:52, 66`; `src/main/java/com/winllc/certalert/service/NotificationMailer.java:322`; `src/main/java/com/winllc/certalert/service/MailOutbox.java:478-509` (subject and recipients) |
| 7. Class / method / plugin | `LoggingAlertNotifier.send`, `AlertDispatcher` delivery loop, `EmailAlertNotifier.send`, `NotificationMailer`, `MailOutbox` |
| 8. Description | `cn`, `displayName` and `mail` values come from the directory and can contain CR/LF. With the plain console pattern they can forge log lines. `LogSafe.oneLine` exists and is used by other classes, but not on these paths. |
| 9. Root cause | The project's log-sanitising convention is not applied on the alerting and mail paths. |
| 10. Conditions to reproduce | Set a directory entry's `cn` or `displayName` to text containing CR/LF followed by a forged log line; trigger an alert for one of its certificates (for example a status change) with the logging channel enabled. |
| 11. Affected execution path | Sweep or refresh -> AlertDispatcher -> LoggingAlertNotifier.send -> `log.error("{}", alert.summary())` (summary contains `ownerName`); or EmailAlertNotifier / MailOutbox log lines with subject and recipients. |
| 12. User-facing / operational impact | Forged log lines or SIEM events. |
| 13. Behaviour under increased load | Scales with alert and mail volume: one tainted line per alert or mail event for the affected entry. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (writer's estimate; the reviewer gave none): only the rendering of control characters in logs changes. |
| 19. Validation / regression test | Not specified by the reviewer. Suggested: a log-capture test that an alert whose ownerName contains CR/LF produces exactly one log line. |
| 20. Supporting evidence | Code excerpts below. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/alert/LoggingAlertNotifier.java
22            log.error("{}", alert.summary());
24            log.warn("{}", alert.summary());

// src/main/java/com/winllc/certalert/alert/AlertDispatcher.java
115                log.error("Alert channel '{}' failed to deliver alert for target '{}'",
116                        notifier.channelName(), alert.ownerName(), e);

// src/main/java/com/winllc/certalert/alert/EmailAlertNotifier.java
66        log.info("Queued an email alert for '{}' to {} recipient(s)", alert.ownerName(), properties.getTo().size());
```

**15. Recommended remediation** - Wrap every directory-derived value on these log paths (owner name, summary, subject, recipients) in `LogSafe.oneLine(...)`, and fix LogSafe's C1 gap at the same time (see "Informational / hardening notes").

**16. Proposed code change**
```java
log.error("{}", LogSafe.oneLine(alert.summary()));
log.error("Alert channel '{}' failed to deliver alert for target '{}'",
        notifier.channelName(), LogSafe.oneLine(alert.ownerName()), e);
log.info("Queued an email alert for '{}' to {} recipient(s)",
        LogSafe.oneLine(alert.ownerName()), properties.getTo().size());
```

### OUT-7: Slack and Teams payloads embed directory-controlled text without escaping

| Field | Value |
|---|---|
| 1. ID | OUT-7 |
| 2. Title | Slack and Teams payloads embed directory-controlled text without escaping |
| 3. Category | Security (content injection in chat) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/webhook/WebhookPublisher.java:167` (Slack `text`), `:169-171` (Teams TextBlock `text`); fed by `src/main/java/com/winllc/certalert/alert/CertificateAlert.java:68-76` (`ownerName` from the directory) and `src/main/java/com/winllc/certalert/webhook/WebhookNotifications.java:60, 103-106` |
| 7. Class / method / plugin | `WebhookPublisher.render`; `CertificateAlert.summary`; `WebhookNotifications` |
| 8. Description | Slack mrkdwn interprets link syntax (angle-bracketed URL with a label), `<!channel>` and `<!here>`; Teams TextBlock renders markdown links. A user or server name in the directory can carry these into the alert text, which is sent verbatim. |
| 9. Root cause | No per-format escaping of directory-controlled text in chat payloads. |
| 10. Conditions to reproduce | Set an owner name to `<!channel>` followed by a Slack link with a misleading label; configure a Slack or Teams webhook; trigger an alert for that owner. |
| 11. Affected execution path | Alert -> WebhookNotifications -> WebhookPublisher.render (SLACK / TEAMS) -> `body.put("text", summary)` -> outbox -> chat service renders markup. |
| 12. User-facing / operational impact | Disguised links or @channel pings in the operations channel, sent from a trusted bot. |
| 13. Behaviour under increased load | Scales with alert volume for the affected entry; one crafted message per alert. |
| 17. Estimated effort | S |
| 18. Regression risk | Low (writer's estimate; the reviewer gave none): only chat rendering of the three escaped characters changes; the generic JSON format stays raw. |
| 19. Validation / regression test | WebhookDeliveryTest with an ownerName containing `<!channel>` and a labelled Slack link; check the rendered Slack and Teams text is escaped. |
| 20. Supporting evidence | Code excerpt below. WebhookDeliveryTest renders Slack and Teams payloads (:305-346) but has no escaping case. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/webhook/WebhookPublisher.java
167            case SLACK -> body.put("text", summary);
168            case TEAMS -> {
169                Map<String, Object> text = new LinkedHashMap<>();
170                text.put("type", "TextBlock");
171                text.put("text", summary);
```

**15. Recommended remediation** - For Slack, replace `&`, `<` and `>` with `&amp;`, `&lt;` and `&gt;` (Slack's documented escaping). For Teams, escape markdown `[ ] ( ) * _`. Leave the generic JSON format raw.

**16. Proposed code change**
```java
case SLACK -> body.put("text", summary.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"));
case TEAMS -> {
    Map<String, Object> text = new LinkedHashMap<>();
    text.put("type", "TextBlock");
    text.put("text", summary.replaceAll("([\\[\\]()*_])", "\\\\$1"));
    // ...
}
```

### SEC-4: HEAD requests bypass the GET-only ADMIN/AUDITOR rules on three sync endpoints

| Field | Value |
|---|---|
| 1. ID | SEC-4 |
| 2. Title | HEAD requests bypass the GET-only ADMIN/AUDITOR rules on three sync endpoints |
| 3. Category | Security (broken access control) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/SecurityConfig.java:175-180, 194-200, 246-247`; `src/main/java/com/winllc/certalert/web/DirectoryApiController.java:147-181` |
| 7. Class / method / plugin | `SecurityConfig` main filter chain `authorizeHttpRequests`; `DirectoryApiController` GET handlers for runs and previews |
| 8. Description | Also reported as: WEB-4. `/api/v1/sync/runs`, `/api/v1/sync/prune/preview` and `/api/v1/sync/certificate-cleanup/preview` are restricted with `requestMatchers(HttpMethod.GET, ...)`, and the only other rule for `/api/v1/sync/**` covers POST. A HEAD request therefore falls through to `.anyRequest().authenticated()`, and Spring MVC routes HEAD to `@GetMapping` handlers, so any signed-in user can run them. Every other GET-only rule in this chain is followed by an all-method `hasRole("ADMIN")` rule for the same paths (lines 146, 154, 161, 188); this is the one gap. |
| 9. Root cause | No all-method catch-all after the GET rule for these paths. |
| 10. Conditions to reproduce | As a plain signed-in user, send `HEAD /api/v1/sync/certificate-cleanup/preview` (or `/api/v1/sync/runs`) with the session cookie: 200, the preview is computed server-side, and Content-Length is usually present. The equivalent GET returns 403. |
| 11. Affected execution path | AuthorizationFilter: not matched by line 175 (method GET), not matched by line 194 (method POST), matched by `anyRequest().authenticated()` -> DispatcherServlet -> GET handler. |
| 12. User-facing / operational impact | Non-admins can trigger potentially expensive previews (resource abuse), and the body size of admin-only responses leaks through Content-Length (for example the digit count of the prunable entry count). The handlers' data is not returned. |
| 13. Behaviour under increased load | Each HEAD runs the full preview query; cost scales with the number of requests and the size of the directory cache being previewed. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | MockMvc `head(...)` as ROLE_USER on each of the three paths returns 403. A generic test that iterates over all `HttpMethod.GET` rules and asserts HEAD gets the same decision. No test in the suite issues HEAD today. |
| 20. Supporting evidence | Code excerpt below. WEB reviewer reached the same conclusion independently (WEB-4); whether HEAD responses carry a meaningful Content-Length needs runtime confirmation. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/security/SecurityConfig.java
175                .requestMatchers(
176                        HttpMethod.GET,
177                        "/api/v1/sync/runs",
178                        "/api/v1/sync/prune/preview",
179                        "/api/v1/sync/certificate-cleanup/preview")
180                .hasAnyRole("ADMIN", "AUDITOR")
...
246                .anyRequest()
247                .authenticated());
```

**15. Recommended remediation** - Follow the GET rule with an all-method ADMIN rule for the same three paths, as every other GET-only rule in the chain does (or drop `HttpMethod.GET` from the matcher, since POSTs to `/api/v1/sync/**` are already ADMIN).

**16. Proposed code change**
```java
.requestMatchers(HttpMethod.GET, "/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview")
.hasAnyRole("ADMIN", "AUDITOR")
.requestMatchers("/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview")
.hasRole("ADMIN")
```

### SEC-5: The forwarded-certificate proxy secret is saved into the session store (DB) through the saved request

| Field | Value |
|---|---|
| 1. ID | SEC-5 |
| 2. Title | The forwarded-certificate proxy secret is saved into the session store (DB) through the saved request |
| 3. Category | Security (sensitive data exposure; secret at rest) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/security/ClientCertificateHeaderFilter.java:55-70`; `src/main/java/com/winllc/certalert/security/ForwardedCertificates.java:74, 227`; `src/main/java/com/winllc/certalert/security/SignInSuccessHandler.java:41`; the main chain's default `HttpSessionRequestCache` |
| 7. Class / method / plugin | `ClientCertificateHeaderFilter.doFilterInternal`; Spring Security 7.1.1 `HttpSessionRequestCache.saveRequest`, `DefaultSavedRequest` |
| 8. Description | In header mode the documented proxy configuration sends the secret on every request (`README.md:1128` and the chart values: `proxy_set_header X-ENS-Proxy-Secret "<secret>";`). ClientCertificateHeaderFilter verifies the secret and then passes the original request on unchanged. When an unauthenticated browser GETs a protected page (password-fallback users, clients without a certificate), ExceptionTranslationFilter saves the request, and `DefaultSavedRequest` copies every header except If-Modified-Since and If-None-Match. `X-ENS-Proxy-Secret` is therefore serialised into the session, and with `store=jdbc` it lands in `spring_session_attributes`. |
| 9. Root cause | A shared secret meant only for authenticating the proxy stays visible to all downstream components after verification. |
| 10. Conditions to reproduce | `ENS_X509_SOURCE=header` and `session.store=jdbc`. Open `/` without a certificate (redirects to login). Inspect `SPRING_SESSION_ATTRIBUTES` for `SPRING_SECURITY_SAVED_REQUEST`: it contains the secret header. |
| 11. Affected execution path | ClientCertificateHeaderFilter (leaves the header in place) -> AuthorizationFilter denies -> ExceptionTranslationFilter.sendStartAuthentication -> HttpSessionRequestCache.saveRequest -> `new DefaultSavedRequest(request)` with all headers -> JDBC session save. |
| 12. User-facing / operational impact | The proxy secret sits at rest in the database and its backups, readable by anyone with DB read access. Spoofing a header still needs a source address in `ENS_X509_TRUSTED_PROXIES`, which limits exploitation, but the secret's confidentiality is a stated part of the trust model. |
| 13. Behaviour under increased load | One stored copy per unauthenticated browser session that hits a protected page; the number of copies grows with such sessions until they expire. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | In X509HeaderModeTest, make an unauthenticated GET of `/` with the secret header, load the session's `SPRING_SECURITY_SAVED_REQUEST`, and assert `getHeaderNames()` contains neither the secret nor the certificate header. |
| 20. Supporting evidence | Spring Security 7.1.1 `DefaultSavedRequest` header handling checked in bytecode by the reviewer. Code excerpt below. Not reviewed: whether the ingress strips client-supplied `X-ENS-Proxy-Secret` and certificate headers. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/security/ClientCertificateHeaderFilter.java
55        request.removeAttribute(CERTIFICATE_ATTRIBUTE);
56        try {
57            List<X509Certificate> certificates = forwarded.extract(request);
...
70        chain.doFilter(request, response);            // secret header still visible downstream

// src/main/java/com/winllc/certalert/security/ForwardedCertificates.java
227        String presented = request.getHeader(PROXY_SECRET_HEADER);
```

**15. Recommended remediation** - In header mode, hide the secret header and the certificate header from everything downstream of the filter by wrapping the request.

**16. Proposed code change**
```java
HttpServletRequest downstream = new HttpServletRequestWrapper(request) {
    private boolean hidden(String n) {
        return n.equalsIgnoreCase(ForwardedCertificates.PROXY_SECRET_HEADER) || n.equalsIgnoreCase(settings.getHeader());
    }
    @Override public String getHeader(String n) { return hidden(n) ? null : super.getHeader(n); }
    @Override public Enumeration<String> getHeaders(String n) { return hidden(n) ? Collections.emptyEnumeration() : super.getHeaders(n); }
    @Override public Enumeration<String> getHeaderNames() {
        return Collections.enumeration(Collections.list(super.getHeaderNames()).stream().filter(n -> !hidden(n)).toList());
    }
};
chain.doFilter(downstream, response);
```

### WEB-5: A managed server attribute can name any LDAP attribute (for example userCertificate), which gets around the certificate-cleanup switch

| Field | Value |
|---|---|
| 1. ID | WEB-5 |
| 2. Title | A managed server attribute can name any LDAP attribute (for example userCertificate), which gets around the certificate-cleanup switch |
| 3. Category | Security (privilege boundary between application admin and operator; server-side validation) |
| 4. Severity | Low (admin only) |
| 5. Confidence | High confidence (depends on the directory ACL; the reference ACL allows it) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/service/ServerAttributeService.java:385-396` (`requireAttribute`); `src/main/java/com/winllc/certalert/ldap/LdapServerAttributes.java:91-97` (`replace`); `src/main/java/com/winllc/certalert/web/ServerAttributeController.java:68-70, 149-153`; `docker/389ds/bootstrap/00-base.ldif:34-36` |
| 7. Class / method / plugin | `ServerAttributeService.requireAttribute`, `LdapServerAttributes.replace`, `ServerAttributeController` define and PUT values endpoints |
| 8. Description | An attribute definition is checked for syntax only. An application admin can define a managed attribute `userCertificate` (or `objectClass`, `member`, `aci`, ...) and then `PUT /api/v1/servers/{id}/attributes/{defId}` with `[]`, which issues REPLACE_ATTRIBUTE with no values and removes every certificate from the server entry. The deployment-level `cert-alert.ldap.certificate-cleanup.enabled` switch is meant to be the only way the app deletes certificates (DirectoryApiController.java:155-157: "not a way around the switch"). |
| 9. Root cause | No deny-list or allow-list of writable attribute names. |
| 10. Conditions to reproduce | ADMIN role, and a directory ACL that lets the service account write `userCertificate` (the reference 389ds bootstrap grants it unconditionally, under any target). Certificate cleanup can be disabled. Define a managed attribute `userCertificate`, then PUT `[]` for a server. |
| 11. Affected execution path | ServerAttributeController (define) -> ServerAttributeService.requireAttribute (syntax check only) -> ServerAttributeController (PUT values) -> LdapServerAttributes.replace -> `template.modifyAttributes(dn, REPLACE_ATTRIBUTE)`. |
| 12. User-facing / operational impact | An application admin can make destructive directory writes the operator has switched off, and can overwrite other fields as far as the ACL allows. |
| 13. Behaviour under increased load | Not load-dependent; one request per server entry. |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | In ServerAttributeApiTest, defining `userCertificate` returns 400. |
| 20. Supporting evidence | Code excerpts below; reference ACL `00-base.ldif:34`: `aci: (targetattr="userCertificate")`. Whether production directory ACLs grant this needs per-deployment confirmation. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/service/ServerAttributeService.java
385    private String requireAttribute(String ldapAttribute) {
386        String trimmed = ldapAttribute == null ? "" : ldapAttribute.trim();
...
390        if (!trimmed.matches("^[a-zA-Z][a-zA-Z0-9-]*$")) {      // syntax only

// src/main/java/com/winllc/certalert/ldap/LdapServerAttributes.java
91    public void replace(String dn, String attribute, List<String> values) {
92        BasicAttribute replacement = new BasicAttribute(attribute);
93        values.forEach(replacement::add);
94        template.modifyAttributes(dn, new ModificationItem[] {
95            new ModificationItem(DirContext.REPLACE_ATTRIBUTE, replacement)
```

**15. Recommended remediation** - Refuse reserved attribute names in `requireAttribute`, or require an operator-set allow-list (`cert-alert.server-attributes.allowed`) so the operator, not the application admin, decides which attributes the app may write.

**16. Proposed code change**
```java
private static final Set<String> RESERVED = Set.of("objectclass","usercertificate","cacertificate",
    "certificaterevocationlist","authorityrevocationlist","cn","uid","member","uniquemember","aci",
    "userpassword","entrydn","entryuuid","nsuniqueid","serverpoc");
if (RESERVED.contains(trimmed.toLowerCase(Locale.ROOT))) {
    throw new IllegalArgumentException("'%s' is not a managed attribute".formatted(trimmed));
}
```

### WEB-11: Audit export is a state-changing GET, against the project's own "POST because it is audited" rule

| Field | Value |
|---|---|
| 1. ID | WEB-11 |
| 2. Title | Audit export is a state-changing GET, against the project's own "POST because it is audited" rule |
| 3. Category | Security (CSRF-style audit-trail pollution and load) |
| 4. Severity | Low |
| 5. Confidence | High confidence |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/audit/AuditAdminController.java:154-177` (`@GetMapping` at :159, `audit.record` at :173); `src/main/resources/application.yml:149` (`same-site: lax`); `README.md:3331` |
| 7. Class / method / plugin | `AuditAdminController.export` |
| 8. Description | `GET /api/v1/admin/audit/export` writes an `audit.exported` record and streams up to MAX_EXPORT rows. GET is not CSRF-protected. Session cookies are SameSite=Lax, which still sends them on top-level cross-site navigations, and X.509 client certificates go cross-site regardless. A third-party page can make an admin's or auditor's browser run exports, writing trail entries under their name with attacker-chosen filters and running heavy queries. |
| 9. Root cause | An audited action is exposed as GET; README.md:3331 says the certificate export is "a POST because it is audited". |
| 10. Conditions to reproduce | A signed-in admin or auditor visits a page holding a link or redirect to `/api/v1/admin/audit/export?format=ndjson&...`. |
| 11. Affected execution path | Cross-site top-level navigation -> session cookie (Lax) or client certificate sent -> AuditAdminController.export -> count query -> `audit.record("audit.exported")` -> streamed export to the victim's browser. |
| 12. User-facing / operational impact | Misleading audit records attributed to the victim and avoidable database load; no data reaches the attacker (the download goes to the victim). |
| 13. Behaviour under increased load | Each forced navigation runs a count over the filtered trail plus an export of up to MAX_EXPORT rows; cost scales with the number of victims lured and the size of the trail (retention is off by default). |
| 17. Estimated effort | S |
| 18. Regression risk | Medium (UI links and SIEM scripts may use GET). |
| 19. Validation / regression test | GET -> 405; POST without CSRF token -> 403; POST with CSRF token -> 200 plus exactly one `audit.exported` record. |
| 20. Supporting evidence | Code excerpt below. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/audit/AuditAdminController.java
159    @GetMapping("/api/v1/admin/audit/export")
160    public void export(
161            Filter filter,
162            @RequestParam(defaultValue = "csv") String format,
...
173        audit.record(AuditRecord.of(AuditRecord.Category.AUDIT, "audit.exported")
```

**15. Recommended remediation** - Change the export to `@PostMapping` so the main chain's CSRF protection applies; update the UI to submit a form; add the path to `ReadOnlyRoleFilter.READS_BY_POST` so auditors can still export (AUDIT_PATHS are already excluded from licensing); update the OpenAPI document.

**16. Proposed code change**
```java
@PostMapping("/api/v1/admin/audit/export")
public void export(
        Filter filter,
        @RequestParam(defaultValue = "csv") String format,
        Authentication authentication,
        HttpServletResponse response) throws IOException {
    // unchanged body
}
// ReadOnlyRoleFilter.READS_BY_POST: add "/api/v1/admin/audit/export"
```

---

## Potential vulnerabilities requiring validation

### OUT-8: The three outbound address guards are inconsistent

| Field | Value |
|---|---|
| 1. ID | OUT-8 |
| 2. Title | The three outbound address guards are inconsistent |
| 3. Category | Security (SSRF hardening) |
| 4. Severity | Low |
| 5. Confidence | Potential |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/config/ProbeProperties.java:38-40`, `src/main/resources/application.yml:563, 589` (probe and PQC refused-networks); `src/main/java/com/winllc/certalert/service/ServerProbeService.java:163-180`; `src/main/java/com/winllc/certalert/revocation/FetchPolicy.java:59-66, 217-237`; versus `src/main/java/com/winllc/certalert/webhook/WebhookAddressGuard.java:143-245` |
| 7. Class / method / plugin | `ProbeProperties.refusedNetworks`, `ServerProbeService.resolveAndCheck`, `FetchPolicy` (never-fetched and range checks), PQC endpoint-test refused networks; reference `WebhookAddressGuard` |
| 8. Description | The probe and PQC lists lack the metadata addresses that FetchPolicy refuses (168.63.129.16, 100.100.100.200, fd00:ec2::254), and have no NAT64 or transition-prefix decoding, so `64:ff9b::7f00:1` reaches loopback through a NAT64 gateway. FetchPolicy decodes NAT64 but not IPv4-compatible (::a.b.c.d), 6to4 (2002::/16), Teredo or SIIT, all of which the webhook guard handles. (IPv4-mapped addresses become Inet4Address in the JDK and are fine.) |
| 9. Root cause | Three separately maintained address policies instead of one shared policy. |
| 10. Conditions to reproduce | A directory entry whose host resolves to a NAT64-embedded loopback or metadata address, on a network that has a NAT64 or transition gateway, or a cloud where a metadata IP is not link-local; then a probe, PQC test or revocation fetch to it. |
| 11. Affected execution path | Probe: ServerProbeService.resolveAndCheck against `refusedNetworks` -> TlsEndpointProbe connects. Revocation: FetchPolicy.resolveChecked -> RevocationFetcher. PQC: endpoint-test refused networks -> PqTlsProbe. |
| 12. User-facing / operational impact | Each gap matters only on networks with those gateways or providers, or where a metadata IP is not link-local. The probe can reach Azure WireServer (168.63.129.16) with TLS on a caller-chosen port. |
| 13. Behaviour under increased load | Not load-dependent; each probe or fetch to such an address gets through. |
| 17. Estimated effort | M |
| 18. Regression risk | Low (writer's estimate; the reviewer gave none): only addresses that are already refused by the webhook guard become refused elsewhere. |
| 19. Validation / regression test | A parameterised test over all three guards with the same address table (metadata addresses, NAT64, 6to4, Teredo, IPv4-compatible, SIIT). |
| 20. Supporting evidence | Code locations above; `ProbeProperties.java:38-40` excerpt below. Not run against a NAT64 or cloud network. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/config/ProbeProperties.java
38    private List<String> refusedNetworks = new ArrayList<>(List.of(
39            "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
40            "224.0.0.0/4", "ff00::/8", "255.255.255.255/32"));   // no metadata IPs, no NAT64/6to4/Teredo decoding
```

**15. Recommended remediation** - Extract one shared `OutboundAddressPolicy` from WebhookAddressGuard (embedded-IPv4 decoding plus a metadata address list) and use it in the probe, the PQC endpoint test and FetchPolicy, each adding only its own allow-list rules on top.

**16. Proposed code change**
```java
public final class OutboundAddressPolicy {
    /** Extracted from WebhookAddressGuard: decodes IPv4-mapped, IPv4-compatible, NAT64, 6to4, Teredo and SIIT. */
    public static Optional<Inet4Address> embeddedIpv4(InetAddress address) { /* ... */ }

    public static boolean isNeverReachable(InetAddress address) {
        InetAddress effective = embeddedIpv4(address).map(InetAddress.class::cast).orElse(address);
        return effective.isLoopbackAddress() || effective.isLinkLocalAddress()
                || effective.isAnyLocalAddress() || effective.isMulticastAddress()
                || METADATA.contains(effective);   // 168.63.129.16, 100.100.100.200, fd00:ec2::254, ...
    }
}
// ServerProbeService.resolveAndCheck, PQC endpoint test and FetchPolicy call OutboundAddressPolicy first
```

### PQX-6: No concurrency cap on heavy exports (200k-row PDF, XLSX or CSV per request)

| Field | Value |
|---|---|
| 1. ID | PQX-6 |
| 2. Title | No concurrency cap on heavy exports (200k-row PDF, XLSX or CSV per request) |
| 3. Category | Performance / availability (authenticated denial of service) |
| 4. Severity | Low |
| 5. Confidence | Potential (not run) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/export/CertificateExportController.java:58`; `src/main/java/com/winllc/certalert/pqc/web/PqcExportController.java:56, 94`; `src/main/java/com/winllc/certalert/export/ExportProperties.java` (maxRows 200_000) |
| 7. Class / method / plugin | `CertificateExportController` export, `PqcExportController` inventory/entities/report exports, `PdfReportWriter`, `CertificateInventory.forEachCertificate` |
| 8. Description | Each export streams and is row-capped, which is good, but the number of simultaneous exports per user or overall is not limited. The PQC PDF report adds all entities (PQX-5, PERFORMANCE_REPORT.md) on top of up to 200k certificate rows (thousands of pages), compressing each page. A grep of export, pqc, inventory, web and config for `Semaphore` or `tryAcquire` finds only PqcEndpointTestService. |
| 9. Root cause | Limits exist per request, not per caller or per replica. |
| 10. Conditions to reproduce | Several parallel `POST /pqc/export/report` requests from one session on a large inventory. |
| 11. Affected execution path | Export controller -> count -> `writeReport` -> forEachCertificate (500-row chunks, short read-only transactions) -> PdfReportWriter page per chunk (deflate) -> streamed response. |
| 12. User-facing / operational impact | Request threads and database connections are held for minutes and CPU is spent on deflate; signed-in users can degrade the service. |
| 13. Behaviour under increased load | Scales linearly with concurrent exports: each holds a request thread for the whole export and uses database connections for its chunk reads, so a handful in parallel compete with all other traffic for the 10-connection pool (application-postgres.yml:15). |
| 17. Estimated effort | S |
| 18. Regression risk | Low |
| 19. Validation / regression test | The controller returns 429 when the export semaphore is exhausted. |
| 20. Supporting evidence | Code excerpt below; no admission control surrounds it. Not run. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/pqc/web/PqcExportController.java
55        long matching = inventory.count(filter);
56        long limit = Math.min(matching, properties.getMaxRows());     // per-request cap only
...
94        long limit = Math.min(matching, properties.getMaxRows());
```

**15. Recommended remediation** - Put a small semaphore or a per-principal in-flight counter around the export writers (as PqcEndpointTestService does at line 143) and answer 429 when it is full. Optionally use a lower row cap for the PDF.

**16. Proposed code change**
```java
private final Semaphore exports = new Semaphore(2);

long limit = Math.min(matching, properties.getMaxRows());
if (!exports.tryAcquire()) {
    throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Another export is running; try again shortly");
}
try {
    // write the export
} finally {
    exports.release();
}
```

### PQX-7: CSV formula neutralisation can be bypassed in locales whose list separator is `;`

| Field | Value |
|---|---|
| 1. ID | PQX-7 |
| 2. Title | CSV formula neutralisation can be bypassed in locales whose list separator is `;` |
| 3. Category | Security (CSV / formula injection) |
| 4. Severity | Low |
| 5. Confidence | Potential (Excel's locale-specific parsing not tested) |
| 6. Location (file:lines) | `src/main/java/com/winllc/certalert/export/CsvTableWriter.java:54`; `src/main/java/com/winllc/certalert/export/TableWriter.java:54-69` |
| 7. Class / method / plugin | `CsvTableWriter.format`, `TableWriter.neutralise` |
| 8. Description | `neutralise()` inspects only the start of each cell, and a cell is quoted only if it contains `,`, `"`, CR or LF. Excel in locales whose list separator is `;` (much of Europe) splits an unquoted field at `;` when the file is opened directly, so a directory-controlled value such as a subject DN, CN or display name of `x;=HYPERLINK("http://evil","click")` produces a new cell beginning with `=`. OWASP's CSV-injection guidance names this separator case. |
| 9. Root cause | Neutralisation and quoting assume `,` is the only separator. |
| 10. Conditions to reproduce | A certificate or person attribute containing `;=...`, exported as CSV and opened by double-click in Excel with a `;` list separator. |
| 11. Affected execution path | CertificateExport or PqcExport -> CsvTableWriter.format -> TableWriter.neutralise (start of cell only) -> cell left unquoted -> spreadsheet splits at `;`. |
| 12. User-facing / operational impact | A formula or link runs in the analyst's spreadsheet. |
| 13. Behaviour under increased load | Not load-dependent; every export containing the value carries it. |
| 17. Estimated effort | S |
| 18. Regression risk | Very low (quoting is harmless for `,`-locale readers). |
| 19. Validation / regression test | TableWriterTest: `format(new Text("a;=1+1"))` returns the value quoted. |
| 20. Supporting evidence | Code excerpt below. Formula neutralisation otherwise covers leading `= + - @`, tab and CR, including after leading whitespace, in CSV and XLSX. Excel behaviour not verified. No lead runtime verification in the register. |

**14. Existing code excerpt**
```java
// src/main/java/com/winllc/certalert/export/CsvTableWriter.java
54        if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
55            return "\"" + value.replace("\"", "\"\"") + "\"";
```

**15. Recommended remediation** - Also quote values containing `;` and tab.

**16. Proposed code change**
```java
if (value.contains(",") || value.contains(";") || value.contains("\t")
        || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
    return "\"" + value.replace("\"", "\"\"") + "\"";
}
```

---

## Informational / hardening notes

### AUD-16: Audit-trail design and documentation limits (unkeyed chain, pull-API retention gap, misleading health comment, line order, slow syslog shutdown)

| Field | Value |
|---|---|
| 1. ID | AUD-16 |
| 2. Title | Audit-trail design and documentation limits: unkeyed chain, pull-API retention gap, misleading health comment, out-of-order sink lines, slow syslog shutdown |
| 3. Category | Security design / documentation (audit integrity) |
| 4. Severity | Informational |
| 5. Confidence | Confirmed (code read; lead re-checked each location) |
| 6. Location (file:lines) | `audit/AuditFormat.java:120-122` (chain hash); `audit/AuditHealthIndicator.java:12-13` (comment); `audit/AuditPullController.java:34-60` (pull response); `audit/AuditSinks.java:124` (`emit`); `audit/SyslogForwarder.java:106` and `:236` (`synchronized send` and `close`); README.md audit retention table (about line 4001) |
| 7. Class / method / plugin | `AuditFormat.hash`, `AuditHealthIndicator`, `AuditPullController.events`, `AuditSinks.emit`, `SyslogForwarder.send` / `close` |
| 8. Description | Five independent limits, none a defect on its own. (a) The chain hash is unkeyed, so anyone with database write access can rewrite events and the `audit_chain_head` row consistently. The external copies (SIEM, file) are the real tamper evidence. (b) The health indicator says a sign-in is refused if its audit record cannot be written, but the indicator checks the JSONL file, and sign-in auditing depends on the database. (c) Retention waits only for the forwarding outputs, so a slow pull-API consumer can lose events. Seq is gapless, so the gap can be detected, but the response gives no explicit signal. (d) Stdout and file lines from concurrent transactions can be emitted out of seq order. (e) `SyslogForwarder.close` is `synchronized` like `send`, so shutdown waits for an in-flight send. |
| 9. Root cause | (a) A plain hash chain was chosen and not documented as such. (b) A comment that describes the database path is attached to the file check. (c) Pull consumers are not registered, so retention cannot know about them. (d) Sinks emit per committed batch, after commit. (e) One monitor guards both sending and closing. |
| 10. Conditions to reproduce | (a) Update an `audit_event` row and recompute the following hashes and the head: `verify` passes. (b) Read the comment. (c) Enable retention, pull slower than the forwarders deliver: the response jumps from `next` to a seq past the pruned range. (d) Two concurrent audited transactions: file lines interleave. (e) Stop the app while a syslog send waits on a dead peer: shutdown waits up to the send timeouts. |
| 11. Affected execution path | P8 (audit write and forwarding): `AuditLog.record` → chain append → sinks; `AuditRetention` → prune; `AuditPullController` → consumer |
| 12. User-facing / operational impact | Mostly expectation and operations: auditors may overstate what the chain proves; a pull consumer can miss pruned events without an explicit signal; shutdown can take about 30 s longer; operators reading the health comment may misjudge readiness. |
| 13. Behaviour under increased load | (c) and (d) become more likely with more events and concurrency; (a), (b) and (e) are not load-dependent. |
| 17. Estimated effort | S (documentation plus a `prunedThrough` field and a bounded close) |
| 18. Regression risk | Low |
| 19. Validation / regression test | `AuditPullControllerTest`: after retention prunes past `after`, the JSON response carries `prunedThrough` ≥ the pruned seq. `SyslogForwarderTest`: `close()` returns within a bound while `send` is blocked on a non-reading peer. README check: the "tamper-evident" wording states the threat model (database writers out of scope unless the head is anchored externally). |
| 20. Supporting evidence | Reviewer notes (working/AUD.md, AUD-16). Lead re-checked: `AuditFormat.java:120-122` hashes `prevHash + "\n" + body` with plain SHA-256; `AuditHealthIndicator.java:12-13` comment text; `SyslogForwarder.java:106` and `:236` are both `synchronized`; the pull response (`AuditPullController.java:34-60`) contains only `events` and `next`. |

**14. Existing code excerpt**
```java
// audit/AuditFormat.java
120 /** {@code hex(SHA-256(UTF-8(prevHash + "\n" + body)))}. */
121 public static String hash(String prevHash, String body) {
122     return sha256Hex(prevHash + "\n" + body);
```
```java
// audit/SyslogForwarder.java
106 public synchronized void send(List<StoredEvent> events) throws IOException {
...
236 public synchronized void close() {
```

**15. Recommended remediation**
- Document the threat model of the chain. Optionally, anchor the head periodically to the SIEM, or key the chain with a secret outside the database.
- Correct the `AuditHealthIndicator` comment.
- Add `prunedThrough` to the pull response (JSON field and an `X-Audit-Pruned-Through` header for NDJSON).
- Document that sink lines may be out of seq order.
- Let `close()` close the socket without waiting for the monitor, so a blocked send fails fast.

**16. Proposed code change**
```java
// AuditPullController.events: expose the retention anchor so consumers can detect a gap explicitly
long prunedThrough = store.prunedThroughSeq();  // new accessor over the anchor AuditRetention already persists
body.append("],\"next\":").append(next)
    .append(",\"prunedThrough\":").append(prunedThrough).append('}');
// NDJSON: .header("X-Audit-Pruned-Through", Long.toString(prunedThrough))

// SyslogForwarder: close without the send monitor; a blocked send then fails with an IOException
private volatile Socket socket;
public void close() {          // no longer synchronized
    closeQuietly(socket);      // unblocks a writer stuck in send()
    ...
}
```

**SEC informational items (no IDs)**

- **LogSafe misses C1 control characters.** `src/main/java/com/winllc/certalert/LogSafe.java:26` uses `replaceAll("\\R", " ")...replaceAll("\\p{Cntrl}", "?")`; `\p{Cntrl}` is ASCII-only, so C1 controls (U+0080 to U+009F, except NEL, which `\R` covers) such as CSI U+009B pass through to logs. Recommendation: use `[\\p{Cntrl}\\x{80}-\\x{9F}]`.
- **SAML metadata and OIDC issuer may be fetched over plain http.** `src/main/java/com/winllc/certalert/security/sso/SsoSignIn.java`, `src/main/java/com/winllc/certalert/security/sso/RefreshingRegistration.java`: nothing rejects an `http:` metadata URL, so signing keys from metadata could be swapped by an on-path attacker. Recommendation: require https outside the dev profile.
- **No per-responder circuit breaker for OCSP/CRL on sign-in.** `src/main/java/com/winllc/certalert/revocation/SignInRevocation.java`: the timeouts (5 s connect, 10 s read, 20 s total) and the UNKNOWN cache (30 s, backing off to 2 min) bound it, but with a blackholed responder each distinct certificate's first sign-in waits up to about 20 s on a request thread (no DB connection is held; the check is outside the transaction). Recommendation: apply a per-responder circuit breaker like the ResponderHealth breaker the background revocation checker already uses.
- **Matcher built on every request.** `src/main/java/com/winllc/certalert/api/ApiSecurityConfig.java:58-63`: `TOKEN_REQUESTS` builds a `PathPatternRequestMatcher` per request; minor allocation cost. Recommendation: build it once and reuse it.
- **Unauthenticated SAML starts write a DB row each.** `/saml2/authenticate/**` writes one relay-state row per request (`src/main/java/com/winllc/certalert/security/sso/JdbcSaml2AuthenticationRequests.java`). Rows are bounded by the 10-minute window and swept, but there is no rate limit. Recommendation: a per-address rate limit, as consent posts already have (10 per minute per address).
- **Stale admin-identifiers comment.** `src/main/resources/application.yml:429` says administrators can be named "by an address the directory publishes for them"; the code ignores addresses (`DirectoryPrincipalResolver.java:212-215`) and warns about them at startup (`AdminIdentifierCheck.java:43-49`). Recommendation: correct the comment.

---

## Category coverage

| Category (audit request) | Result | Findings or evidence |
|---|---|---|
| SQL injection | Checked and found sound | Audit pull-API and search queries use the Criteria API with parameters (AUD); export and inventory sorting is whitelisted and filter keys are a fixed allow-list, so there is no property-path injection (PQX); DataTables column paths come from server-side maps (WEB). Related correctness issue, not injection: AUD-7 (LIKE wildcards not escaped; this document). |
| LDAP injection | Checked and found sound | `CertificateIdentity` uses `LdapEncoder.filterEncode` for filter templates; Spring's `BindAuthenticator` and `FilterBasedLdapUserSearch` escape `{0}` (SEC); sweep filters are configured constants, changelog filters take numeric values only, DN-in-base checks use `LdapName.startsWith` (SYNC); no filter or DN is built from request strings in ServerContactService, ServerAttributeService or UserEmailAliasService (WEB). Related: WEB-5 (admin can name any attribute; this document); SYNC-1 (DNs parsed as JNDI composite names; BUG_REPORT.md). |
| XSS | Finding | FE-2 (this document). Sound elsewhere: no `th:utext` in page templates; hand-built HTML escaped through `CertAlert.escapeHtml` / `text`; email preview in `<iframe sandbox="">`; no inline script or `on*=` attributes, so the CSP needs no script `unsafe-inline` (FE, SEC). Related content injection in chat: OUT-7. |
| CSRF | Finding (one gap) | WEB-11 (state-changing GET audit export; this document). Sound: CSRF is on by default in the main chain, with only SAML ACS and SLO exempt by design (SEC); `_csrf` meta tags feed `$.ajaxSetup`, DataTables POSTs pass the headers, every HTML POST form uses `th:action` (FE); the API-token chain is stateless and bearer-only (SEC, WEB). Related: AUD-5 (anonymous CSRF denials drive audit writes). |
| SSRF | Findings | OUT-5, OUT-8, OUT-4 (port probing of directory-named hosts) (this document). Sound: the webhook guard resolves and checks every address, connects to the checked address, follows no redirects and decodes IPv4-mapped, NAT64, 6to4, Teredo and IPv4-compatible forms (WebhookAddressGuard.java:143-245); RevocationFetcher checks the policy on every hop with at most 3 redirects; the TLS probe host always comes from the directory, never the request (OUT). Not reviewed: JVM proxy settings, which would let revocation traffic bypass the address check. |
| Broken access control | Findings | SEC-4 (also reported as WEB-4), PQX-2, OPS-8, WEB-5 (this document). Backend authorization is enforced server-side by SecurityConfig URL rules, ReadOnlyRoleFilter and ServerAccessPolicy (per WEB.md), not by frontend visibility; the token API chain allows only the `ApiEndpoints.RULES` method and path pairs and denies everything else. Exceptions: SEC-4 (HEAD bypasses a GET-only rule; this document) and FE-3 (UI shows controls the backend refuses; BUG_REPORT.md). |
| IDOR | Checked and found sound | Contact removal is scoped by server (`findByIdAndServerId`); saved-view delete is filtered by owner (404 otherwise); scheduled reports, webhooks and API-token admin reject token principals and check roles; project admins cannot add servers or admins (WEB). Saved views are owner-scoped for list and delete (PQX). |
| Authentication bypass | Findings | SEC-1 (deleted, disabled or locked entries still sign in with a certificate or SSO); AUD-3 (a revoked audit pull-API token can become valid again) (this document). Sound: LDAP password path escapes `{0}` and rejects an empty password, so there is no anonymous-bind bypass; header-mode certificate trust checks the proxy against the real remote address, compares the secret in constant time and builds a full PKIX path with the clientAuth EKU; SAML requires InResponseTo; OIDC requires PKCE (SEC); API tokens are checked for revocation, expiry and maximum lifetime on every request (WEB). |
| Privilege escalation | Findings | SEC-1 (uid/DN admin-identifiers keep admin rights after removal from the directory); PQX-1 (unauthenticated writes to the demo directory, for example adding an account to the admin group); PQX-2 (demo admin can use actuator writes in a read-only demo); WEB-5 (application admin performs directory writes the operator switched off) (this document). Sound: scope-to-role mapping does not escalate and ADMIN comes only from ADMIN-requiring scopes (WEB); ReadOnlyRoleFilter's whitelist matches the README (WEB); admins and auditors are identified by normalised DN or uid only (SEC). |
| Session fixation | Checked and found sound | Form login, OIDC and SAML change the session id (Spring default plus SessionPolicy.java:333-335); X.509 is not stored in the session, as documented (SEC). |
| Cookie flags | Checked and found sound | Session cookie is HttpOnly, SameSite=Lax, and Secure when configured or the request is secure (SessionStoreConfig.java:103-112); SAML relay state is bound by an HttpOnly/Secure cookie (SEC). Note: SameSite=Lax still sends the cookie on top-level cross-site GETs, which WEB-11 relies on. |
| Sensitive data exposure | Findings | SEC-5 (proxy secret saved in the session store), OPS-8 (health details to any signed-in user), OPS-12 (truststore password on the command line), OUT-5 (internal network responses shown back), SEC-4 (response size of admin-only previews) (this document). Sound: API tokens stored only as SHA-256 (WEB, AUD); audit records redact secrets by key name and hash session ids (AUD); webhook secrets encrypted with AES-GCM (OUT); export responses set `nosniff` and `no-store` (PQX). |
| Hardcoded credentials | Checked and found sound | EnsKeys holds public signing keys only (AUD, WEB); the demo's published administrator credentials are exposed only in demo mode through CurrentUserAdvice and never used by non-demo profiles (PQX); Helm secrets come through `secretKeyRef` with `existingSecret` support (OPS). Related: OPS-11 (embedded database password regenerated on offline render; BUG_REPORT.md). |
| Crypto | Checked and found sound | AES-GCM with a fresh random 12-byte IV and 128-bit tag (WebhookSecrets.java:105-114); webhook HMAC verified in constant time with a tolerance window (WebhookSecrets.java:177-201) (OUT); the license algorithm is fixed by the trusted key id (Ed25519 or ECDSA P-256), so there is no algorithm confusion (AUD); OIDC accepts a single JWS algorithm (SEC); API tokens are `cat_` plus 32 random bytes (WEB); the trust-all SSLContext is confined to TlsEndpointProbe (OUT). Informational: unkeyed audit chain hash (AUD-16); SAML/OIDC metadata over http (SEC informational). |
| Unsafe deserialization | Checked and found sound | Session attribute deserialization denies gadget packages, ends with `!*` and caps size and depth (SessionAttributeSerialization.java:28-61); SAML relay state uses a strict deserialization filter (SEC); saved-view filters are re-parsed as query strings, not deserialized objects, and PqcStandards reads YAML with SnakeYAML `SafeConstructor` (PQX). Related functional defect: SEC-3 (BUG_REPORT.md). |
| Path traversal | Assessed by the lead (static); no finding | No request value reaches a filesystem path or resource location. Every `Path.of`, `Files.*` and `ResourceLoader.getResource` call in `src/main` takes its location from operator configuration or environment (licence store, CRL and issuer directories, email-template directory, audit file sink, consent-banner file, trusted-CA file, proxy and HEC secret files, SAML key, certificate and metadata locations in `SsoProperties`, `server.ssl.trust-store`). Email-template files are resolved from the `EmailTemplate` enum (`EmailTemplateSources.java:171-178`), and the resolver refuses relative resources (NOTIFY). The licence upload (`LicenseScreenController.java:87-96`) is read as bytes and never stored under the client's filename. All three download filenames are built on the server from a fixed prefix, a timestamp and an enum extension (`CertificateExport.java:89-91`, `AuditAdminController.java:179`, `PqcExportController.java:63,81,103`). Static assets and webjars use Spring's resource handler, which rejects `..` segments. Residual risk: an operator-supplied `file:` SAML metadata location is read as configured, which is intended. |
| File uploads | Checked and found sound (license upload) | License upload size is capped (MAX_LICENSE_BYTES), input is capped at 64 KB, and JSON is parsed only after the signature verifies (AUD). Email-template drafts are a JSON body rather than a file upload and are covered by NOTIFY-1. |
| Open redirects | Checked and found sound | SignInSuccessHandler redirects only to an in-app saved path after `mayRead`; the OIDC redirect URI is pinned to the public URL and RP-initiated logout pins the post-logout URI (SEC); the webhook transport follows no redirects and RevocationFetcher re-checks its policy on every redirect (OUT). |
| CORS | Assessed by the lead (static); no finding | No CORS configuration exists: `src/main` has no `@CrossOrigin`, no `addCorsMappings`, no `CorsConfigurationSource` bean, no `.cors(...)` in any of the five security filter chains, and no `management.endpoints.web.cors.*` or other CORS property in any `application*.yml`. Spring MVC and Spring Security therefore emit no `Access-Control-Allow-*` headers, and browsers block cross-origin reads of the API (same-origin only). Recommendation: keep it that way, and add a regression test asserting that `/api/v1/**` returns no `Access-Control-Allow-Origin` to a foreign `Origin`, so a future `@CrossOrigin` or wildcard mapping is a deliberate change. Not verified at runtime. |
| Security headers | Checked and found sound | SecurityHeaders.java:25-47: CSP without `unsafe-eval` and without script `unsafe-inline` (style `unsafe-inline` documented), `frame-ancestors 'none'`, `object-src 'none'`; HSTS one year with includeSubDomains; X-Frame-Options DENY; nosniff; Referrer-Policy; Permissions-Policy (SEC). Note: FE-2 shows the CSP is the only control on nine table columns, and style `unsafe-inline` still allows overlays. |
| Vulnerable dependencies | Partly assessed | CI image scan (Trivy) passed on the audited commit per the baseline (CI run on tag v0.0.8: build, test-postgres, a11y, helm, release-bundle, image and release all succeeded). GitHub CodeQL alerts API returned 403 so code-scanning results were not visible. No separate SCA tool was run in this audit. See OPS-15 (BUG_REPORT.md) for expired .trivyignore entries and BOM overrides that need a scanner run. Related: OPS-10 (bundled PostgreSQL image not scanned, no Gradle verification metadata; this document); GEN-1 and GEN-2 (ARCHITECTURE_REVIEW.md). |
| Error disclosure | Checked and found sound (responses) | GlobalExceptionHandler returns no stack traces or internal messages, and IllegalArgumentException messages are application-authored (WEB); `server.error.include-message: never` (OPS). Gaps: WEB-2 (this document) and WEB-1, WEB-10 (BUG_REPORT.md) turn client errors into 500s with ERROR stack traces in the log, not in the response; OUT-5 stores network error text and shows it to certificate viewers; OPS-8 exposes health details. |
| Sensitive data in logs | Findings (log integrity) | OUT-6 and NOTIFY-10 (directory and certificate values logged without sanitising; this document); LogSafe misses C1 controls (SEC informational). Sound: no raw API token is logged (WEB); syslog JSON escaping covers control characters and U+2028/U+2029 (AUD); audit records redact secrets by key name and hash session ids (AUD). Related: OPS-12 (password visible in the process command line). |
| Server-side validation | Findings | WEB-2, WEB-5, AUD-1 (this document); WEB-8, PQX-11, DB-3 (BUG_REPORT.md). Sound: request DTOs are records mapped field by field, so there is no mass assignment, and ProjectRequest, AddContactRequest, AddAliasRequest and NotificationSettingsRequest are validated; DataTables page length is capped and unknown columns are neutralised (WEB). |
| DoS | Findings | OUT-1, NOTIFY-1, OUT-2, WEB-2, AUD-1, AUD-5, OUT-4, PQX-2 (log flooding), PQX-6 (this document); SEC-2, PQX-5, AUD-13, NOTIFY-3 (PERFORMANCE_REPORT.md). Sound: webhook responses bounded to 16 KB with a whole-delivery watchdog; PQC endpoint test has a semaphore, per-server cooldown, cluster lock and time limit; PQC TLS parsing bounded (record at most 18432 bytes, total at most 64 KB); the CertificateIdentity TLV parser limits length octets to 3 (OUT); collapsing maps bounded at 10,000 (AUD); consent posts limited to 10 per minute per address (SEC). |

---

## Cross-cutting root causes

These restate items 1, 2 and 7 of the register's shared root causes.

1. **`-XX:+ExitOnOutOfMemoryError` turns every unbounded allocation into a process exit** (`Dockerfile:182`, `deploy/helm/cert-alert/values.yaml:637`). Affected: OUT-1, NOTIFY-1, OUT-2, PQX-6 (this document); AUD-13, PQX-5 (PERFORMANCE_REPORT.md). The flag itself is reasonable (fail fast); the fix is bounding the allocations that untrusted input or user requests can size. OPS-3 (SerialGC, no heap dump; PERFORMANCE_REPORT.md) makes diagnosis harder.
2. **Untrusted directory content is treated as trusted input in several sinks.** Affected: OUT-1 (DER parser), OUT-5 (fetch targets), OUT-6 (logs), OUT-7 (chat markup), FE-2 (HTML), NOTIFY-10 (logs), WEB-5 (attribute names, admin side) (this document); DB-3 (column lengths; BUG_REPORT.md). Anyone who can write their own userCertificate or a server entry they own can reach these sinks; each sink needs its own bound or encoding (length and depth limits, outbound address policy, `LogSafe`, chat escaping, HTML escaping by default, column clipping, attribute-name deny-list).
3. **DNs handled as strings instead of `LdapName`** (register item 7). Affected: SYNC-1 (JNDI composite-name parsing of `/` and `\`), SYNC-9 (split at the first raw comma), SYNC-8 (the directory's spelling versus the configured base) (BUG_REPORT.md). SYNC-1 and SYNC-7 (this document) compound: every modify of an entry whose DN contains `/` deletes it and its hand-entered data with no audit record. Use the `Name` / `LdapName` overloads wherever a DN comes from data.
