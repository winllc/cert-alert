# SEC slice audit: authentication, session and request-security core

I did not modify anything in the repository and did not run Gradle. All checks were read-only. I wrote two small JDK experiments and extracted some jar bytecode for `javap`, all under `<scratch>/SEC/`.

### Files reviewed
All under `src/main/java/com/winllc/certalert/` unless noted.

- **security/ (34 files):** AdminIdentifierCheck, CertificateIdentity, CertificateMapping, ClientCertificateChecks, ClientCertificateDetails, ClientCertificateHeaderFilter, ConsentBanner, ConsentFilter, DirectoryAuthenticationConfig, DirectoryGroups, DirectoryPrincipal, DirectoryPrincipalResolver, DirectoryStanding, DirectoryUserDetailsContextMapper, EnsSecurityProperties, EnsX509Properties, ForwardedCertificates, ReadOnlyRoleFilter, RefusedCertificateException, RoleProperties, SecurityConfig, SecurityHeaders, SecurityOffGuard, SecurityProperties, ServerAccessPolicy, SessionPolicy, SessionPolicyFilter, SignInSuccessHandler, SignedInDirectoryUser, StaticAssetsConfig, TrustedCas, X509DirectoryUserDetailsService, X509Identifiers, X509Startup.
- **security/sso/ (8 files):** JdbcSaml2AuthenticationRequests, OidcDirectoryPrincipal, RefreshingRegistration, SamlDirectoryPrincipal, SsoHttp, SsoIdentityResolver, SsoProperties, SsoSignIn.
- **session/:** SessionAttributeSerialization, SessionStoreConfig, SessionSweeper.
- **Package root:** LogSafe, RecentlySeen.
- **Filter-chain ordering only:** demo/DemoSecurityConfig, api/ApiSecurityConfig, audit/AuditApiSecurityConfig.
- **Config:** `src/main/resources/application.yml` (security, x509, ldap, sso, session, prune, changelog) and `application-postgres.yml` (Hikari).
- **Read for context, outside the slice:**
  - audit/AuthenticationAudit, revocation/SignInRevocation, config/ForwardedHeadersConfig
  - service/DirectoryChangeApplier, web/DirectoryApiController, web/LicenseScreenController
  - db/migration/V23 and V24
  - the security and sso tests
  - README sections on sign-in and consent
- **Library bytecode checked with javap:** Spring Security 7.1.1 (`X509Configurer`, `DefaultSavedRequest`, `BaseOpenSamlLogoutRequestValidator`, `Saml2LogoutRequest`) and Spring MVC 7.0.9 (`SessionFlashMapManager`, `AbstractFlashMapManager`).

### Findings

#### SEC-1: Certificate and SSO sign-in still accept directory entries that were deleted, disabled or locked
- **Category:** Security
- **Severity:** High | **Confidence:** High
- **Location:**
  - `security/X509DirectoryUserDetailsService.java:145-188` (`byPublishedCertificate`) and `:97-136`
  - `security/sso/SsoIdentityResolver.java` (resolves against the same cache)
- **Problem:** Certificate sign-in is decided entirely from the local cache: `cached_certificate` leads to `DirectoryUser`.
  - Nothing checks whether the entry still exists in the directory.
  - Nothing checks whether the account is disabled or locked (nsAccountLock, AD ACCOUNTDISABLE, password-policy lockout).
  - Nothing checks how recently the entry was last synced.

  Periodic sweeps never delete entries they stop seeing. Only the prune job deletes them, and prune is off by default and waits 30 days. The changelog connector also removes deletes, but it is off by default too.

  As a result, a person removed from the directory keeps signing in with their certificate indefinitely, as long as the CA has not revoked it. If `admin-identifiers` names their uid or DN, they keep admin rights as well. The same applies to SSO sign-ins that map onto a stale cached entry.

  This contradicts the README, which says: "A certificate is checked on every request ... removing it from the directory, or its authority revoking it, takes effect at once". The codebase already has a live standing check (`DirectoryStanding`), but only API tokens and scheduled reports use it.
- **Root cause:** Interactive sign-in trusts the cache as if it were the directory. The standing and freshness logic exists only for long-lived credentials.
- **Reproduce / conditions:**
  1. Default config: `require-known-certificate=true`, `prune.enabled=false`, `changelog.enabled=false`.
  2. User U has a published certificate. Delete U's entry from the directory, or set `nsAccountLock: true`, and do not revoke the certificate.
  3. Run a sweep.
  4. Present the certificate: sign-in succeeds. The DN-based admin role still applies.
- **Execution path:**
  - `X509AuthenticationFilter`
  - then `X509DirectoryUserDetailsService.loadUserDetails`
  - then `matchedPerson` and `byPublishedCertificate` (fingerprint lookup; only revoked, ambiguous and the cached dates are checked)
  - then `resolver.principalFor`
- **Impact:** De-provisioned or locked users keep read access to the certificate inventory, and may keep admin access, until a manual prune. The documentation promises that removal takes effect immediately, so operators will assume revocation of access worked when it did not. (Group-based roles do drop: `DirectoryGroups` fails to read a deleted DN and yields no groups. Roles from the uid/DN identifiers remain.)
- **Evidence:**
  ```
  X509DirectoryUserDetailsService.java
  145	    private Optional<DirectoryUser> byPublishedCertificate(X509Certificate certificate, String subject) {
  146	        String fingerprint = CertificateFingerprints.sha256(certificate);
  147	        List<CachedCertificate> matches = certificateRepository.findByFingerprint(fingerprint);
  ...
  175	        CachedCertificate cached = owned.getFirst();
  176	        Instant now = Instant.now(clock);
  177	        if (cached.getNotAfter() != null && now.isAfter(cached.getNotAfter())) {
  ...
  187	        return Optional.of(cached.getUser());
  ```
  ```
  application.yml
  284	    # The connector that follows the directory's changelog, so a change shows up in seconds
  285	    # rather than waiting for the next sweep. Off by default: ...
  287	    # the sweeps already keep the cache correct on their own.
  334	    prune:
  335	      # Off by default. Turn on once you have checked GET /api/v1/sync/prune/preview.
  336	      enabled: false
  340	      after: 30d
  ```
  ```
  DirectoryStanding.java
  28	 * <p>For what acts on somebody's authority long after they signed in - an API token, a
  29	 * scheduled report - which must stop when the person stops: deleted, disabled, locked, or no
  30	 * longer an administrator. Read from the live directory with the service account, never from
  31	 * the cached copy (which keeps entries the sweep has stopped seeing until a prune) and never
  ```
  ```
  README.md
  1045	A certificate is checked on every request it is presented with, not remembered by the
  1046	session: removing it from the directory, or its authority revoking it, takes effect at once.
  ```
  `lastSyncedAt` is read only by the prune repository queries (`DirectoryUserRepository.java:90-107`). Deletion outside prune happens only in `DirectoryChangeApplier.java:145-161`, which is the changelog path.
- **Remediation:** Check standing at sign-in. `DirectoryStanding` already caches ACTIVE answers and has single-flight. Do the check outside the DB transaction (see SEC-2), and choose a policy for UNREACHABLE.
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
  ```
  Apply the same check in `SsoIdentityResolver`. As a cheaper or extra safeguard, also refuse cached entries whose `lastSyncedAt` is older than a configurable multiple of the sweep interval after the last successful full sweep. Correct the README sentence.
- **Effort:** M. **Regression risk:** Medium. It adds an LDAP read on the sign-in path, cached for ACTIVE answers, and a directory outage policy has to be chosen.
- **Test:** An X509 sign-in integration test where the cached entry exists but the stubbed directory reports the entry as missing, and another where it reports `nsAccountLock=true`. Both should expect 401 and an `auth.login` failure record.

#### SEC-2: LDAP reads run on the request thread inside a DB transaction, with no single-flight and a 60s read timeout; a directory brown-out can exhaust the Hikari pool
- **Category:** Reliability / Performance
- **Severity:** Medium | **Confidence:** High
- **Location:**
  - `security/X509DirectoryUserDetailsService.java:91-94, 105, 114-118`
  - `security/DirectoryPrincipalResolver.java:156-157, 363-368`
  - `security/DirectoryGroups.java:60-82, 101-104`
  - `security/CertificateMapping.java:67-74`
  - `security/sso/SsoIdentityResolver.java:77`
  - `application.yml:103-104`; `application-postgres.yml:15, 19`
- **Problem:** X.509 authentication runs again on every request, because Spring's `X509Configurer` installs `RequestAttributeSecurityContextRepository` and nothing is kept in the session.
  - The comment at lines 91-92 keeps the revocation check out of the transaction, but `matchedPerson` runs inside `readOnly.execute(...)` and makes LDAP calls.
  - `principalFor`, itself `@Transactional(readOnly = true)`, calls `DirectoryGroups.of`. When the 5-minute cache entry has expired, that does a synchronous `getAttributes`.
  - When `ENS_X509_USER_FILTER` is set, `CertificateMapping.find` runs an uncached subtree search on every request.
  - `DirectoryGroups` has no single-flight. Every concurrent request for the same DN after expiry issues its own read.
  - Once the map passes 10,000 entries it is cleared completely, so every user misses the cache at the same moment.

  Each of these waits holds a pooled JDBC connection and a Tomcat thread for up to the JNDI read timeout (60s). Separately, `SearchControls.setTimeLimit(10_000)` is a server-side limit; it does not protect against a directory that has stopped answering.
- **Root cause:** The transaction boundary wraps the whole identity resolution, including directory I/O. The group cache does not coalesce concurrent misses.
- **Reproduce / conditions:**
  - Group mapping configured (`cert-alert.security.groups.admin` or `auditor` non-empty), or `ENS_X509_USER_FILTER` set.
  - The LDAP server accepts TCP connections but stops answering, for example a hung replica or a blackholed firewall.
  - Within 5 minutes, more than 10 certificate users make requests (the default `maximum-pool-size` is 10). All DB-backed requests then wait `connection-timeout` (10s) and fail. That includes JDBC session loads, the scheduler, and readiness if it checks the DB.
  - The 10-second "unreadable" cache only applies after the first read for a DN has timed out, so during the first 60s nothing is coalesced.
- **Execution path:**
  - `X509AuthenticationFilter`
  - then `loadUserDetails`, which opens `TransactionTemplate` (connection acquired)
  - then `matchedPerson`
  - then `resolver.principalFor`
  - then `DirectoryGroups.of`, then `read` and `context.getAttributes` (blocks up to 60s)
  - or: `mapping.find`, then `ldap.search` (blocks)

  SSO sign-in (`SsoIdentityResolver`, `@Transactional`) and LDAP password sign-in (the context mapper, then `principalFor`) do the same once per sign-in.
- **Impact:** A partial outage in one dependency (the directory) turns into a full application outage, through DB pool and request thread exhaustion. It also adds latency to every certificate request whenever the cache is cold.
- **Evidence:**
  ```
  X509DirectoryUserDetailsService.java
  91	        // Before the transaction, not in it: a revocation check can wait on the network, and
  92	        // nothing it does needs a database connection held for it.
  93	        checks.check(certificate, chainOf(token, certificate));
  94	        return readOnly.execute(status -> matchedPerson(certificate));
  ```
  ```
  DirectoryPrincipalResolver.java
  156	    @Transactional(readOnly = true)
  157	    public DirectoryPrincipal principalFor(
  ...
  367	        return directoryGroups.of(dn);
  ```
  ```
  DirectoryGroups.java
  67	        Remembered held = remembered.get(key);
  68	        if (held != null && now.isBefore(held.until())) {
  69	            return held.groups();
  70	        }
  71	        Set<String> read = read(dn, groups.getMemberOfAttribute());
  72	        if (remembered.size() > MAX_REMEMBERED) {
  73	            remembered.clear();
  ...
  103	            context = contextSource.getReadOnlyContext();
  104	            Attributes attributes = context.getAttributes(LdapUtils.removeFirst(name, base), new String[] {attribute});
  ```
  ```
  CertificateMapping.java
  71	        controls.setTimeLimit(10_000);
  ...
  74	        List<String> found = ldap.search(security.getLdap().getUserSearchBase(), filter.get(), controls, nameOf);
  ```
  ```
  application.yml
  104	      "[com.sun.jndi.ldap.read.timeout]": ${CERT_ALERT_LDAP_READ_TIMEOUT_MS:60000}
  application-postgres.yml
  15	      maximum-pool-size: ${CERT_ALERT_DB_POOL_SIZE:10}
  19	      connection-timeout: ${CERT_ALERT_DB_CONNECTION_TIMEOUT_MS:10000}
  ```
- **Remediation:**
  - Split DB lookup from directory I/O.
  - Coalesce and serve stale data in `DirectoryGroups`.
  - Cache mapping results briefly.
  - Use a shorter read timeout for the request-path context.

  ```java
  // X509DirectoryUserDetailsService
  Optional<String> mappedDn = mappingNeeded ? mapping.findDn(certificate) : Optional.empty(); // LDAP, no tx, cached ~1m
  DirectoryUser user = readOnly.execute(s -> matchedEntry(certificate, mappedDn));            // DB only
  Set<String> groups = directoryGroups.of(user.getDn());                                       // LDAP, no tx
  return resolver.principalFor(user, X509, groups);                                            // no I/O

  // DirectoryGroups
  private final ConcurrentHashMap<String, CompletableFuture<Set<String>>> inFlight = new ConcurrentHashMap<>();
  // on expiry: return the stale value immediately and refresh once via inFlight.computeIfAbsent(...)
  // evict the oldest entries (or use Caffeine) instead of clear() at MAX_REMEMBERED
  ```
  Remove `@Transactional` from `SsoIdentityResolver` around LDAP calls, or restructure it the same way.
- **Effort:** M. **Regression risk:** Medium (transaction and lazy-loading boundaries for `DirectoryUser`).
- **Test:** Stub a `ContextSource` whose `getAttributes` sleeps. Fire N more concurrent certificate requests than the pool size, and assert that no request waits for a JDBC connection and that only one LDAP read per DN happens. Extend `CertificateSignInTransactionTest` to assert that no transaction is active during `DirectoryGroups.of`.

#### SEC-3: Flash attributes are silently dropped with the JDBC session store
- **Category:** Bug
- **Severity:** Low | **Confidence:** Confirmed
- **Location:**
  - `session/SessionAttributeSerialization.java:54, 60, 80-91`
  - `web/LicenseScreenController.java:97-133`
  - `src/test/java/com/winllc/certalert/security/sso/StoredSessionAttributesTest.java:167-170`
- **Problem:** Spring MVC 7.0.9 stores flash maps in the session as a `java.util.concurrent.CopyOnWriteArrayList`. I checked this in the bytecode: `SessionFlashMapManager.getFlashMapsMutex` always returns a mutex, so `AbstractFlashMapManager` uses a CopyOnWriteArrayList.

  The allow-list's `java.util.*` pattern matches only `java.util` itself, not its subpackages, so `!*` rejects `CopyOnWriteArrayList`. On the redirected GET the attribute reads back as null and a WARN is logged. All errors and notices on the license install screen are lost under the postgres/jdbc profile (chart and bundle). For example, the admin no longer sees "That license was not installed."

  The existing test round-trips an `ArrayList`, which is not what Spring actually stores.
- **Root cause:** The allow-list is incomplete for the real Spring type.
- **Reproduce / conditions:** `cert-alert.session.store=jdbc`. POST an invalid license to `/admin/license`. The redirected page shows no error, and the log shows "A stored session attribute names java.util.concurrent.CopyOnWriteArrayList, which is not on the allow-list". I confirmed the filter result with a JDK experiment using the same patterns: `ArrayList` is accepted; `CopyOnWriteArrayList` gives `InvalidClassException: filter status: REJECTED`.
- **Execution path:**
  - `RedirectAttributes.addFlashAttribute`
  - then `SessionFlashMapManager.updateFlashMaps`, which does `session.setAttribute(..., CopyOnWriteArrayList)`
  - then JDBC save
  - next request: `JdbcIndexedSessionRepository` lazy attribute, then `SessionAttributeSerialization.read`, which is rejected, so the value is null
- **Impact:** User-facing outcome messages are lost on admin flows, so an administrator may believe a failed license install succeeded or the reverse. There is no security impact.
- **Evidence:**
  ```
  SessionAttributeSerialization.java
  54	            "java.util.*",
  ...
  58	            "org.springframework.web.servlet.FlashMap",
  ...
  61	            "!*"));
  StoredSessionAttributesTest.java
  170	        assertThat(roundTrip("flash", new ArrayList<>(List.of(flash)))).isInstanceOf(List.class);
  ```
- **Remediation:**
  ```java
  "java.util.*",
  "java.util.concurrent.CopyOnWriteArrayList",   // Spring's flash-map holder (SessionFlashMapManager)
  ```
- **Effort:** S. **Regression risk:** Low. `CopyOnWriteArrayList` has no dangerous `readObject` side effects, and its elements are still filtered.
- **Test:** Use a real `SessionFlashMapManager` with a `MockHttpServletRequest` to save an output flash map. Serialize the resulting session attribute with `SessionAttributeSerialization.serializer()` and assert that `read(...)` is non-null and holds the FlashMap.

#### SEC-4: HEAD requests bypass the GET-only ADMIN/AUDITOR rules on three sync endpoints
- **Category:** Security
- **Severity:** Low | **Confidence:** High
- **Location:**
  - `security/SecurityConfig.java:175-180, 194-200, 246-247`
  - `web/DirectoryApiController.java:147-181`
- **Problem:** The three endpoints are `/api/v1/sync/runs`, `/api/v1/sync/prune/preview` and `/api/v1/sync/certificate-cleanup/preview`. They are restricted with `requestMatchers(HttpMethod.GET, ...)`, and the only other rule for `/api/v1/sync/**` covers POST. A HEAD request therefore falls through to `.anyRequest().authenticated()`. Spring MVC routes HEAD to `@GetMapping` handlers, so any signed-in user can run them.

  Every other GET-only rule in this chain is followed by an all-method `hasRole("ADMIN")` rule for the same paths (lines 146, 154, 161, 188), so this is the one gap.
- **Root cause:** No all-method catch-all after the GET rule for these paths.
- **Reproduce / conditions:** As a plain signed-in user, send `HEAD /api/v1/sync/certificate-cleanup/preview` with the session cookie. The response is 200, the cleanup preview is computed server-side, and Content-Length is usually present. The equivalent GET returns 403.
- **Execution path:** `AuthorizationFilter` does not match line 175 (method GET), does not match line 194 (method POST), and matches `anyRequest().authenticated()`. The request then goes to `DispatcherServlet`, then the GET handler.
- **Impact:**
  - Non-admins can trigger potentially expensive previews (a resource-abuse vector).
  - The body size of admin-only responses leaks through Content-Length, for example the digit count of the prunable entry count.
  - The handlers' data is not returned.
- **Evidence:**
  ```
  175	                .requestMatchers(
  176	                        HttpMethod.GET,
  177	                        "/api/v1/sync/runs",
  178	                        "/api/v1/sync/prune/preview",
  179	                        "/api/v1/sync/certificate-cleanup/preview")
  180	                .hasAnyRole("ADMIN", "AUDITOR")
  ...
  246	                .anyRequest()
  247	                .authenticated());
  ```
- **Remediation:**
  ```java
  .requestMatchers(HttpMethod.GET, "/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview")
  .hasAnyRole("ADMIN", "AUDITOR")
  .requestMatchers("/api/v1/sync/runs", "/api/v1/sync/prune/preview", "/api/v1/sync/certificate-cleanup/preview")
  .hasRole("ADMIN")
  ```
- **Effort:** S. **Regression risk:** Low.
- **Test:** A MockMvc `head(...)` as ROLE_USER on each of the three paths should return 403. A generic test could iterate over all `HttpMethod.GET` rules and assert that HEAD gets the same decision.

#### SEC-5: The forwarded-certificate proxy secret is saved into the session store (DB) through the saved request
- **Category:** Security
- **Severity:** Low | **Confidence:** High
- **Location:**
  - `security/ClientCertificateHeaderFilter.java:55-70`
  - `security/ForwardedCertificates.java:74, 227`
  - `security/SignInSuccessHandler.java:41`
  - The main chain's default `HttpSessionRequestCache`
- **Problem:** In header mode the documented proxy configuration sends the secret on every request. `README.md:1128` and the chart values both say `proxy_set_header X-ENS-Proxy-Secret "<secret>";`.

  `ClientCertificateHeaderFilter` verifies the secret and then passes the original request on unchanged. When an unauthenticated browser GETs a protected page, `ExceptionTranslationFilter` saves the request. That covers password-fallback users and clients without a certificate. Spring Security 7.1.1's `DefaultSavedRequest` copies every header except If-Modified-Since and If-None-Match (checked in the bytecode). So `X-ENS-Proxy-Secret` is serialized into the session, and with `store=jdbc` it lands in `spring_session_attributes`.
- **Root cause:** A shared secret meant only for authenticating the proxy stays visible to all downstream components after verification.
- **Reproduce / conditions:** `ENS_X509_SOURCE=header` and `session.store=jdbc`. Open `/` without a certificate, which redirects to login. Inspect `SPRING_SESSION_ATTRIBUTES` for `SPRING_SECURITY_SAVED_REQUEST`: it contains the secret header.
- **Execution path:**
  - `ClientCertificateHeaderFilter`, which leaves the header in place
  - then `AuthorizationFilter`, which denies the request
  - then `ExceptionTranslationFilter.sendStartAuthentication`
  - then `HttpSessionRequestCache.saveRequest`, then `new DefaultSavedRequest(request)` with all headers
  - then the JDBC session save
- **Impact:** The secret sits at rest in the database and its backups, readable by anyone with DB read access. A header spoof still needs a source address in `ENS_X509_TRUSTED_PROXIES`, which limits exploitation, but the secret's confidentiality is a stated part of the trust model.
- **Evidence:**
  ```
  ClientCertificateHeaderFilter.java
  55	        request.removeAttribute(CERTIFICATE_ATTRIBUTE);
  56	        try {
  57	            List<X509Certificate> certificates = forwarded.extract(request);
  ...
  70	        chain.doFilter(request, response);
  ForwardedCertificates.java
  227	        String presented = request.getHeader(PROXY_SECRET_HEADER);
  ```
- **Remediation:** In header mode, hide the secret header (and the certificate header) from everything downstream.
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
- **Effort:** S. **Regression risk:** Low.
- **Test:** In `X509HeaderModeTest`, make an unauthenticated GET of `/` with the secret header. Then load the session's `SPRING_SECURITY_SAVED_REQUEST` and assert that `getHeaderNames()` contains neither header.

#### SEC-6: In the identifier fallback, emailAddress and mail in the certificate subject are never matched
- **Category:** Bug
- **Severity:** Low | **Confidence:** Confirmed
- **Location:** `security/X509Identifiers.java:33, 46-51`
- **Problem:** `getSubjectX500Principal().getName()` uses RFC 2253 output, which only spells out a fixed set of keywords: CN, C, L, ST, O, OU, STREET, DC and UID. emailAddress (1.2.840.113549.1.9.1) and mail (0.9.2342.19200300.100.1.3) come out as dotted OIDs with hex BER values, so `rdn.getType()` never equals "emailaddress", "e" or "mail". Only `uid` and the SAN rfc822Name work.

  The README (lines 1038-1040) promises matching on "the uid and email address in the certificate's subject". `CertificateIdentity` already handles this correctly with a keyword map.
- **Root cause:** `getName()` is called without the OID-to-keyword map.
- **Reproduce / conditions:** `require-known-certificate=false`, and a certificate whose subject is `EMAILADDRESS=pat@example.gov, CN=Pat` with no SAN. Sign-in fails with "No directory entry matches". The JDK experiment printed `UID=jdoe,1.2.840.113549.1.9.1=#16106a61...,CN=Jane Doe,O=Test`.
- **Execution path:** `matchedPerson` (line 123), then `X509Identifiers.of`, then `addSubjectAttributes`.
- **Impact:** The fallback mode fails closed for CAs that put the address only in the subject. This is a functional gap, not a bypass.
- **Evidence:**
  ```
  33	    private static final Set<String> NAMING_ATTRIBUTES = Set.of("uid", "emailaddress", "e", "mail");
  ...
  46	        String subject = certificate.getSubjectX500Principal().getName();
  ...
  50	                if (NAMING_ATTRIBUTES.contains(rdn.getType().toLowerCase(Locale.ROOT))) {
  51	                    add(identifiers, String.valueOf(rdn.getValue()));
  ```
- **Remediation:**
  ```java
  String subject = certificate.getSubjectX500Principal().getName(X500Principal.RFC2253,
          Map.of("1.2.840.113549.1.9.1", "EMAILADDRESS", "0.9.2342.19200300.100.1.3", "MAIL"));
  ```
- **Effort:** S. **Regression risk:** Low.
- **Test:** `X509Identifiers.of(cert("EMAILADDRESS=pat@example.gov, CN=Pat Doe"))` should contain `pat@example.gov`. The existing `DirectoryPrincipalResolverTest:181-186` covers only CN.

#### SEC-7: When the consent banner is on, it blocks machine endpoints: SAML SP metadata, the OpenAPI document and /actuator/info
- **Category:** Bug
- **Severity:** Low | **Confidence:** High
- **Location:**
  - `security/ConsentFilter.java:35-52, 73-81`
  - `security/SecurityConfig.java:73-79, 109, 130`
  - `security/sso/SsoSignIn.java:180-183, 590`
- **Problem:** `EXEMPT` leaves out `/saml2/service-provider-metadata/**`, `/api/v1/openapi.yaml` and `/actuator/info`, although all three are `permitAll`. With the banner enabled:
  - An IdP fetching SP metadata by URL gets a 302 to `/consent` instead of XML. `ConsentFilter` runs before `LogoutFilter`, so it runs ahead of `Saml2MetadataFilter`.
  - An anonymous fetch of the OpenAPI document gets a 401.
  - `/actuator/info` gets a redirect.

  The README (lines 994-997) says machine endpoints are exempt.
- **Root cause:** The exemption list is incomplete.
- **Reproduce / conditions:** `ENS_CONSENT_BANNER` enabled and SAML configured. `curl -i https://host/saml2/service-provider-metadata/saml` returns `302 Location: /consent`.
- **Execution path:** `ConsentFilter.doFilterInternal` (line 73): EXEMPT does not match, there is no session, so the `API` branch (401) or the redirect (line 81) is taken.
- **Impact:** SAML metadata exchange by URL breaks, and so do OpenAPI tooling and info probes. This is availability or integration only.
- **Evidence:**
  ```
  41	            PathPatternRequestMatcher.withDefaults().matcher("/login/saml2/sso/**"),
  ...
  50	            PathPatternRequestMatcher.withDefaults().matcher("/actuator/prometheus"),
  51	            PathPatternRequestMatcher.withDefaults().matcher("/livez"),
  52	            PathPatternRequestMatcher.withDefaults().matcher("/readyz")));
  ```
- **Remediation:** Add `matcher("/saml2/service-provider-metadata/**")`, `matcher("/actuator/info")` and `matcher(OpenApiController.PATH)` to `EXEMPT`, and update the README list.
- **Effort:** S. **Regression risk:** Low.
- **Test:** With the banner enabled and SAML configured, an anonymous GET of the metadata URL returns 200 with XML, and an anonymous GET of `/api/v1/openapi.yaml` returns 200.

#### SEC-8: The repeated-failure counter is not reset on a successful sign-in because the keys differ, which raises false ALERTs
- **Category:** Bug
- **Severity:** Low | **Confidence:** High
- **Location:**
  - `audit/AuthenticationAudit.java:76-77, 151, 167, 192-209`
  - `security/DirectoryPrincipalResolver.java:159`
- **Problem:**
  - Failures are counted under the name as typed. The default `user-search-filter` is `(uid={0})`, so that is the uid.
  - On success, line 77 removes `authentication.getName()`, which is the principal's username: the email when the entry has one, otherwise the uid.
  - For anyone with an email, a successful sign-in never clears their failure history. A later single typo within the 15-minute window can cross `REPEATED_FAILURES = 5` and be recorded at ALERT severity.
- **Root cause:** Different identifiers are used as the key on the failure path and on the success path.
- **Reproduce / conditions:** User `jdoe` with email `jdoe@x`:
  1. Fail 4 times.
  2. Sign in successfully.
  3. Sign out and mistype once, all within 15 minutes.

  The fifth failure is recorded with `severity=ALERT` and `recentFailures=5`.
- **Execution path:**
  - `succeeded()` calls `failures.remove("jdoe@x")`
  - `failed()` calls `recentFailures("jdoe")`, which appends to the existing deque
- **Impact:** False-positive brute-force alerts in the audit trail and SIEM. No security weakness.
- **Evidence:**
  ```
  77	            failures.remove(authentication.getName().toLowerCase(Locale.ROOT));
  ...
  151	        String attempted = attempt == null ? null : attempt.getName();
  ...
  167	        int recent = recentFailures(attempted);
  DirectoryPrincipalResolver.java
  159	        String username = user.getEmail() != null ? user.getEmail() : user.getUid();
  ```
- **Remediation:** On success, clear every name the person could have typed.
  ```java
  Stream.of(authentication.getName(), typedUsername(), uidOf(authentication))
        .filter(Objects::nonNull).map(n -> n.toLowerCase(Locale.ROOT)).forEach(failures::remove);
  // typedUsername(): RequestContextHolder current request's "username" parameter (form login)
  ```
- **Effort:** S. **Regression risk:** Low.
- **Test:** Unit test on `AuthenticationAudit`: 4 failures as "jdoe", then a success event whose principal username is "jdoe@x", then 1 failure as "jdoe". Assert the record is not ALERT.

#### SEC-9: The concurrent-session limit (max-per-user) can be exceeded through races, and in-memory bookkeeping costs O(users) per session event
- **Category:** Concurrency / Performance
- **Severity:** Low | **Confidence:** Potential
- **Location:** `security/SessionPolicy.java:352-364, 378-415, 475-486`
- **Problem:** There are three issues.
  - **In-memory store.** `signedIn` calls `byUser.computeIfAbsent(user, ...)` and only afterwards synchronizes on the returned list. Meanwhile `forget()` may run `byUser.entrySet().removeIf(empty)` on another thread and remove that still-empty list from the map. The session is then added to an orphaned list and is never counted, so the limit is bypassed for that session.
  - **JDBC store.** The current session is not written until the request ends (line 396). Simultaneous sign-ins on two replicas, or two tabs, each see N-1 others and neither pushes the other out.
  - **Cost.** `forget()` walks every user's list on every session destroy or id change.
- **Root cause:** Check-then-act across a ConcurrentHashMap and a separately locked list, and limit enforcement that is not atomic across replicas.
- **Reproduce / conditions:** `ENS_SESSION_MAX_PER_USER > 0`. Concurrent sign-in of one user at the same moment as another session of theirs being destroyed (in-memory), or near-simultaneous sign-ins on two replicas (JDBC). This depends on timing and I did not reproduce it.
- **Execution path:** `SessionPolicyFilter`, then `SessionPolicy.check`, then `signedIn` or `signedInStored`. In parallel, the session-destroyed listener calls `forget`.
- **Impact:** The ENS concurrent-session limit is occasionally not enforced. CPU cost grows with user count on busy single-replica installs.
- **Evidence:**
  ```
  353	        List<Held> held = byUser.computeIfAbsent(user, key -> new ArrayList<>());
  354	        List<Held> ended = new ArrayList<>();
  355	        synchronized (held) {
  356	            held.add(new Held(session.getId(), now));
  ...
  481	        byUser.entrySet().removeIf(entry -> {
  482	            synchronized (entry.getValue()) {
  483	                return entry.getValue().isEmpty();
  ...
  396	        // This session is not written until the request ends, so it is not among these.
  ```
- **Remediation:**
  - Do the add-and-trim atomically with `byUser.compute(user, (k, list) -> { ...add, trim...; return list; })`, and remove with `byUser.computeIfPresent(user, (k, l) -> l.isEmpty() ? null : l)`.
  - Keep a `sessionId -> user` index so `forget` is O(1).
  - For JDBC, re-check after the session is saved (for example, a post-commit recount that pushes out the oldest), or accept the gap and document it.
- **Effort:** M. **Regression risk:** Low.
- **Test:** A concurrent stress test that interleaves `signedIn` and `forget` for one user with max=1, asserting the held count never exceeds 1. An integration test with two `SessionPolicy` instances sharing one JDBC repository.

#### Informational (below the bar for a full write-up; listed with location and excerpt)
- **LogSafe misses C1 control characters.** `LogSafe.java:26`: `replaceAll("\\R", " ")...replaceAll("\\p{Cntrl}", "?")`. `\p{Cntrl}` is ASCII-only, so C1 controls (U+0080 to U+009F, except NEL, which `\R` covers) pass through to logs, for example CSI U+009B. Fix: use `[\\p{Cntrl}\\x{80}-\\x{9F}]`.
- **Stale admin-identifiers comment.** `application.yml:429`: "Who administers, by an address the directory publishes for them, their uid, or the DN". The code ignores addresses (`DirectoryPrincipalResolver.java:212-215`) and warns about them at startup (`AdminIdentifierCheck.java:43-49`). The comment should be corrected.
- **SAML metadata and OIDC issuer may be fetched over plain http** (SsoSignIn, RefreshingRegistration). Nothing rejects an `http:` metadata URL. Signing keys from metadata could be swapped by an on-path attacker. Consider requiring https outside the dev profile.
- **No per-responder circuit breaker for OCSP/CRL** (`revocation/SignInRevocation`). The timeouts (5s connect, 10s read, 20s total) and the UNKNOWN cache (30s, backing off to 2m) bound it. Still, with a blackholed responder, each distinct certificate's first sign-in waits up to about 20s on a request thread. It does not hold a DB connection: the check is outside the transaction.
- **Matcher built on every request.** `api/ApiSecurityConfig.java:58-63`: `TOKEN_REQUESTS` builds a `PathPatternRequestMatcher` per request. Minor allocation cost.
- **Unauthenticated SAML starts write a DB row each.** `/saml2/authenticate/**` writes one relay-state row per request (JdbcSaml2AuthenticationRequests). The rows are bounded by the 10-minute window and swept, but there is no rate limit.

### Checked and found sound
- **Chain ordering.**
  - Audit API at HIGHEST_PRECEDENCE on `/api/audit/**` (bearer only).
  - Token API at +10, on `/api/v1/**` with a Bearer header; stateless, no CSRF, `denyAll` for unlisted endpoints.
  - Static assets at +20 (`StaticAssetsConfig`, GET/HEAD only, raw-URI matching fails closed).
  - Main chain otherwise.
  - The demo chain replaces the main chain only when `DemoMode.On`.

  I found no path that falls into a less-protected chain. A request without a Bearer header never reaches the stateless chain.
- **CSRF** is on by default in the main chain (`SecurityConfig` has no `csrf()` override). Only SAML ACS and SLO are exempt, by design, and the SLO filters sit before `CsrfFilter` (SsoSignIn).
- **Custom filter placement** (`SecurityConfig.java:109-118`):
  - Consent before Logout.
  - Header certificate before X509.
  - SessionPolicy before ExceptionTranslation.
  - ReadOnlyRoleFilter after ExceptionTranslation.

  `ReadOnlyRoleFilter.java:38`: SAFE includes TRACE, which Tomcat rejects (allowTrace=false), and the POST read-allow-list is narrow.
- **Header-mode certificate trust** (`ForwardedCertificates.java:131-150, 219-231, 301`):
  - trusted proxy checked against the container's real remote address (line 198);
  - secret compared as constant-time SHA-256 digests;
  - full PKIX path build to `TrustedCas` anchors, with the clientAuth EKU required;
  - cache keyed to the CA list identity.

  `X509Startup` refuses header mode without a 32+ character secret, or with `native` forward headers.
- **Revocation fail-open/closed** follows the configuration (`EnsX509Properties.java:170-177`). An invalid value fails startup. `ClientCertificateChecks` refuses REVOKED, and refuses UNKNOWN unless fail-open. The issuer allow-list uses `X500Principal.equals` together with signature verification.
- **Certificate identity and mapping.**
  - `CertificateIdentity` uses the RFC 2253 keyword map and `LdapEncoder.filterEncode` for filter templates (no LDAP injection), with bounded TLV parsing.
  - Multi-valued RDNs do not widen a match (checked by experiment).
  - `CertificateMapping` accepts exactly one result (`countLimit` 2).
  - An ambiguous fingerprint match is refused (`X509DirectoryUserDetailsService.java:169-174`).
- **LDAP password path.** Spring's `BindAuthenticator` and `FilterBasedLdapUserSearch` escape `{0}` and reject an empty password, so there is no anonymous-bind bypass. Only one `AuthenticationProvider` is registered (`DirectoryAuthenticationConfig.java:33`).
- **Admin and auditor identification** matches the normalised DN or uid only; email addresses are ignored and warned about at startup (`DirectoryPrincipalResolver.java:212-215`, `AdminIdentifierCheck.java:43-49`).
- **OIDC.**
  - PKCE is required (`SsoSignIn.java:307`).
  - `OidcIdTokenValidator` and `JwtTimestampValidator` are used with the configured clock skew (lines 248-250), with a single allowed JWS algorithm.
  - The redirect URI is pinned to the public URL, and nothing keeps authorized clients.
  - Group overage is refused (lines 119-120, 357-368).
  - RP-initiated logout pins the post-logout URI (lines 390-391).
- **SAML.**
  - InResponseTo is required, so unsolicited responses are refused (`SsoSignIn.java:539-545`).
  - Default signature, issuer and destination validation applies.
  - Logout validation uses the assertion's NameID (checked in the bytecode).
  - Relay state is bound to the browser by an HttpOnly/Secure cookie and is single-use (JdbcSaml2AuthenticationRequests), with a strict deserialization filter.
  - SSO identity resolution matches uid or DN only and resolves ambiguous matches to nobody, so it cannot be used to take over an account by email.
- **Session fixation.** Form login, OIDC and SAML change the session id (Spring default, plus `SessionPolicy.java:333-335`). X.509 is not stored in the session, which is documented.
- **Session cookie.** HttpOnly, SameSite=Lax, and Secure when configured or the request is secure (`SessionStoreConfig.java:103-112`).
- **Deserialization allow-list.** Gadget packages are denied, it ends with `!*`, and size and depth are capped (`SessionAttributeSerialization.java:28-61`). The SAML logout request types are covered by `org.springframework.security.**`.
- **SessionSweeper.** Uses bulk and batched deletes under ShedLock, with index support from V23 (session_id, expiry_time, principal_name).
- **Security headers** (`SecurityHeaders.java:25-47`):
  - CSP has no unsafe-eval and no script unsafe-inline (style unsafe-inline is documented), with `frame-ancestors 'none'` and `object-src 'none'`;
  - HSTS for 1 year with includeSubDomains;
  - X-Frame-Options DENY, nosniff, Referrer-Policy and Permissions-Policy.
- **Other.**
  - `SignInSuccessHandler` redirects only to an in-app saved path, after `mayRead` (no open redirect).
  - `SecurityOffGuard` refuses to start with security disabled outside the dev profile.
  - `RecentlySeen` is a small synchronized LRU with short critical sections and no contention concern.
  - Consent posts are limited to 10 per minute per address.
  - `ForwardedHeadersConfig` (outside the slice) follows X-Forwarded-For only through trusted hops.
  - `DirectoryStanding` has single-flight, caches only ACTIVE answers, and fails closed.
  - `SsoHttp` timeouts are 5s connect and 10s read.

### Test coverage gaps
- Certificate or SSO sign-in for an entry that is gone, disabled or locked in the directory but still cached (SEC-1).
- LDAP calls happening outside a DB transaction, and single-flight behaviour of `DirectoryGroups` when LDAP hangs (SEC-2). `CertificateSignInTransactionTest` asserts only on revocation.
- A flash-map round trip using the real `SessionFlashMapManager` type (SEC-3). The current test uses `ArrayList`.
- HEAD requests against GET-only authorization rules (SEC-4). No test in the suite issues HEAD.
- The saved request not carrying the proxy secret in header mode (SEC-5).
- An emailAddress-only subject in the identifier fallback (SEC-6).
- Consent banner combined with SAML metadata, OpenAPI and `/actuator/info` (SEC-7). No SSO test enables the banner.
- Resetting the failure counter and the ALERT threshold in `AuthenticationAudit` (SEC-8). No tests reference `recentFailures`.
- Concurrent max-per-user enforcement, both in memory and across JDBC replicas (SEC-9).

### Not reviewed / needs runtime validation
- How LDAP actually hangs under a stalled directory, and how far Hikari is exhausted under real load (SEC-2). The JNDI read timeout behaviour is inferred from config.
- OCSP/CRL latency under load with a slow or blackholed responder.
- The exact lazy-deserialization timing in Spring Session JDBC for flash maps. The rejection is confirmed by experiment; the user-visible loss is inferred from the code path.
- Whether production directories run the changelog connector or prune, which would shorten the SEC-1 window, and how quickly CAs revoke certificates of departed users.
- Whether the ingress strips client-supplied `X-ENS-Proxy-Secret` and certificate headers before adding its own. The app-side checks are sound either way.
- Behaviour of the management port's separate context with respect to ConsentFilter and `/actuator/info`.
- Demo chain behaviour beyond ordering, which was out of scope.
