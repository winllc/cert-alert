## Slice OUT: outbound network integrations (webhooks, revocation CRL/OCSP, TLS endpoint probes, post-quantum TLS probe)

This was a read-only audit. I changed no file in the repository and did not run Gradle or any network request. I built throwaway reproduction harnesses only under <scratch>/OUT/ (der/Huge.java, der/Nest.java, der/Depth.java, der/Crlf.java, crl/Crl.java, crl/Crl2.java), using a copy of revocation/Der.java and the JDK CertificateFactory.

The most serious finding is OUT-1 (Critical, Confirmed). A certificate of about 290 bytes that anyone can publish in the directory makes the shipped JVM exit with OutOfMemoryError during the next directory sweep.

### Files reviewed
All paths below are under src/main/java/com/winllc/certalert/.

- **webhook/:** WebhookAddressGuard, WebhookPrivateNetworks, WebhookTransport, WebhookOutbox, WebhookDelivery, WebhookDeliveryRepository, WebhookEndpoint, WebhookEndpointRepository, WebhookSecrets, WebhookSecretEncryption, WebhookPublisher, Webhooks, WebhookNotifications, WebhookAdminController, WebhookEvent, WebhookProperties
- **net/:** AddressRange
- **revocation/:** FetchPolicy, FetchPolicyConfig, RevocationFetcher, CrlStore, CrlDirectory, RevocationChecker, OcspCheck, ResponderHealth, Der, RevocationEndpoints, SignInRevocation, IssuerCertificates
- **service/:** TlsEndpointProbe, ServerProbeService, SocketDeadline, EndpointAddress, EndpointProbeException, ProbeUnavailableException, RevocationService, RevocationPageProcessor
- **pqc/tls/:** PqTlsProbe, ServerReply, ClientHello, KeyShares
- **pqc/:** PqcEndpointTestService, PqcEndpointEvaluator, PqcEndpointTest
- **config/ and web/:** ProbeProperties, RevocationProperties, ServerProbeController, RevocationController
- **Callers, cross-checked:** CertificateParser, DirectoryPersistenceService.parseAll, DirectorySyncService, ChangelogConnector, security/ClientCertificateChecks, security/CertificateIdentity (Tlv), SecurityConfig, ApiEndpoints, LogSafe, PqcReportService.checks, CachedCertificate.describeRevocationEndpoints, alert/CertificateAlert.summary, web/GlobalExceptionHandler
- **Resources:** db/migration V26 and V40, application.yml (revocation, probe, pqc endpoint-test and webhooks blocks), Dockerfile:180-182, deploy/helm/cert-alert/values.yaml:101 and :637
- **README sections:** Webhooks and Verifying a delivery (around 3414-3545), What the server is actually serving (1976-2028), Revocation (2029-2185), Testing a TLS endpoint (3161-3210), upgrade notes (4251-4366)
- **Tests:** revocation/*Test, webhook/*Test, service/ServerProbeServiceTest, service/EndpointAddressTest

### Findings

#### OUT-1: Der.parse integer overflow and unbounded recursion; a published certificate makes the JVM exit
- **Category:** Security / Availability (DoS)
- **Severity / Confidence:** Critical | Confirmed (reproduced)
- **Location:**
  - revocation/Der.java:66-80 (length overflow), Der.java:48 and :116 (unbounded recursion)
  - Reached through revocation/RevocationEndpoints.java:47-48 and :67-68
  - Called from service/CertificateParser.java:82-84
- **Problem:** Lengths of up to 4 octets are accepted. The bounds check `at + length > der.length` is done in `int` arithmetic, so a length near 2^31 overflows to a negative number and passes. The code then allocates `new byte[length]` (about 2 GB). Separately, `children()` and `collectContext` recurse once per nesting level with no depth limit, copying each level's bytes as they go.
  ```java
  int octets = first & 0x7F;
  if (octets == 0 || octets > 4 || at + octets > der.length) { return values; }   // :68
  ... length = (length << 8) | (der[at++] & 0xFF);
  if (length < 0 || at + length > der.length) { return values; }                 // :76  int overflow
  byte[] value = new byte[length];                                               // :79
  ```
  ```java
  List<Tlv> children() { return isConstructed() ? parse(value) : List.of(); }    // :48
  found.addAll(collectContext(value.children(), number));                        // :116
  ```
- **Root cause:**
  - There is no overflow-safe comparison (`length > der.length - at`).
  - 4-octet lengths are allowed.
  - There is no depth limit.
  - The callers catch only `CertificateParseException` or `RuntimeException`, so `OutOfMemoryError` and `StackOverflowError` escape. DirectoryPersistenceService.java:526 catches only `CertificateParseException`; DirectorySyncService.java:85, :161 and :171 and ChangelogConnector :193 and :262 catch only `RuntimeException`. There is no `catch (Throwable|Error)` anywhere in src/main.
- **Reproduce / conditions:**
  - Publish a certificate whose non-critical CRL Distribution Points (2.5.29.31) or Authority Key Identifier (2.5.29.35) extension value is `30 84 7F FF FF FF`.
  - The certificate can be self-signed. It needs no CA. A malformed non-critical extension is kept by the JDK as an UnparseableExtension, so `getExtensionValue` returns the raw bytes.
  - Harness der/Huge.java built a 290-byte certificate. CertificateFactory accepts it and `getExtensionValue` returns `040630847fffffff`.
  - Run with `-Xmx1g -XX:+ExitOnOutOfMemoryError` (the shipped flags), it printed "Terminating due to java.lang.OutOfMemoryError: Requested array size exceeds VM limit" and exited with code 3.
  - Without the flag and with a length of 0x7FFFFFFA, it threw OutOfMemoryError at Der.parse (Der.java:79).
  - Recursion variant (der/Nest.java, der/Depth.java): N nested SEQUENCEs inside the CDP extension.
    - Depth 100 and 2000 parse fine.
    - Depth 5000 (about 25 KB) and 20000 (about 100 KB) throw StackOverflowError.
    - With -Xss1m after JIT warm-up, 6000 levels (about 24 KB) and 12000 levels (about 48 KB) still overflow.
  - Who can publish such a certificate: anyone who can write a userCertificate or server certificate attribute that the sweep reads.
    - In Active Directory, userCertificate is in the Personal-Information property set, which SELF can write by default. Verify this for the deployment's directory.
    - Server entries managed by their owners also count.
- **Execution path:**
  1. Scheduled sweep or changelog apply (DirectorySyncService / ChangelogConnector.applyAndAdvance, 256-275).
  2. DirectoryPersistenceService.parseAll (520-531).
  3. CertificateParser.parse (82-84).
  4. RevocationEndpoints.of / authorityKeyId, then Der.unwrapExtension and Der.collectContext.
  5. Der.parse:79 allocates, or :48/:116 recurse.
- **Impact:**
  - With the Dockerfile:182 and helm values.yaml:637 `-XX:+ExitOnOutOfMemoryError`, the JVM exits. The changelog cursor advances only after the change is applied, and full sweeps re-read the entry, so after each restart the same certificate is parsed again. This likely becomes a crash loop; runtime confirmation is needed.
  - StackOverflowError (not covered by ExitOnOutOfMemoryError) aborts every sweep or changelog apply at that entry. Every later entry then stops being refreshed, so expiry and revocation monitoring is silently blinded.
  - The same parser also runs on sign-in client certificates (SignInRevocation.java:214, :235) and configured issuers (IssuerCertificates.java:56). Those need a CA-issued certificate or administrator configuration, so exposure there is lower.
- **Evidence:** The excerpts above, plus the reviewer harnesses and outputs listed in the opening paragraph (kept outside the repository).
- **Remediation (S):**
  ```java
  if (octets == 0 || octets > 3 || octets > der.length - at) return values;    // a cert never needs > 16 MB
  ...
  if (length < 0 || length > der.length - at) return values;                   // overflow-safe
  // depth limit: collectContext(values, number, depth) { if (depth > 16) return List.of(); ... depth + 1 }
  ```
  Also parse with offsets rather than copying each level. In CertificateParser, wrap the RevocationEndpoints calls in `try { ... } catch (RuntimeException e) { /* no endpoints */ }`, and have parseAll catch `RuntimeException`.
- **Regression risk:** Low. Real CDP, AIA and AKI extensions are a few hundred bytes deep, with nesting of about 6.
- **Test:** In RevocationEndpointsTest, a certificate with CDP `30 84 7F FF FF FF`, one with AKI `30 84 7F FF FF FF`, and one with 20,000-deep nesting. All should give empty endpoints and no Error.

#### OUT-2: CRL cache is bounded by DER bytes, but parsed CRLs take about 12-15x that on the heap; in-flight downloads are not counted
- **Category:** Availability / Resource limits
- **Severity / Confidence:** High | High (heap ratio measured; real OOM needs runtime validation)
- **Location:**
  - revocation/CrlStore.java:186-212 (`evictBeyondLimit`, `long total = heldBytes();` at :188) and :255-265 (download)
  - revocation/RevocationFetcher.java:288-345 (Limited body: ByteArrayOutputStream, then `toByteArray()`)
  - application.yml:530 (`workers: 8`), :535 (`crl-cache-max-bytes: 67108864`), :537 (`max-crl-bytes: 16777216`)
- **Problem:**
  - The cache limit counts `bytes.length` of the DER. application.yml:533-534 admits that "a parsed list is several times that on the heap". Measured, it is 12-15x:
    - 750,000 minimal entries (16,467,263 bytes): about 220 MB retained, 14.1x; parse 779 ms (crl/Crl.java)
    - 330,000 realistic entries (128-bit serial plus reason code, 16,334,227 bytes): about 190 MB, 12.3x (crl/Crl2.java)
    - 200,000 entries (4.37 MB): about 62 MB, 15x
  - The default 64 MiB cap therefore holds about 0.8-0.9 GB. The default container (1536Mi at 75%) gives a heap of about 1.15 GB.
  - Downloads in progress "weigh nothing" (comment above :186). Each one holds the BAOS (whose doubling buffer can reach about 2x), the copy from `toByteArray()`, and about 200 MB of parse. Distinct URLs can download concurrently across the 8 workers.
  - The CRL is cached (`mine.complete(fetched)` :259, `evictBeyondLimit` :264) before `verify` (:265). Lists from unknown or forged issuers are therefore held as well.
- **Root cause:** The heap cost is assumed to be a small multiple of the DER size. Neither parsed size nor concurrent in-flight bytes are bounded.
- **Reproduce / conditions:**
  - An attacker publishes certificates whose CDPs point at their own server, serving near-16 MiB CRLs (allowed-hosts is empty by default, i.e. anywhere).
  - An organisation with several large real CRLs (for example, federal bridge or DoD-scale lists) can also approach this without any attacker.
- **Execution path:** RevocationPageProcessor runs workers, then RevocationChecker, then `CrlStore.fetch`, `download`, and `generateCRL`, and the result is held.
- **Impact:** OOM leads to JVM exit (ExitOnOutOfMemoryError), repeated on each revocation run.
- **Evidence:** CrlStore :188, :259, :264-265 as quoted; config defaults at application.yml:530-537; measurements above.
- **Remediation (M):**
  - Weight cache entries by estimated heap: `entries * ~250 + bytes`, or measure once per parse.
  - Or keep only a compact `Set<BigInteger>` / sorted `long[]` of serials plus validity, not the X509CRL.
  - Add `Semaphore inFlightBytes` (for example 2 x max-crl-bytes) around downloads.
  - Derive the default cap from `Runtime.maxMemory()` (for example 15%).
  - Evict or refuse to cache before verification when the issuer is unknown.
- **Regression risk:** Medium (cache hit rate).
- **Test:** CrlStoreTest with a 300k-entry CRL, asserting that the held estimate respects the heap budget. Two concurrent large downloads, asserting the second waits.

#### OUT-3: A changed or missing webhook secret key locks administrators out of all webhook management; the README remedy cannot work
- **Category:** Correctness / Availability (admin)
- **Severity / Confidence:** Medium | High
- **Location:**
  - webhook/WebhookSecrets.java:129-146 (`open` throws IllegalStateException at :134 and :143)
  - webhook/Webhooks.java:79, :104-112, :116-122, :132-134
  - webhook/WebhookAdminController.java:93, :112, :120, :129
  - README:3511
- **Problem:**
  - `list()` calls `webhooks.url(endpoint)`, which is `secrets.revealUrl`, for every row (:93). One undecryptable row makes GET /webhooks fail for everyone. GlobalExceptionHandler has no mapping for IllegalStateException, so it falls to the generic `Exception` handler.
  - `update` decrypts the old URL unconditionally first (`String before = secrets.revealUrl(endpoint);` :79), so the URL cannot be re-saved.
  - `delete` calls `revealUrl` after `endpoints.delete(endpoint)` for the audit detail (:118-122), so the transaction rolls back.
  - `rotateSecret` commits the new secret, then the controller's `webhooks.url(...)` (:129) throws. The new secret is never shown, but the old one is already overwritten.
  - README:3511 says: "Changing the key makes the stored secrets unreadable: press "New secret" and save the URL again on each webhook afterwards". Neither step can succeed.
- **Root cause:** The admin paths treat decryption failure as fatal. The outbox path deliberately tolerates it (WebhookOutbox.java:117-122 warns and leaves deliveries; :310 and :334 record a failure).
- **Reproduce:** Create a webhook with `cert-alert.webhooks.secret-key` set, then change or remove the key and restart. Open the Webhooks page: it errors. Try PUT, DELETE and POST /secret: all fail.
- **Impact:** Webhooks cannot be fixed or removed without restoring the old key or editing the database directly. The rotation response also loses the new secret.
- **Evidence:** The quoted lines above.
- **Remediation (S):**
  - Add a `tryRevealUrl` returning `Optional`. Show "(undecryptable; re-enter URL)" in list.
  - In `update`, require a new URL when the old one cannot be opened.
  - In `delete`, compute the redacted URL before deleting, in a try/catch.
  - In `rotate`, return the row without the URL on failure.
- **Regression risk:** Low.
- **Test:** In WebhookAdminTest, store with key A, reopen with key B (and with no key), then list, update with a new URL, rotate and delete. All should succeed.

#### OUT-4: Server endpoint probe has no concurrency, rate or cooldown limit (unlike the PQC test)
- **Category:** Availability / Abuse
- **Severity / Confidence:** Medium | High
- **Location:**
  - web/ServerProbeController.java:44-55
  - service/ServerProbeService.java:120-160
  - service/TlsEndpointProbe.java:88 (limit = connect + read)
  - Contrast with pqc/PqcEndpointTestService.java:116 (`new Semaphore(...)`), :143-146 (`tryAcquire`) and :157-169 (cooldown)
- **Problem:** Any point of contact of any server (`accessPolicy.mayManageContacts`), or an ADMIN-scoped API token, can call POST /servers/{id}/probe without limit.
  - Each call blocks a Tomcat request thread for DNS plus connect plus read (default about 10 s).
  - Each call writes an audit record.
  - The port is caller-chosen (1-65535), so one user can loop over ports, and many requests can be made in parallel.
- **Root cause:** The protections implemented for the PQC test (semaphore, per-server cooldown, cluster lock) were not applied to the older probe.
- **Reproduce / conditions:** A point of contact scripts parallel POSTs to an unresponsive host and port. Request threads saturate and the audit log floods. The pattern also gives a connect-result port scan of the directory-named host.
- **Impact:** UI and API unavailable; audit noise; internal port scanning of hosts that directory entries name.
- **Evidence:** ServerProbeService :120-160 has no `tryAcquire` or cooldown anywhere in the method.
- **Remediation (S):** Reuse the PQC pattern: `if (!slots.tryAcquire()) throw new ProbeUnavailableException("Busy", ...)`. Add a per-server or per-user cooldown map returning 429/503, and release in `finally`.
- **Regression risk:** Low.
- **Test:** ServerProbeServiceTest with N concurrent probes against a black-hole port; at most `max-concurrent` run.

#### OUT-5: Revocation fetches named by published certificates reach any internal host:port, and the result is shown back as an oracle (partly documented default)
- **Category:** Security (SSRF)
- **Severity / Confidence:** Medium | High
- **What is documented:** "allowed-hosts empty = anywhere" (README:2168-2183, application.yml:550) and FetchPolicyTest `privateAddressesAreOrdinaryDistributionPoints` are deliberate. This finding is about what that default exposes beyond the documentation.
- **Location:**
  - revocation/FetchPolicy.java:151-185 (no private-range rule unless restricted)
  - revocation/RevocationFetcher.java:182-184: `throw new IOException("HTTP " + response.statusCode() + " from " + uri);`
  - revocation/OcspCheck.java:85-87 (`"OCSP could not be asked: " + describe(e)`)
  - revocation/RevocationChecker.java:280-286 (stored as the outcome detail, shown in the certificate detail fragment)
  - revocation/IssuerCertificates.java:84-94 (issuer chosen by AKI alone, before the DN)
  - revocation/RevocationEndpoints.java:62-72 (every CDP URI kept)
- **Problem:**
  - Any directory publisher's certificate makes the server send GET requests to any RFC1918, ULA or CGNAT host and port (loopback only if named). It can list many CDP URIs; describeRevocationEndpoints truncates to 1000 chars, which is about 50 URLs per certificate.
  - By copying a configured CA's SKI into its AKI, the same certificate gets an OCSP POST sent to an arbitrary AIA URL, because `issuerOf` returns the configured issuer by key id without checking that the issuer DN matches.
  - The per-URL HTTP status, refusal or connection error is persisted in the revocation detail that the certificate's viewers see. That makes it a port and service scanner of the internal network.
  - Separately, the README documents the DNS re-resolution gap for http:// fetches (README:2179-2183).
- **Root cause:** Destinations come from untrusted certificate content and are allowed by default. Network error text is stored verbatim.
- **Impact:** Internal network reconnaissance and blind GET/POST to internal services from the server's network position.
- **Remediation (M):**
  - Add a `block-private-networks` option equivalent to the webhook one, at least for URLs from certificates whose issuer is not configured.
  - Store generic detail ("CRL distribution point did not answer") and log the specifics instead.
  - Cap CDP URLs per certificate (for example 5).
  - In `issuerOf`, require `keyId` match AND `certificate.getIssuerDn()` equal to the subject of the found issuer.
- **Regression risk:** Medium (internal PKIs on private addresses need allowed-hosts).
- **Test:** FetchPolicyTest with private-blocking; RevocationCheckerTest asserting the detail omits the HTTP status and host; IssuerCertificates mismatch test.

#### OUT-6: Log injection via CDP URLs and directory host names
- **Category:** Security (log integrity)
- **Severity / Confidence:** Low | Confirmed (CR/LF survive parsing)
- **Location:**
  - revocation/CrlStore.java:271 and :273 (`log.warn/info("... from {}: {}", url, ...)`)
  - revocation/RevocationFetcher.java:275 (`"Not a usable URL: " + url`)
  - service/ServerProbeService.java:150 (`address`, `e.getMessage()` containing the host)
  - pqc/PqcEndpointTestService.java:199
- **Problem:** `RevocationEndpoints.text` (:118-119) only `trim()`s, and `fetchable` (:110-114) checks only the scheme prefix. Harness der/Crlf.java: a CDP URI `"http://x/a\r\n2026-12-12T05:30:00.000Z  WARN ... forged line"` survives CertificateFactory and Der extraction with the CRLF intact. CachedCertificate splits stored URLs on spaces, so a forged line must use tabs, which is easy.
- **Root cause:** These sites do not use the project's LogSafe.oneLine convention.
- **Impact:** Forged log lines or SIEM events.
- **Remediation (S):** Reject any control character in `fetchable()` (`url.chars().anyMatch(c -> c < 0x21 || c == 0x7f)`), and wrap these log arguments in `LogSafe.oneLine(...)`.
- **Test:** RevocationEndpointsTest asserting that a URI with `\r\n` is dropped.

#### OUT-7: Slack and Teams payloads embed directory-controlled text without escaping
- **Category:** Security (content injection in chat)
- **Severity / Confidence:** Low | High
- **Location:** webhook/WebhookPublisher.java:167 (`case SLACK -> body.put("text", summary);`) and :169-171 (Teams TextBlock `text`), fed by alert/CertificateAlert.java:68-76 (`ownerName` from the directory) and WebhookNotifications.java:60 and :103-106.
- **Problem:** Slack mrkdwn interprets `<url|label>`, `<!channel>` and `<!here>`. Teams TextBlock renders markdown links. A user or server name in the directory can carry these into the alert text.
- **Impact:** Disguised links or @channel pings in the operations channel, sent from a trusted bot.
- **Remediation (S):** For Slack, replace `&`, `<` and `>` with `&amp;`, `&lt;` and `&gt;` (Slack's documented escaping). For Teams, escape markdown `[ ] ( ) * _`. The generic JSON format stays raw.
- **Test:** WebhookDeliveryTest with ownerName `<!channel> <https://evil|ok>` checks the rendered Slack and Teams text.

#### OUT-8: The three outbound address guards are inconsistent
- **Category:** Security (SSRF hardening)
- **Severity / Confidence:** Low | Potential
- **Location:**
  - config/ProbeProperties.java:38-40 and application.yml:563 and :589 (probe and PQC refused-networks)
  - service/ServerProbeService.java:163-180
  - revocation/FetchPolicy.java:59-66 and :217-237
  - versus webhook/WebhookAddressGuard.java:143-245
- **Problem:**
  - The probe and PQC lists lack the metadata addresses that FetchPolicy refuses (168.63.129.16, 100.100.100.200, fd00:ec2::254).
  - They have no NAT64 or transition-prefix decoding, so `64:ff9b::7f00:1` reaches loopback through a NAT64 gateway.
  - FetchPolicy decodes NAT64 but not IPv4-compatible (::a.b.c.d), 6to4 (2002::/16), Teredo or SIIT, all of which the webhook guard handles. (IPv4-mapped addresses become Inet4Address in the JDK and are fine.)
- **Impact:** Each matters only on networks with those gateways or providers, or when a metadata IP is not link-local. The probe can reach Azure WireServer (168.63.129.16) with TLS on a caller-chosen port.
- **Remediation (M):** Extract one shared `OutboundAddressPolicy` from WebhookAddressGuard (embedded-IPv4 decoding plus a metadata list) and use it in all three places.
- **Test:** A parameterised test over all three guards with the same address table.

#### OUT-9: Probe reports a false NAME_MISMATCH for IPv6-literal endpoints
- **Category:** Correctness
- **Severity / Confidence:** Low | High
- **Location:** service/EndpointAddress.java:38 (`url.map(URI::getHost)`, which returns `[2001:db8::1]` with brackets) and service/ServerProbeService.java:278-305 and :317-335.
- **Problem:** The host keeps its brackets and is compared as a string. The JDK reports an iPAddress SAN (type 7) in its own uncompressed form (`2001:db8:0:0:0:0:0:1`), so the comparison never matches.
- **Remediation (S):** Strip the brackets. For literals, compare `InetAddress.getByName(host).equals(InetAddress.getByName(san))` only for type 7, and never match a type-2 name against an IP.
- **Test:** ServerProbeServiceTest `hostMatches("[2001:db8::1]", cert with IP SAN 2001:db8::1)` should be true.

#### OUT-10: PQC test checks are truncated to 4000 characters of serialised JSON, after which every check silently disappears
- **Category:** Correctness
- **Severity / Confidence:** Low | High
- **Location:**
  - pqc/PqcEndpointTest.java:170 (`this.checks = truncate(checks, 4000);`) and :173-178
  - pqc/PqcEndpointTestService.java:242 (`json.writeValueAsString(verdict.checks())`)
  - pqc/PqcReportService.java:651-660 (`catch (RuntimeException e) { return List.of(); }`)
  - V40 migration (`checks VARCHAR(4000)`)
- **Problem:** Truncation appends `...` inside the JSON, which makes it invalid, and the reader then returns an empty list. The text is server-controlled: PqcEndpointEvaluator.java:180 embeds the issuer subject DN. A long DN, or many checks, drops all results for that test.
- **Impact:** The report shows a test with no checks (misleading compliance view), with no error logged.
- **Remediation (S):** Store checks as TEXT, or truncate individual fields (subject or reason) before serialising. Log on parse failure.
- **Test:** An evaluator with a 5000-character issuer DN; the report round-trips its checks.

### Checked and found sound
- **Webhook SSRF guard** (WebhookAddressGuard.java:143-245):
  - Resolves and checks every address.
  - Connects to the checked address, with SNI and hostname verification on the original name.
  - Follows no redirects.
  - Decodes IPv4-mapped, NAT64, 6to4, Teredo and IPv4-compatible addresses.
  - Refuses link-local and metadata addresses, and private ranges per `block-private-networks`.
  - Decimal or octal host forms do not matter because resolved addresses are checked.
- **Webhook proxy:** CONNECT goes to the checked literal, not the name (WebhookTransport.java:223-267). The JVM proxy settings are ignored.
- **Webhook transport limits:** Response bounded to 16 KB; the watchdog enforces the whole-delivery timeout (WebhookTransport.java:125-163, :313-354). Header CR/LF are cleaned (:357-359).
- **HMAC:** `t=<ts>,v1=<hex>` over `<ts>.<body>`, verified in constant time with a tolerance window (WebhookSecrets.java:177-201).
- **AES-GCM:** A fresh random 12-byte IV per encryption with a 128-bit tag (WebhookSecrets.java:105-114).
- **Outbox** (WebhookOutbox.java):
  - DB claim and lease plus a ShedLock-style lock with lapsed-lease release (:113-116).
  - Per-run and per-endpoint budgets.
  - An unanswered endpoint postpones its siblings (:340+), with capped backoff.
  - Missing key handled without burning attempts (:117-122).
  - Deliveries cascade with their endpoint (V26 FK ON DELETE CASCADE).
- **RevocationFetcher:**
  - Policy check on every hop; http/https only; at most 3 redirects; OCSP POST follows none.
  - Streaming size cap (Limited, :288-345).
  - Overall deadline with cancel.
  - LDAP reads use a pinned NameResolver, a maximum message size and no referrals.
- **OCSP:** Validated by JDK PKIXRevocationChecker (signature, delegated responder EKU, CertID, thisUpdate/nextUpdate with skew). Every failure maps to UNKNOWN, never GOOD (OcspCheck.java:85-87 and judge). Having no nonce is the standard behaviour for cached or stapled-style answers.
- **CRL:** Verified against the issuer when known; past-nextUpdate gives UNKNOWN; unverified CRLs only with `allow-unverified-crl` plus an issuer-name match. Sign-in requires a verified CRL (SignInRevocation.java:222-240).
- **Revocation infrastructure:**
  - CrlStore single-flight per URL with bounded patience.
  - ResponderHealth circuit breaker (RevocationChecker.java:264-268).
  - RevocationPageProcessor holds no transaction during network I/O; workers are shut down in @PreDestroy.
  - SignInRevocation answer map bounded at 50K.
  - The revocation check endpoint is admin-only (SecurityConfig:194-200).
- **TLS probe:** The trust-all SSLContext is confined to TlsEndpointProbe; `SSLContext.setDefault` and `HttpsURLConnection.setDefault*` appear nowhere in src/main. Probe sockets are bounded by SocketDeadline. The probe host always comes from the directory, never the request (EndpointAddress.java:11-18).
- **PQC TLS parsing** (ServerReply / PqTlsProbe):
  - Record length at most 18432; total read at most 64 KB.
  - The Reader checks remaining bytes before every length-prefixed read, so there are no unbounded loops.
- **PQC test service:** Semaphore, per-server cooldown, cluster lock and overall time limit (PqcEndpointTestService.java:116, :143-169).
- **CertificateIdentity Tlv parser:** Limits length octets to 3, so it does not have OUT-1's flaw.

### Test coverage gaps
- **RevocationEndpointsTest:** 5 tests, all happy-path. Nothing on malformed lengths, deep nesting or control characters (OUT-1, OUT-6).
- **WebhookSecretsTest:** 4 tests, about lengths only. WebhookAdminTest has no case for a changed or missing key (OUT-3). The undecryptable case is tested only for the outbox (WebhookDeliveryTest:398-425).
- **CrlStoreTest:** 7 tests. LRU is tested by DER bytes only; nothing on heap weight or concurrent in-flight downloads (OUT-2).
- **ServerProbeServiceTest:** No concurrency, rate-limit or IPv6-literal tests (OUT-4, OUT-9).
- **WebhookDeliveryTest:** Renders Slack and Teams payloads (:305-346) but has no escaping case (OUT-7).
- **FetchPolicyTest:** 9 tests. No IPv6 transition cases. The probe and PQC refused-networks have no NAT64 case (OUT-8).
- **PQC:** No round-trip test of checks longer than 4000 characters (OUT-10).

### Not reviewed / needs runtime validation
- **Real OOM thresholds:** OUT-1 and OUT-2 depend on the live heap. Whether the changelog connector crash-loops on the OUT-1 certificate after a restart was inferred from code (cursor advanced after apply), not run.
- **JVM proxy settings:** RevocationFetcher's HttpClient uses the default ProxySelector. If the JVM `http(s).proxyHost` is set, revocation traffic goes through the proxy, which re-resolves names and bypasses the address check. Webhooks explicitly avoid this.
- **HTTP/2 upgrade:** For http:// OCSP POSTs, the HTTP/2 h2c Upgrade headers may upset legacy responders; not tested.
- **DNS lookups:** `InetAddress.getAllByName` in the probe and fetch paths is not bounded by socket deadlines; a slow resolver can hold request threads longer.
- **Minor growth:**
  - ResponderHealth keeps one entry per distinct failing responder URL with no bound; attacker-chosen URLs make this grow slowly.
  - The watchdog ScheduledThreadPoolExecutor does not use removeOnCancel; negligible.
- **Sign-in path:** Sign-in revocation parsing runs on client certificates (SignInRevocation.java:214, :235). If TLS is terminated at a proxy that forwards an unvalidated certificate header, OUT-1 would be reachable before authentication. That configuration belongs to another slice.
