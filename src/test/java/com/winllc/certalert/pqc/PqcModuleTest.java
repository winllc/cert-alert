package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.audit.AuditQuery;
import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.pqc.tls.KeyShares;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.service.DirectorySyncService;
import com.winllc.certalert.support.EmbeddedDirectory;
import com.winllc.certalert.support.TestCertificates;
import jakarta.persistence.EntityManager;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;

/**
 * The module end to end: a directory publishing an ML-DSA certificate and RSA ones is swept,
 * every certificate comes out classified, and the page, the API, the drill-down table, the
 * exports, the detail page's section and the policy all answer from that.
 */
@SpringBootTest
@ActiveProfiles("test")
class PqcModuleTest {

    private static EmbeddedDirectory directory;
    private static byte[] mlDsa;
    private static byte[] rsa;
    private static byte[] weak;

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private com.winllc.certalert.repository.DirectoryUserRepository users;

    @Autowired
    private CachedCertificateRepository certificates;

    @Autowired
    private PqcClassificationService classification;

    @Autowired
    private com.winllc.certalert.cluster.JobRuns jobRuns;

    @Autowired
    private PqcPolicyService policies;

    @Autowired
    private PqcSnapshotRepository snapshots;

    @Autowired
    private AuditStore audit;

    @Autowired
    private com.winllc.certalert.export.ExportSlots exportSlots;

    @Autowired
    private com.winllc.certalert.export.ExportProperties exportProperties;

    @Autowired
    private PqcEndpointTestService endpointTests;

    @Autowired
    private PqcEndpointTestRepository endpointResults;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private MockMvc mockMvc;

    @BeforeAll
    static void startDirectory() throws Exception {
        java.security.Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator mlDsaKeys = KeyPairGenerator.getInstance("ML-DSA-65", BouncyCastleProvider.PROVIDER_NAME);
        KeyPair mlDsaPair = mlDsaKeys.generateKeyPair();
        mlDsa = TestCertificates.der("pq01.example.gov", "ML-DSA-65", mlDsaPair);
        rsa = TestCertificates.der("rsa01.example.gov", "SHA256withRSA", null);
        weak = TestCertificates.der("weak01.example.gov", "SHA256withRSA", TestCertificates.keyPair("RSA", 1024));

        directory = new EmbeddedDirectory();
        directory.addServer("pq01", "https://pq01.example.gov", new String[] {"alice@example.gov"}, mlDsa);
        directory.addServer("rsa01", "https://rsa01.example.gov", new String[] {"alice@example.gov"}, rsa);
        directory.addServer("weak01", "https://weak01.example.gov", new String[] {"alice@example.gov"}, weak);
    }

    @AfterAll
    static void stopDirectory() {
        directory.close();
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.ldap.urls", () -> directory.url());
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
    }

    @BeforeEach
    void sweep() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        policies.forget();
        // Whatever other tests left in the shared database goes, so the counts are these three.
        servers.deleteAll();
        users.deleteAll();
        syncService.syncServers();
    }

    private CachedCertificate certificateOf(String fingerprint) {
        return certificates.findByFingerprint(fingerprint).getFirst();
    }

    private Long serverId(String cn) {
        return servers.findByDn("cn=" + cn + ",ou=servers," + EmbeddedDirectory.BASE_DN).map(DirectoryServer::getId).orElseThrow();
    }

    @Test
    void theSweepClassifiesEveryCertificateItCaches() {
        syncService.syncServers();
        CachedCertificate pq = certificateOf(TestCertificates.sha256(mlDsa));
        assertThat(pq.getKeyAlgorithmOid()).isEqualTo("2.16.840.1.101.3.4.3.18");
        assertThat(pq.getSignatureAlgorithmOid()).isEqualTo("2.16.840.1.101.3.4.3.18");
        assertThat(pq.getPqcReadiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
        assertThat(pq.getPqcKey()).isEqualTo("ML-DSA-65");

        CachedCertificate classical = certificateOf(TestCertificates.sha256(rsa));
        assertThat(classical.getKeyAlgorithmOid()).isEqualTo("1.2.840.113549.1.1.1");
        assertThat(classical.getPqcReadiness()).isEqualTo(PqcReadiness.VULNERABLE);
        assertThat(classical.getPqcMigrateBy()).isEqualTo(LocalDate.of(2030, 12, 31));
        assertThat(classical.getPqcPolicy()).startsWith("nist-ir-8547@");

        assertThat(certificateOf(TestCertificates.sha256(weak)).getPqcReadiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
    }

    @Test
    void aSecondSweepOfAnUnchangedDirectoryWritesNoClassification() {
        CachedCertificate before = certificateOf(TestCertificates.sha256(rsa));
        syncService.syncServers();
        CachedCertificate after = certificateOf(TestCertificates.sha256(rsa));
        assertThat(after.getPqcClassifiedAt()).isEqualTo(before.getPqcClassifiedAt());
    }

    @Test
    void theBackfillClassifiesWhatWasCachedBeforeAndRecordsTheDay() {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> entityManager
                .createQuery("update CachedCertificate c set c.pqcPolicy = null, c.pqcReadiness = null, "
                        + "c.keyAlgorithmOid = null, c.signatureAlgorithmOid = null")
                .executeUpdate());
        assertThat(classification.staleCount()).isEqualTo(3);

        PqcClassificationService.Run run = classification.reclassifyStale();
        assertThat(run.examined()).isEqualTo(3);
        assertThat(classification.staleCount()).isZero();
        // From the cached names alone: the JDK or the provider named the ML-DSA key.
        assertThat(certificateOf(TestCertificates.sha256(mlDsa)).getPqcReadiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
        assertThat(certificateOf(TestCertificates.sha256(rsa)).getPqcReadiness()).isEqualTo(PqcReadiness.VULNERABLE);

        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        assertThat(snapshots.since("nist-ir-8547", today))
                .anySatisfy(snapshot -> {
                    assertThat(snapshot.getReadiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
                    assertThat(snapshot.getTotal()).isEqualTo(1);
                });
        // Nothing left to do: a second walk examines nothing.
        assertThat(classification.reclassifyStale().examined()).isZero();
        // The next sweep puts back the identifiers read from the certificates themselves.
        syncService.syncServers();
        assertThat(certificateOf(TestCertificates.sha256(mlDsa)).getKeyAlgorithmOid()).isEqualTo("2.16.840.1.101.3.4.3.18");
    }

    @Test
    void thePageReportsTheClassesTheMilestonesAndTheSources() throws Exception {
        String page = mockMvc.perform(get("/pqc").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(page)
                .contains("<h1 class=\"page-title\">Post-quantum</h1>")
                .contains("Quantum-safe", "Quantum-vulnerable", "Non-compliant")
                .contains("Quantum-vulnerable algorithms deprecated (after 2030)", "2030-12-31")
                .contains("https://doi.org/10.6028/NIST.IR.8547")
                .contains("ML-DSA-65")
                .contains("id=\"pqc-table\"")
                // The PDF report is offered beside the inventory's files, as a form that carries the filters and the CSRF token.
                .containsPattern("<form method=\"post\" action=\"/api/v1/pqc/export/report\" id=\"pqc-report-export\"\\s+"
                        + "class=\"d-none pqc-export-form\"><input type=\"hidden\" name=\"_csrf\"")
                .contains("form=\"pqc-report-export\"")
                // A reader is not offered the policy form.
                .doesNotContain("id=\"pqc-policy-form\"");
    }

    @Test
    void theSummaryApiCountsByClass() throws Exception {
        mockMvc.perform(get("/api/v1/pqc/summary").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.byReadiness.QUANTUM_SAFE").value(1))
                .andExpect(jsonPath("$.byReadiness.VULNERABLE").value(1))
                .andExpect(jsonPath("$.byReadiness.NON_COMPLIANT").value(1))
                .andExpect(jsonPath("$.policy.framework").value("nist-ir-8547"))
                .andExpect(jsonPath("$.milestones[?(@.id == 'deprecated')].due").value(1))
                .andExpect(jsonPath("$.entities.servers[0].name").value("weak01"));
    }

    /**
     * The report is some twenty grouped counts over every certificate: worked out once and
     * kept for a minute, but a new endpoint test, or a new policy, shows at once.
     */
    @Test
    void theReportIsKeptForAMinuteUnlessWhatItSaysHasChanged(@Autowired PqcReportService reports) {
        PqcReportService.Report first = reports.report();
        assertThat(reports.report()).isSameAs(first);

        endpointResults.deleteAll();
        new com.winllc.certalert.demo.DemoPqcEndpointTests(servers, endpointTests, endpointResults, policies, transactionManager)
                .seed();
        PqcReportService.Report tested = reports.report();
        assertThat(tested).isNotSameAs(first);
        assertThat(tested.endpoints().recent()).isNotEmpty();
        endpointResults.deleteAll();
    }

    /**
     * PQX-9: the outcomes are counted over every tested server's newest test, in the database.
     * They were counted from the first thousand servers' tests read into memory, and a larger
     * fleet was reported short, with nothing to say so.
     */
    @Test
    void theEndpointOutcomesCountEveryTestedServer(@Autowired PqcReportService reports, @Autowired JdbcTemplate jdbc) {
        long base = 900_000_000L;
        int tested = 1_100;
        Timestamp now = Timestamp.from(Instant.now());
        Timestamp earlier = Timestamp.from(Instant.now().minus(Duration.ofDays(7)));
        PqcEndpointTest.Outcome[] outcomes = PqcEndpointTest.Outcome.values();
        List<Object[]> rows = new ArrayList<>();
        List<Object[]> results = new ArrayList<>();
        long id = base;
        for (int i = 0; i < tested; i++) {
            long serverId = base + i;
            rows.add(new Object[] {serverId, "cn=fleet" + i + ",ou=scale", now, now});
            results.add(new Object[] {++id, serverId, "fleet" + i + ".example.gov", now, outcomes[i % outcomes.length].name()});
            if (i % 10 == 0) {
                // An older test that came out otherwise: only the newest counts.
                results.add(new Object[] {++id, serverId, "fleet" + i + ".example.gov", earlier, "FAIL"});
            }
        }
        try {
            jdbc.batchUpdate("insert into directory_server (id, dn, first_seen_at, last_synced_at) values (?, ?, ?, ?)", rows);
            jdbc.batchUpdate("""
                    insert into pqc_endpoint_test (id, server_id, host, port, tested_at, framework, outcome)
                    values (?, ?, ?, 443, ?, 'nist-ir-8547', ?)
                    """, results);
            Map<String, Long> grouped = new HashMap<>();
            jdbc.query("""
                    select outcome, count(*) from pqc_endpoint_test t
                    where t.tested_at = (select max(u.tested_at) from pqc_endpoint_test u where u.server_id = t.server_id)
                    group by outcome
                    """, row -> {
                grouped.put(row.getString(1), row.getLong(2));
            });

            PqcReportService.EndpointSummary endpoints = reports.report().endpoints();
            assertThat(endpoints.byOutcome()).containsAllEntriesOf(grouped);
            assertThat(endpoints.byOutcome().values().stream().mapToLong(Long::longValue).sum()).isEqualTo(tested);
            assertThat(endpoints.recent()).hasSize(20);
        } finally {
            // The tests go with their servers (ON DELETE CASCADE).
            jdbc.update("delete from directory_server where id >= ?", base);
        }
    }

    /**
     * OUT-10: a test's checks come back whatever they say. An issuer named in 5,000 characters
     * made the stored list longer than its column, it was cut mid-JSON, and every check of the
     * test read back as none.
     */
    @Test
    void anEndpointTestsChecksSurviveALongIssuerName(@Autowired PqcReportService reports) {
        endpointResults.deleteAll();
        PqcPolicy policy = policies.current();
        PqcClassifier.Classification rsa2048 = PqcClassifier.classify(new PqcClassifier.Facts(
                "1.2.840.113549.1.1.1", "RSA", 2048, "1.2.840.113549.1.1.11", "SHA256withRSA",
                com.winllc.certalert.domain.CertificateUse.DUAL, Instant.now().plus(Duration.ofDays(365))), policy, policies.today());
        String issuer = "CN=" + "i".repeat(5_000) + ",O=Example";
        List<PqcEndpointEvaluator.ChainEntry> chain = List.of(
                new PqcEndpointEvaluator.ChainEntry("CN=rsa01.example.gov", rsa2048),
                new PqcEndpointEvaluator.ChainEntry(issuer, rsa2048));
        // Classical throughout: TLS 1.3 and 1.2, every post-quantum group refused.
        PqTlsProbe.Findings findings = new PqTlsProbe.Findings(true, KeyShares.X25519, "ServerHello with x25519",
                policies.standards().testedGroups().stream()
                        .map(group -> new PqTlsProbe.GroupResult(group, PqTlsProbe.GroupOutcome.REFUSED, "handshake_failure alert"))
                        .toList(),
                KeyShares.X25519, false, "ServerHello with x25519", KeyShares.X25519, true, "ServerHello, TLS 1.2");
        List<PqcEndpointEvaluator.Check> judged =
                PqcEndpointEvaluator.evaluate(findings, chain, null, policy, policies.today()).checks();
        Long serverId = serverId("rsa01");
        try {
            endpointTests.recordCanned(serverId, "rsa01.example.gov", 443, findings, chain, "test");

            List<PqcEndpointEvaluator.Check> checks = reports.server(serverId).endpointTests().getFirst().checks();
            assertThat(checks).extracting(PqcEndpointEvaluator.Check::id)
                    .containsExactlyElementsOf(judged.stream().map(PqcEndpointEvaluator.Check::id).toList());
            assertThat(checks).filteredOn(check -> check.id().equals("certificate")).singleElement()
                    .satisfies(check -> assertThat(check.explanation()).contains("Its issuer, CN=iii"));
        } finally {
            endpointResults.deleteAll();
        }
    }

    @Test
    void theEntitiesApiAnswersOneKindWithOnlyThatKind() throws Exception {
        mockMvc.perform(get("/api/v1/pqc/entities").param("type", "Server").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].name").value("weak01"))
                .andExpect(jsonPath("$[?(@.type != 'server')]").isEmpty());
        mockMvc.perform(get("/api/v1/pqc/entities").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.type == 'server')]").isNotEmpty())
                .andExpect(jsonPath("$[?(@.type == 'organization')]").isNotEmpty());
    }

    /**
     * PQX-5: the entities come a page at a time, and a full page names the next in a Link header;
     * the entity export stops at the export cap and says so.
     */
    @Test
    void theEntitiesComeAPageAtATime(@Autowired com.winllc.certalert.export.ExportProperties exports) throws Exception {
        mockMvc.perform(get("/api/v1/pqc/entities").param("type", "server").param("size", "2")
                        .with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].name").value("weak01"))
                .andExpect(header().string("Link", org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.containsString("page=1"), org.hamcrest.Matchers.containsString("size=2"),
                        org.hamcrest.Matchers.endsWith("; rel=\"next\""))));
        mockMvc.perform(get("/api/v1/pqc/entities").param("type", "server").param("size", "2").param("page", "1")
                        .with(user("reader").roles("USER")))
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(header().doesNotExist("Link"));
        mockMvc.perform(get("/api/v1/pqc/entities").param("type", "planet").with(user("reader").roles("USER")))
                .andExpect(status().isBadRequest());

        int before = exports.getMaxRows();
        exports.setMaxRows(2);
        try {
            String csv = mockMvc.perform(post("/api/v1/pqc/export/entities").param("format", "csv")
                            .with(user("reader").roles("USER")).with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(header().string("X-CertAlert-Truncated", "true"))
                    .andReturn().getResponse().getContentAsString();
            assertThat(csv.lines().filter(line -> line.startsWith("server,"))).hasSize(2);
            assertThat(csv.lines().filter(line -> line.startsWith("person,") || line.startsWith("organization,"))).isEmpty();
        } finally {
            exports.setMaxRows(before);
        }
    }

    @Test
    void theInventoryFiltersByClassAndDueDate() throws Exception {
        mockMvc.perform(get("/api/v1/certificates").param("pqc", "QUANTUM_SAFE").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].pqcKey").value("ML-DSA-65"));
        mockMvc.perform(get("/api/v1/certificates").param("pqcDueBy", "2030-12-31").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].pqcReadiness").value("VULNERABLE"));
    }

    @Test
    void theDrillDownTableIsServedByTheDatabase() throws Exception {
        String body = "{\"draw\":1,\"start\":0,\"length\":10,\"search\":{\"value\":\"\",\"regex\":false},"
                + "\"order\":[{\"column\":1,\"dir\":\"asc\"}],\"columns\":["
                + "{\"data\":\"holder\",\"name\":\"\",\"searchable\":false,\"orderable\":false,\"search\":{\"value\":\"\",\"regex\":false}},"
                + "{\"data\":\"subjectDn\",\"name\":\"\",\"searchable\":true,\"orderable\":true,\"search\":{\"value\":\"\",\"regex\":false}},"
                + "{\"data\":\"pqcKey\",\"name\":\"\",\"searchable\":true,\"orderable\":true,\"search\":{\"value\":\"\",\"regex\":false}}]}";
        mockMvc.perform(post("/api/v1/datatables/pqc/certificates").param("pqc", "VULNERABLE", "NON_COMPLIANT")
                        .with(user("reader").roles("USER")).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recordsFiltered").value(2))
                .andExpect(jsonPath("$.data[0].holder").value("rsa01"));
    }

    @Test
    void theInventoryAndEntityExportsAreFiles() throws Exception {
        String inventory = mockMvc.perform(post("/api/v1/pqc/export/certificates").param("format", "csv")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType("text/csv;charset=UTF-8"))
                .andReturn().getResponse().getContentAsString();
        List<String> lines = inventory.lines().toList();
        assertThat(inventory).contains("Holder type,Holder,Holder DN", "Post-quantum readiness", "Public key OID");
        assertThat(lines.stream().filter(line -> line.contains("example.gov")).count()).isEqualTo(3);
        assertThat(inventory).contains("2.16.840.1.101.3.4.3.18", "Quantum-safe");

        String entities = mockMvc.perform(post("/api/v1/pqc/export/entities").param("format", "xlsx")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType(com.winllc.certalert.export.CertificateExport.XLSX_CONTENT_TYPE))
                .andReturn().getResponse().getContentAsString();
        assertThat(entities).isNotEmpty();
    }

    /**
     * An auditor reads every row and every entity, so may take them away as files too, as with
     * the certificate export: both are POSTs only for their CSRF token and their audit record.
     */
    @Test
    void anAuditorMayDownloadBothExports() throws Exception {
        mockMvc.perform(post("/api/v1/pqc/export/certificates").param("format", "csv")
                        .with(user("aud").roles("USER", "AUDITOR")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType("text/csv;charset=UTF-8"));
        mockMvc.perform(post("/api/v1/pqc/export/entities").param("format", "xlsx")
                        .with(user("aud").roles("USER", "AUDITOR")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType(com.winllc.certalert.export.CertificateExport.XLSX_CONTENT_TYPE));
        // Still read-only otherwise: the policy is not theirs to change.
        mockMvc.perform(put("/api/v1/admin/pqc/policy").with(user("aud").roles("USER", "AUDITOR")).with(csrf())
                        .contentType("application/json").content("{\"framework\":\"nist-ir-8547\"}"))
                .andExpect(status().isForbidden());
    }

    /**
     * The report and both post-quantum files share the inventory export's limit on how many
     * are written at once: with every slot taken, each is refused with 429 and when to ask
     * again, and none is audited.
     */
    @Test
    void theReportAndItsFilesWaitForAFreeExportSlot() throws Exception {
        long head = audit.headSeq();
        org.springframework.test.web.servlet.ResultMatcher refused = result -> {
            assertThat(result.getResponse().getStatus()).isEqualTo(429);
            assertThat(result.getResponse().getHeader("Retry-After"))
                    .isEqualTo(String.valueOf(com.winllc.certalert.export.ExportSlots.RETRY_AFTER_SECONDS));
            assertThat(result.getResponse().getHeader("Content-Disposition")).isNull();
        };
        whileEverySlotIsTaken(exportProperties.getMaxConcurrent(), () -> {
            mockMvc.perform(post("/api/v1/pqc/export/report").with(user("reader").roles("USER")).with(csrf()))
                    .andExpect(refused);
            mockMvc.perform(post("/api/v1/pqc/export/certificates").with(user("reader").roles("USER")).with(csrf()))
                    .andExpect(refused);
            mockMvc.perform(post("/api/v1/pqc/export/entities").with(user("reader").roles("USER")).with(csrf()))
                    .andExpect(refused);
        });
        assertThat(audit.after(head, 100)).noneMatch(event -> event.action().equals("inventory.exported"));
    }

    /** Takes every export slot, one at a time on this thread, then does what it was given. */
    private void whileEverySlotIsTaken(int left, MockMvcAction then) throws Exception {
        if (left == 0) {
            then.run();
            return;
        }
        exportSlots.write(() -> {
            try {
                whileEverySlotIsTaken(left - 1, then);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    @FunctionalInterface
    private interface MockMvcAction {
        void run() throws Exception;
    }

    /**
     * The whole report as one PDF: the title block, the page's counts, the entities and the
     * certificates, audited before a byte is sent and served as a file that is never HTML.
     */
    @Test
    void theReportIsAPdfOfTheWholePage() throws Exception {
        long head = audit.headSeq();
        org.springframework.mock.web.MockHttpServletResponse response = mockMvc.perform(post("/api/v1/pqc/export/report")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/pdf"))
                .andExpect(header().string("Content-Disposition",
                        org.hamcrest.Matchers.matchesPattern("attachment; filename=\"certalert-pqc-report-\\d{8}-\\d{6}\\.pdf\"")))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().doesNotExist("X-CertAlert-Truncated"))
                .andReturn().getResponse();
        String text = pdfText(response.getContentAsByteArray());
        assertThat(text)
                .contains("Post-quantum readiness report", "Exported (UTC)", "By", "reader", "Framework", "Standards revision",
                        "Filters none", "3 matching the filters")
                .contains("Summary", "Non-compliant now", "By readiness", "Due by milestone", "2030-12-31")
                .contains("Entities, worst first", "weak01", "Hybrid /")
                .contains("Certificates", "Subject DN", "pq01.example.gov", "rsa01.example.gov", "weak01.example.gov", "ML-DSA-65")
                .contains("Page 1 of");
        // In the inventory export's order.
        String csv = mockMvc.perform(post("/api/v1/pqc/export/certificates").param("format", "csv")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andReturn().getResponse().getContentAsString();
        List<String> hosts = List.of("pq01.example.gov", "rsa01.example.gov", "weak01.example.gov");
        String table = text.substring(text.lastIndexOf("Not after (UTC)"));
        assertThat(hosts.stream().sorted(java.util.Comparator.comparingInt(table::indexOf)).toList())
                .isEqualTo(hosts.stream().sorted(java.util.Comparator.comparingInt(csv::indexOf)).toList());
        assertThat(audit.after(head, 100)).filteredOn(event -> event.line().contains("post-quantum report"))
                .singleElement().satisfies(event -> assertThat(event.line())
                        .contains("inventory.exported", "\"format\":\"pdf\"", "\"count\":3", "\"matching\":3"));
    }

    @Test
    void theReportsCertificatesAreTheFilteredOnes() throws Exception {
        long head = audit.headSeq();
        byte[] pdf = mockMvc.perform(post("/api/v1/pqc/export/report").param("pqc", "QUANTUM_SAFE")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        String text = pdfText(pdf);
        assertThat(text).contains("pqc=", "1 matching the filters", "pq01.example.gov", "Quantum-safe")
                .doesNotContain("rsa01.example.gov", "weak01.example.gov");
        assertThat(audit.after(head, 100)).filteredOn(event -> event.action().equals("inventory.exported"))
                .singleElement().satisfies(event -> assertThat(event.line()).contains("QUANTUM_SAFE", "\"count\":1"));

        String none = pdfText(mockMvc.perform(post("/api/v1/pqc/export/report").param("pqc", "UNKNOWN")
                        .with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray());
        assertThat(none).contains("No certificate matches these filters.");
    }

    @Test
    void theReportIsCappedAsTheInventoryExportIs(@Autowired com.winllc.certalert.export.ExportProperties exports)
            throws Exception {
        int before = exports.getMaxRows();
        exports.setMaxRows(1);
        try {
            byte[] pdf = mockMvc.perform(post("/api/v1/pqc/export/report").with(user("reader").roles("USER")).with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(header().string("X-CertAlert-Truncated", "true"))
                    .andReturn().getResponse().getContentAsByteArray();
            String text = pdfText(pdf);
            assertThat(text).contains("Truncated: the first 1 of 3 matching certificates");
            String table = text.substring(text.lastIndexOf("Not after (UTC)"));
            // The first by the inventory's order: the one with the soonest migrate-by date.
            assertThat(table).contains("rsa01.example.gov").doesNotContain("weak01.example.gov", "pq01.example.gov");
        } finally {
            exports.setMaxRows(before);
        }
    }

    /** Like the other two exports: an auditor may take it, and a session must carry its CSRF token. */
    @Test
    void anAuditorMayDownloadTheReportAndNobodyWithoutTheToken() throws Exception {
        mockMvc.perform(post("/api/v1/pqc/export/report").with(user("aud").roles("USER", "AUDITOR")).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/pdf"));
        mockMvc.perform(post("/api/v1/pqc/export/report").with(user("reader").roles("USER")))
                .andExpect(status().isForbidden());
    }

    private static String pdfText(byte[] pdf) throws java.io.IOException {
        assertThat(new String(pdf, 0, 5, java.nio.charset.StandardCharsets.ISO_8859_1)).isEqualTo("%PDF-");
        try (org.apache.pdfbox.pdmodel.PDDocument document = org.apache.pdfbox.Loader.loadPDF(pdf)) {
            return new org.apache.pdfbox.text.PDFTextStripper().getText(document);
        }
    }

    @Test
    void theServerPageHasAPostQuantumSection() throws Exception {
        String page = mockMvc.perform(get("/servers/" + serverId("rsa01")).with(user("admin").roles("USER", "ADMIN")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(page).contains("id=\"pqc-readiness\"", "id=\"pqc-endpoint\"", "Quantum-vulnerable", "RSA 2048", "2030-12-31")
                .contains("This server's endpoint has not been tested yet.");
    }

    @Test
    void theDemosStatedTlsResultsAreJudgedLikeLiveOnes() throws Exception {
        endpointResults.deleteAll();
        new com.winllc.certalert.demo.DemoPqcEndpointTests(servers, endpointTests, endpointResults, policies, transactionManager)
                .seed();
        assertThat(endpointResults.findAll())
                .hasSize(2)
                .allSatisfy(test -> assertThat(test.getTestedBy()).contains("not a live test"))
                .anySatisfy(test -> {
                    // Hybrid key exchange, preferred, and an ML-DSA certificate: a pass.
                    assertThat(test.getHost()).isEqualTo("pq01.example.gov");
                    assertThat(test.getOutcome()).isEqualTo(PqcEndpointTest.Outcome.PASS);
                })
                .anySatisfy(test -> assertThat(test.getOutcome()).isEqualTo(PqcEndpointTest.Outcome.FAIL));
        mockMvc.perform(get("/api/v1/servers/" + serverId("pq01") + "/pqc-tests").with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].outcome").value("PASS"))
                .andExpect(jsonPath("$[0].groupsSupported[0]").exists());
        String page = mockMvc.perform(get("/pqc").with(user("reader").roles("USER")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(page).contains("pq01.example.gov:443");
        endpointResults.deleteAll();
    }

    @Test
    void anAdministratorChoosesTheFrameworkAndEveryCertificateIsClassifiedAgain() throws Exception {
        mockMvc.perform(put("/api/v1/admin/pqc/policy").with(user("reader").roles("USER")).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"framework\":\"cnsa-2.0-web\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/v1/admin/pqc/policy").with(user("admin").roles("ADMIN")).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"framework\":\"nowhere\"}"))
                .andExpect(status().isBadRequest());
        try {
            String changed = mockMvc.perform(put("/api/v1/admin/pqc/policy").with(user("admin").roles("ADMIN")).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"framework\":\"cnsa-2.0-web\",\"overrides\":{\"exclusive\":\"2032-12-31\"}}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.policy.framework").value("cnsa-2.0-web"))
                    .andExpect(jsonPath("$.policy.milestones[?(@.id == 'exclusive')].date").value("2032-12-31"))
                    .andExpect(jsonPath("$.reclassification.statusUrl").exists())
                    .andReturn().getResponse().getContentAsString();
            assertThat(audit.search(new AuditQuery(null, null, null, "settings.changed", null, null, null, null, null, null), 0, 10).getContent())
                    .anySatisfy(event -> assertThat(event.getLine()).contains("cnsa-2.0-web"));

            awaitWalk(changed);
            CachedCertificate rsa3072less = certificateOf(TestCertificates.sha256(rsa));
            assertThat(rsa3072less.getPqcReadiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
            CachedCertificate pq = certificateOf(TestCertificates.sha256(mlDsa));
            assertThat(pq.getPqcReadiness()).isEqualTo(PqcReadiness.HYBRID);
            assertThat(pq.getPqcMigrateBy()).isEqualTo(LocalDate.of(2032, 12, 31));
        } finally {
            awaitWalk(mockMvc.perform(delete("/api/v1/admin/pqc/policy").with(user("admin").roles("ADMIN")).with(csrf()))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString());
        }
        assertThat(certificateOf(TestCertificates.sha256(mlDsa)).getPqcReadiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
    }

    /**
     * Waits for the walk a change of policy started in the background, then walks once more
     * under the walk's lock, as every caller outside a test does, to be sure. Walking without
     * the lock while the background walk still ran would rewrite the day's counts alongside it,
     * which the unique day-and-class key refuses; and a later test walking the same way would
     * meet the same background walk.
     */
    private void awaitWalk(String response) throws InterruptedException {
        String id = com.jayway.jsonpath.JsonPath.read(response, "$.reclassification.id");
        long deadline = System.currentTimeMillis() + 30_000;
        while (!jobRuns.find(id).orElseThrow().finished()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("The walk the change of policy started did not finish");
            }
            Thread.sleep(20);
        }
        while (classification.reclassifyWhenFree().isEmpty()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("Another walk held the lock for thirty seconds");
            }
            Thread.sleep(20);
        }
    }
}
