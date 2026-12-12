package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/** The audit log page: filters and paging, the detail view, CSV export, verification, and who may see it. */
@SpringBootTest
@ActiveProfiles("test")
class AuditAdminPageTest {

    private static final String EVENTS = "/api/v1/admin/audit/events";

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private AuditLog audit;

    @Autowired
    private AuditStore store;

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbc;

    private MockMvc mockMvc;
    private String run;
    /** A text search reads only a window of the trail: these search from today. */
    private final String today = Instant.now().toString().substring(0, 10);

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        run = "run" + System.nanoTime();
        for (int i = 0; i < 30; i++) {
            audit.record(AuditRecord.of(AuditRecord.Category.DATA, "test.paging")
                    .actor(new AuditRecord.Actor(AuditRecord.ActorType.USER, i % 2 == 0 ? "even-" + run : "odd-" + run,
                            null, List.of("USER")))
                    .source(new AuditRecord.Source("10.9.8." + (i % 3), "test"))
                    .target("project", "p" + i, "Project " + i)
                    .detail("run", run)
                    .detail("n", i));
        }
        audit.record(AuditRecord.of(AuditRecord.Category.AUTHENTICATION, "auth.login")
                .outcome(AuditRecord.Outcome.FAILURE)
                .actor(AuditRecord.Actor.anonymous("mallory-" + run))
                .detail("run", run));
    }

    private static RequestPostProcessor admin() {
        return SecurityMockMvcRequestPostProcessors.user("root").roles("USER", "ADMIN");
    }

    private static RequestPostProcessor reader() {
        return SecurityMockMvcRequestPostProcessors.user("reader").roles("USER");
    }

    @Test
    void thePageRendersWithItsFilters() throws Exception {
        mockMvc.perform(get("/admin/audit").with(admin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("id=\"audit-log\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("value=\"authentication\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("value=\"access.denied\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Verify integrity")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Kept forever")));
    }

    @Test
    void filtersAndPagesNewestFirst() throws Exception {
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("action", "test.paging")
                        .param("size", "10").param("page", "0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(30))
                .andExpect(jsonPath("$.totalPages").value(3))
                .andExpect(jsonPath("$.content.length()").value(10))
                .andExpect(jsonPath("$.content[0].targetName").value("Project 29"))
                .andExpect(jsonPath("$.content[9].targetName").value("Project 20"))
                .andExpect(jsonPath("$.content[0].category").value("data"))
                .andExpect(jsonPath("$.content[0].severity").value("info"));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("action", "test.paging")
                        .param("size", "10").param("page", "2"))
                .andExpect(jsonPath("$.content[9].targetName").value("Project 0"))
                .andExpect(jsonPath("$.last").value(true));

        // Actor and target contain, source address, category, outcome, severity.
        mockMvc.perform(get(EVENTS).with(admin()).param("actor", "even-" + run))
                .andExpect(jsonPath("$.totalElements").value(15));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("target", "p2"))
                .andExpect(jsonPath("$.totalElements").value(11));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("sourceIp", "10.9.8.1"))
                .andExpect(jsonPath("$.totalElements").value(10));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("category", "authentication")
                        .param("outcome", "failure").param("severity", "warning"))
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].actorId").value("mallory-" + run));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", today).param("to", today))
                .andExpect(jsonPath("$.totalElements").value(31));
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", "1999-12-01").param("to", "2000-01-01"))
                .andExpect(jsonPath("$.totalElements").value(0));
    }

    /**
     * AUD-6: the next page is read below the seq the last one ended on, rather than by skipping
     * the rows ahead of it, and comes out the same as the offset page; the last says so.
     */
    @Test
    void theNextPageIsReadBelowTheLastSeqShown() throws Exception {
        List<Long> seqs = new java.util.ArrayList<>();
        Long before = null;
        for (int page = 0; page < 3; page++) {
            var request = get(EVENTS).with(admin()).param("action", "test.paging").param("actor", run)
                    .param("size", "10").param("page", String.valueOf(page));
            if (before != null) {
                request.param("before", String.valueOf(before));
            }
            String body = mockMvc.perform(request)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.page").value(page))
                    .andExpect(jsonPath("$.content.length()").value(10))
                    .andExpect(jsonPath("$.content[0].targetName").value("Project " + (29 - page * 10)))
                    .andExpect(jsonPath("$.totalElements").value(30))
                    .andExpect(jsonPath("$.last").value(page == 2))
                    .andReturn().getResponse().getContentAsString();
            List<Number> pageSeqs = com.jayway.jsonpath.JsonPath.read(body, "$.content[*].seq");
            pageSeqs.forEach(seq -> seqs.add(seq.longValue()));
            before = seqs.getLast();
        }
        assertThat(seqs).hasSize(30).doesNotHaveDuplicates().isSortedAccordingTo(java.util.Comparator.reverseOrder());
    }

    /**
     * AUD-6: a text search reads every event in its window, so it needs one - a From date, no
     * more than 92 days before To (or today) - for the log and the export alike.
     */
    @Test
    void aTextSearchNeedsAWindow() throws Exception {
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("needs a From date")));
        String longAgo = java.time.LocalDate.parse(today).minusDays(93).toString();
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", longAgo))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("at most 92 days")));
        String quarterAgo = java.time.LocalDate.parse(today).minusDays(92).toString();
        mockMvc.perform(get(EVENTS).with(admin()).param("q", run).param("from", quarterAgo))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(31));
        long head = store.headSeq();
        mockMvc.perform(post("/api/v1/admin/audit/export").with(csrf()).with(admin()).param("q", run))
                .andExpect(status().isBadRequest());
        assertThat(store.after(head, 10)).extracting(StoredEvent::action).doesNotContain("audit.exported");
        // Only the text search needs one.
        mockMvc.perform(get(EVENTS).with(admin()).param("actor", "odd-" + run))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(15));
    }

    @Test
    void oneEventOpensInFull() throws Exception {
        long seq = store.headSeq();
        mockMvc.perform(get(EVENTS + "/{seq}", seq).with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seq").value(seq))
                .andExpect(jsonPath("$.hash").isString())
                .andExpect(jsonPath("$.event.action").value("auth.login"))
                .andExpect(jsonPath("$.event.actor.type").value("anonymous"))
                .andExpect(jsonPath("$.formatted").value(org.hamcrest.Matchers.containsString("\n")));
    }

    @Test
    void theCurrentFilterExportsAsCsv() throws Exception {
        String csv = mockMvc.perform(post("/api/v1/admin/audit/export").with(csrf()).with(admin())
                        .param("format", "csv").param("q", run).param("from", today).param("action", "test.paging"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.startsWith("attachment;")))
                .andExpect(content().contentTypeCompatibleWith("text/csv"))
                .andReturn().getResponse().getContentAsString();
        List<String> rows = Arrays.asList(csv.split("\r\n"));
        assertThat(rows).hasSize(31);
        assertThat(rows.getFirst()).isEqualTo(String.join(",", AuditAdminController.CSV_COLUMNS));
        assertThat(rows.get(1)).contains(",data,test.paging,success,info,user,odd-" + run + ",", ",10.9.8.2,project,p29,Project 29,");

        String ndjson = mockMvc.perform(post("/api/v1/admin/audit/export").with(csrf()).with(admin())
                        .param("format", "ndjson").param("q", run).param("from", today))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        // The thirty-one, and the CSV export just now, whose filter names this run.
        assertThat(ndjson.split("\n")).hasSize(32).allSatisfy(line -> assertThat(line).startsWith("{\"schema\":\"ens-audit/1\""));
    }

    /**
     * WEB-11: an export writes to the trail, so it is a POST that needs the CSRF token. As a
     * GET, any page an administrator or auditor visited could run one in their name.
     */
    @Test
    void anExportIsAPostThatNeedsTheCsrfToken() throws Exception {
        long head = store.headSeq();
        mockMvc.perform(get("/api/v1/admin/audit/export").with(admin()).param("q", run).param("from", today))
                .andExpect(status().isMethodNotAllowed());
        mockMvc.perform(post("/api/v1/admin/audit/export").with(admin()).param("q", run).param("from", today))
                .andExpect(status().isForbidden());
        assertThat(store.after(head, 10)).extracting(StoredEvent::action).doesNotContain("audit.exported");

        mockMvc.perform(post("/api/v1/admin/audit/export").with(admin()).with(csrf()).param("q", run).param("from", today))
                .andExpect(status().isOk());
        assertThat(store.after(head, 10)).extracting(StoredEvent::action).containsOnlyOnce("audit.exported");

        // An auditor reads the trail, so may take it away as a file: the POST changes nothing.
        mockMvc.perform(post("/api/v1/admin/audit/export")
                        .with(SecurityMockMvcRequestPostProcessors.user("auditor").roles("USER", "AUDITOR"))
                        .with(csrf())
                        .param("q", run).param("from", today))
                .andExpect(status().isOk());
    }

    @Test
    void verifyingIsAuditedWithItsOutcome() throws Exception {
        PrunedTrail.asIfPruned(jdbc);
        long head = store.headSeq();
        mockMvc.perform(post("/api/v1/admin/audit/verify").with(admin()).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intact").value(true))
                .andExpect(jsonPath("$.summary").value(org.hamcrest.Matchers.startsWith("Intact")));
        assertThat(store.after(head, 10)).extracting(StoredEvent::action).containsExactly("audit.verified");
        assertThat(store.after(head, 10).getFirst().line()).contains("\"intact\":true", "\"outcome\":\"success\"");
    }

    /** A full scan of the trail at a time: another press while one runs is turned away. */
    @Test
    void oneVerificationRunsAtATime(@Autowired com.winllc.certalert.cluster.JobLocks locks) throws Exception {
        java.util.concurrent.CountDownLatch running = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch finish = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CompletableFuture<Boolean> elsewhere = java.util.concurrent.CompletableFuture.supplyAsync(() ->
                locks.runExclusively(AuditAdminController.VERIFY_LOCK, () -> {
                    running.countDown();
                    try {
                        finish.await(30, java.util.concurrent.TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }));
        try {
            assertThat(running.await(30, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            mockMvc.perform(post("/api/v1/admin/audit/verify").with(admin()).with(csrf()))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.containsString("being verified already")));
        } finally {
            finish.countDown();
        }
        assertThat(elsewhere.get(30, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
        mockMvc.perform(post("/api/v1/admin/audit/verify").with(admin()).with(csrf())).andExpect(status().isOk());
    }

    @Test
    void theDeliveryPanelListsEveryOutput() throws Exception {
        mockMvc.perform(get("/api/v1/admin/audit/delivery").with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outputs[*].output").value(
                        org.hamcrest.Matchers.contains("stdout", "file", "splunk", "syslog")))
                .andExpect(jsonPath("$.outputs[0].enabled").value(true))
                .andExpect(jsonPath("$.retentionDays").value(0));
    }

    @Test
    void nonAdministratorsAreRefused() throws Exception {
        mockMvc.perform(get("/admin/audit").with(reader())).andExpect(status().isForbidden());
        mockMvc.perform(get(EVENTS).with(reader())).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/admin/audit/export").with(csrf()).with(reader())).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/admin/audit/verify").with(reader()).with(csrf())).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/admin/audit/tokens").with(reader())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/audit").with(anonymous())).andExpect(status().is3xxRedirection());
        mockMvc.perform(get(EVENTS).with(anonymous())).andExpect(status().isUnauthorized());
    }
}
