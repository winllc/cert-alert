package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.support.RecordedStatements;
import java.util.List;
import java.util.Locale;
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

/**
 * AUD-6, by the statements run: the administration page's audit summary is worked out once a
 * minute rather than on every load, and counts actors by their indexed id; the audit log counts
 * a filter's matches once a minute rather than with every page, and reads a later page below a
 * seq rather than by skipping rows. Same configuration as TableTotalStatementsTest, so the two
 * share one application context.
 */
@SpringBootTest(properties = {RecordedStatements.PROPERTY, "cert-alert.api.table-total-kept-for=1m"})
@ActiveProfiles("test")
class AuditCountsKeptTest {

    private static final String EVENTS = "/api/v1/admin/audit/events";

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private AuditLog audit;

    private MockMvc mockMvc;
    private String run;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        run = "kept" + System.nanoTime();
        for (int i = 0; i < 12; i++) {
            audit.record(AuditRecord.of(AuditRecord.Category.DATA, "test.kept")
                    .actor(new AuditRecord.Actor(AuditRecord.ActorType.USER, run, null, List.of("USER")))
                    .target("project", "p" + i, "Project " + i));
        }
    }

    @Test
    void theSummaryIsWorkedOutOnceAMinute() throws Exception {
        RecordedStatements.clear();
        mockMvc.perform(get("/api/v1/audit/summary").with(admin())).andExpect(status().isOk());
        List<String> first = auditStatements();
        RecordedStatements.clear();
        mockMvc.perform(get("/api/v1/audit/summary").with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").isNumber());
        assertThat(auditStatements()).isEmpty();
        // Worked out here, or by an earlier test within the minute; where it was, by actor id.
        assertThat(first).allSatisfy(sql -> assertThat(sql).doesNotContainPattern("distinct \\w+\\.actor\\b"));
        if (!first.isEmpty()) {
            assertThat(first).anySatisfy(sql -> assertThat(sql).containsPattern("count\\(distinct \\w+\\.actor_id\\)"));
        }
    }

    @Test
    void theLogCountsAFilterOnceAMinuteAndPagesBelowASeq() throws Exception {
        RecordedStatements.clear();
        String body = mockMvc.perform(get(EVENTS).with(admin()).param("actor", run).param("size", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(12))
                .andExpect(jsonPath("$.last").value(false))
                .andReturn().getResponse().getContentAsString();
        assertThat(counts(auditStatements())).hasSize(1);
        List<Number> seqs = com.jayway.jsonpath.JsonPath.read(body, "$.content[*].seq");

        RecordedStatements.clear();
        mockMvc.perform(get(EVENTS).with(admin()).param("actor", run).param("size", "5")
                        .param("page", "1").param("before", String.valueOf(seqs.getLast().longValue())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].targetName").value("Project 6"))
                .andExpect(jsonPath("$.totalElements").value(12));
        List<String> second = auditStatements();
        assertThat(counts(second)).isEmpty();
        assertThat(second).anySatisfy(sql -> assertThat(sql).containsPattern("\\.seq<\\?"))
                .noneSatisfy(sql -> assertThat(sql).contains("offset"));
    }

    private static List<String> auditStatements() {
        return RecordedStatements.since().stream()
                .map(sql -> sql.toLowerCase(Locale.ROOT))
                .filter(sql -> sql.contains("audit_event") && sql.startsWith("select"))
                .toList();
    }

    private static List<String> counts(List<String> statements) {
        return statements.stream().filter(sql -> sql.contains("count(")).toList();
    }

    private static RequestPostProcessor admin() {
        return SecurityMockMvcRequestPostProcessors.user("root").roles("USER", "ADMIN");
    }
}
