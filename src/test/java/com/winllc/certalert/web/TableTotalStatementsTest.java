package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import com.winllc.certalert.support.RecordedStatements;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * A draw of the people table, by the statements it runs (GEN-7): the table's total is counted
 * once while it is kept, and every other draw runs one statement fewer.
 */
@SpringBootTest(properties = {RecordedStatements.PROPERTY, "cert-alert.api.table-total-kept-for=1m"})
@ActiveProfiles("test")
@WithMockUser(roles = "USER")
class TableTotalStatementsTest {

    private static final String USERS = "/api/v1/datatables/users?hideExpired=true";
    private static final String BODY = "{\"draw\":1,\"start\":0,\"length\":10,"
            + "\"search\":{\"value\":\"\",\"regex\":false},\"order\":[],"
            + "\"columns\":[{\"data\":\"displayName\",\"name\":\"\",\"searchable\":true,\"orderable\":true,"
            + "\"search\":{\"value\":\"\",\"regex\":false}}]}";

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private ServerContactRepository contacts;

    private MockMvc mockMvc;

    @BeforeEach
    void threePeople() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        for (String uid : List.of("ann", "ben", "cat")) {
            users.save(person(uid));
        }
    }

    @Test
    void theWholeTableIsCountedOnceAMinuteNotOnceADraw() throws Exception {
        RecordedStatements.clear();
        draw(3, 3);
        List<String> first = RecordedStatements.since();

        RecordedStatements.clear();
        draw(3, 3);
        List<String> second = RecordedStatements.since();

        assertThat(unfilteredCounts(first)).hasSize(1);
        assertThat(unfilteredCounts(second)).isEmpty();
        assertThat(second).hasSize(first.size() - 1);

        // Two more people within the minute: the total kept is behind, and is shown as no
        // fewer than the draw itself matched.
        users.save(person("dan"));
        users.save(person("eve"));
        draw(5, 5);
    }

    private void draw(int filtered, int total) throws Exception {
        mockMvc.perform(post(USERS).contentType(MediaType.APPLICATION_JSON).content(BODY).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recordsFiltered").value(filtered))
                .andExpect(jsonPath("$.recordsTotal").value(total));
    }

    /** A count over the people table with no condition at all. */
    private static List<String> unfilteredCounts(List<String> statements) {
        return statements.stream()
                .filter(sql -> sql.startsWith("select count(") && sql.contains("directory_user") && !sql.contains(" where "))
                .toList();
    }

    private static DirectoryUser person(String uid) {
        DirectoryUser user = new DirectoryUser("uid=" + uid + ",ou=people");
        user.setUid(uid);
        user.setDisplayName(uid);
        user.setCommonName(uid);
        user.refreshIdentifiers(null);
        user.markSynced(Instant.now());
        user.refreshCertificateSummary();
        return user;
    }
}
