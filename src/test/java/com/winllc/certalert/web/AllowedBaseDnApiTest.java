package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.audit.StoredEvent;
import com.winllc.certalert.repository.AllowedBaseDnRepository;
import com.winllc.certalert.service.AllowedBaseDnService;
import com.winllc.certalert.support.AllowedBaseDns;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * The allowed base DNs through the API the notifications page uses, and the real filter
 * chain.
 *
 * <p>Anybody signed in may read the list: it decides whether they are told about their own
 * certificate. Changing it is an administrator's, because it decides who in the whole
 * directory is told anything - and each change is audited.
 */
@SpringBootTest
@ActiveProfiles("test")
class AllowedBaseDnApiTest {

    private static final String ALLOWED = "/api/v1/notifications/allowed-dns";

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private AllowedBaseDnRepository repository;

    @Autowired
    private AuditStore audit;

    private MockMvc mockMvc;
    private long head;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        AllowedBaseDns.in(context).only();
        head = audit.headSeq();
    }

    @AfterEach
    void restore() {
        AllowedBaseDns.in(context).restore();
    }

    @Test
    void anEmptyListIsShownWithItsWarning() throws Exception {
        mockMvc.perform(get(ALLOWED).with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.entries").isEmpty())
                .andExpect(jsonPath("$.empty").value(true))
                .andExpect(jsonPath("$.warning").value(AllowedBaseDnService.EMPTY_WARNING))
                .andExpect(jsonPath("$.outsideServers").isNumber())
                .andExpect(jsonPath("$.outsidePeople").isNumber())
                .andExpect(jsonPath("$.editable").value(false));
    }

    @Test
    void anAdministratorAddsAndRemovesABaseAndEachChangeIsAudited() throws Exception {
        String body = add("ou=Servers, dc=example,dc=com")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.dn").value("ou=Servers, dc=example,dc=com"))
                .andExpect(jsonPath("$.addedBy").value("alice"))
                .andExpect(jsonPath("$.addedAt").exists())
                .andReturn().getResponse().getContentAsString();
        Number id = JsonPath.read(body, "$.id");

        mockMvc.perform(get(ALLOWED).with(user("reader").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.entries[0].dn").value("ou=Servers, dc=example,dc=com"))
                .andExpect(jsonPath("$.entries[0].addedBy").value("alice"))
                .andExpect(jsonPath("$.empty").value(false))
                .andExpect(jsonPath("$.warning").doesNotExist());
        mockMvc.perform(get(ALLOWED).with(user("alice").roles("ADMIN")))
                .andExpect(jsonPath("$.editable").value(true));

        mockMvc.perform(delete(ALLOWED + "/" + id).with(user("bob").roles("ADMIN")).with(csrf()))
                .andExpect(status().isNoContent());
        assertThat(repository.count()).isZero();

        List<StoredEvent> written = audit.after(head, 100);
        assertThat(written).filteredOn(event -> "allowed-base-dn.added".equals(event.action()))
                .singleElement()
                .satisfies(event -> assertThat(event.line()).contains(
                        "\"category\":\"configuration\"", "\"actor\":{\"type\":\"user\",\"id\":\"alice\"",
                        "\"dn\":\"ou=Servers, dc=example,dc=com\""));
        assertThat(written).filteredOn(event -> "allowed-base-dn.removed".equals(event.action()))
                .singleElement()
                .satisfies(event -> assertThat(event.line()).contains(
                        "\"actor\":{\"type\":\"user\",\"id\":\"bob\"", "\"listNowEmpty\":true"));
    }

    @Test
    void theSameBaseTwiceIsAConflict() throws Exception {
        add("ou=servers,dc=example,dc=com").andExpect(status().isCreated());

        add("OU=SERVERS , DC=EXAMPLE, DC=COM")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.title").value("Already an allowed base DN"))
                .andExpect(jsonPath("$.detail").value(
                        "OU=SERVERS , DC=EXAMPLE, DC=COM is already on the list of allowed base DNs"));
        assertThat(repository.count()).isEqualTo(1);
    }

    @Test
    void somethingThatIsNotADnIsABadRequest() throws Exception {
        add("servers")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.containsString(
                        "\"servers\" is not a distinguished name")));
        add("")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.containsString("A base DN is required")));
        mockMvc.perform(post(ALLOWED)
                        .with(user("alice").roles("ADMIN"))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
        assertThat(repository.count()).isZero();
    }

    @Test
    void removingSomethingNotOnTheListIsNotFound() throws Exception {
        mockMvc.perform(delete(ALLOWED + "/987654321").with(user("alice").roles("ADMIN")).with(csrf()))
                .andExpect(status().isNotFound());
    }

    @Test
    void somebodyWhoIsNotAnAdministratorCannotChangeIt() throws Exception {
        mockMvc.perform(post(ALLOWED)
                        .with(user("reader").roles("USER"))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dn\":\"ou=servers,dc=example,dc=com\"}"))
                .andExpect(status().isForbidden());
        // An auditor reads everything and changes nothing.
        mockMvc.perform(post(ALLOWED)
                        .with(user("auditor").roles("USER", "AUDITOR"))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dn\":\"ou=servers,dc=example,dc=com\"}"))
                .andExpect(status().isForbidden());
        assertThat(repository.count()).isZero();

        AllowedBaseDns.in(context).only("ou=servers,dc=example,dc=com");
        Long id = repository.findAll().getFirst().getId();
        mockMvc.perform(delete(ALLOWED + "/" + id).with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isForbidden());
        assertThat(repository.count()).isEqualTo(1);

        mockMvc.perform(get(ALLOWED).with(anonymous())).andExpect(status().is4xxClientError());
    }

    /**
     * An empty list is said on the notifications page to everybody, and under the bar on
     * every page to administrators, who are the ones who can do something about it.
     */
    @Test
    void anEmptyListIsImpossibleToMissOnThePages() throws Exception {
        String notificationsPage = page("/notifications", user("alice").roles("USER", "ADMIN"));
        assertThat(notificationsPage)
                .contains("No notifications are being sent to anybody")
                .contains("id=\"notifications-silenced\"")
                .contains("id=\"allowed-dn-form\"");
        assertThat(bannerOf(notificationsPage)).doesNotContain("d-none");
        assertThat(page("/users", user("alice").roles("USER", "ADMIN"))).contains("id=\"notifications-silenced\"");

        String readersPage = page("/notifications", user("reader").roles("USER"));
        assertThat(bannerOf(readersPage)).doesNotContain("d-none");
        assertThat(readersPage).doesNotContain("id=\"notifications-silenced\"").doesNotContain("id=\"allowed-dn-form\"");

        AllowedBaseDns.in(context).only("ou=servers,dc=example,dc=com");

        String listed = page("/notifications", user("alice").roles("USER", "ADMIN"));
        assertThat(bannerOf(listed)).contains("d-none");
        assertThat(listed).doesNotContain("id=\"notifications-silenced\"");
    }

    private String page(String path, org.springframework.test.web.servlet.request.RequestPostProcessor who)
            throws Exception {
        return mockMvc.perform(get(path).with(who))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    /** The opening tag of the page's warning, which says by its class whether it is shown. */
    private static String bannerOf(String page) {
        int at = page.indexOf("id=\"allowed-dns-empty-banner\"");
        assertThat(at).isPositive();
        return page.substring(page.lastIndexOf("<div", at), page.indexOf(">", at) + 1);
    }

    /** The DNs here hold no quote or backslash, so they go into the JSON as they are. */
    private ResultActions add(String dn) throws Exception {
        return mockMvc.perform(post(ALLOWED)
                .with(user("alice").roles("ADMIN"))
                .with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"dn\":\"" + dn + "\"}"));
    }
}
