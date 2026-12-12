package com.winllc.certalert.mailtemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.service.NotificationService;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.ObjectMapper;

/**
 * Administration &gt; Email templates, through the API and the page: who may do what, what
 * an edit leaves behind (versions, audit records), and that what the sandbox refuses is
 * never saved and never sent.
 */
@SpringBootTest
@ActiveProfiles("test")
class EmailTemplateAdminTest {

    private static final String API = "/api/v1/admin/email-templates";
    private static final String USER_TEMPLATE = API + "/expiring-user";
    private static final String OWN_WORDING = "Renew it at the Service Desk, reference PKI-RENEW.";

    private static final RequestPostProcessor ADMIN = user("ada").roles("USER", "ADMIN");
    private static final RequestPostProcessor AUDITOR = user("audrey").roles("USER", "AUDITOR");
    private static final RequestPostProcessor READER = user("dana").roles("USER");

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private EmailTemplateVersionRepository versions;

    @Autowired
    private EmailTemplateSources sources;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private NotificationService notifications;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private ObjectMapper json;

    @Autowired
    private EmailTemplateService templates;

    /** Real, except in the case that needs an audit write that fails. */
    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private com.winllc.certalert.audit.AuditLog auditLog;

    private MockMvc mockMvc;
    private DirectoryUser olive;
    /** The audit trail is shared by every test in the run: only what came after this counts. */
    private long auditedBefore;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        versions.deleteAll();
        sources.refresh();
        Tripwire.TRIPPED.set(false);
        // By seq, which the chain hands out in order; ids come from per-context blocks of
        // fifty, so another cached context's events can have higher ids than the next here.
        Long newest = jdbc.queryForObject("select coalesce(max(seq), 0) from audit_event", Long.class);
        auditedBefore = newest == null ? 0 : newest;
    }

    @AfterEach
    void tearDown() {
        versions.deleteAll();
        sources.refresh();
        if (olive != null) {
            users.deleteById(olive.getId());
            olive = null;
        }
    }

    // -------------------------------------------------------------------------------------
    // Reading, and where each comes from
    // -------------------------------------------------------------------------------------

    @Test
    void everyTemplateIsListedWithWhereItComesFrom() throws Exception {
        mockMvc.perform(get(API).with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].id").value("expiring-user"))
                .andExpect(jsonPath("$[0].html.source").value("PACKAGED"))
                .andExpect(jsonPath("$[0].text.source").value("PACKAGED"))
                .andExpect(jsonPath("$[0].edited").value(false))
                .andExpect(jsonPath("$[0].subject").value(containsString("headline")))
                .andExpect(jsonPath("$[2].id").value("fragments"))
                .andExpect(jsonPath("$[2].hasText").value(false))
                .andExpect(jsonPath("$[2].text").doesNotExist());
    }

    @Test
    void anUnknownTemplateOrVersionIsNotFound() throws Exception {
        mockMvc.perform(get(API + "/layout").with(ADMIN)).andExpect(status().isNotFound());
        mockMvc.perform(get(USER_TEMPLATE + "/versions/7").with(ADMIN)).andExpect(status().isNotFound());
    }

    // -------------------------------------------------------------------------------------
    // Saving, the history, reverting and resetting
    // -------------------------------------------------------------------------------------

    @Test
    void aSaveIsAVersionWithWhoAndWhenAndAnAuditRecord() throws Exception {
        save(ownText("first"), "First wording")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.edited").value(true))
                .andExpect(jsonPath("$.version").value(1))
                .andExpect(jsonPath("$.updatedBy").value("ada"))
                .andExpect(jsonPath("$.text.source").value("UI"))
                // Sent as it was, so not an edit: it goes on following the jar.
                .andExpect(jsonPath("$.html.source").value("PACKAGED"))
                .andExpect(jsonPath("$.defaultText.source").value("PACKAGED"));

        mockMvc.perform(get(USER_TEMPLATE + "/versions").with(ADMIN))
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].action").value("EDITED"))
                .andExpect(jsonPath("$[0].createdBy").value("ada"))
                .andExpect(jsonPath("$[0].createdAt").exists())
                .andExpect(jsonPath("$[0].note").value("First wording"))
                .andExpect(jsonPath("$[0].current").value(true));
        assertThat(audited("email-template.changed")).isEqualTo(1);
        // And the next round-up's message says it, on this replica at once.
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, Part.TEXT).content()).contains("first");
    }

    @Test
    void revertingPutsAnEarlierVersionBackAsANewOne() throws Exception {
        save(ownText("first"), null).andExpect(status().isOk());
        save(ownText("second"), null).andExpect(status().isOk());

        mockMvc.perform(post(USER_TEMPLATE + "/versions/1/revert").with(ADMIN).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(3))
                .andExpect(jsonPath("$.text.content").value(containsString("first")));

        mockMvc.perform(get(USER_TEMPLATE + "/versions").with(ADMIN))
                .andExpect(jsonPath("$[0].version").value(3))
                .andExpect(jsonPath("$[0].action").value("REVERTED"))
                .andExpect(jsonPath("$[0].revertedFrom").value(1))
                .andExpect(jsonPath("$[1].current").value(false));
        mockMvc.perform(get(USER_TEMPLATE + "/versions/2").with(ADMIN))
                .andExpect(jsonPath("$.text").value(containsString("second")));
        assertThat(audited("email-template.reverted")).isEqualTo(1);
    }

    @Test
    void resettingHandsTheTemplateBackToThePackagedOne() throws Exception {
        save(ownText("first"), null).andExpect(status().isOk());

        mockMvc.perform(delete(USER_TEMPLATE).with(ADMIN).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.edited").value(false))
                .andExpect(jsonPath("$.text.source").value("PACKAGED"));
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, Part.TEXT).content()).doesNotContain(OWN_WORDING);
        assertThat(audited("email-template.reset")).isEqualTo(1);

        // A reset with nothing to reset writes nothing.
        mockMvc.perform(delete(USER_TEMPLATE).with(ADMIN).with(csrf())).andExpect(status().isOk());
        assertThat(versions.findByTemplateOrderByVersionDesc("expiring-user")).hasSize(2);
        // And a reset is not something to revert to: it holds no text.
        mockMvc.perform(post(USER_TEMPLATE + "/versions/2/revert").with(ADMIN).with(csrf()))
                .andExpect(status().isBadRequest());
        // The edit is still there to go back to.
        mockMvc.perform(post(USER_TEMPLATE + "/versions/1/revert").with(ADMIN).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.text.source").value("UI"));
    }

    // -------------------------------------------------------------------------------------
    // Refused: never saved, never audited, never run
    // -------------------------------------------------------------------------------------

    @Test
    void aTemplateTheSandboxRefusesIsNotSavedAndSaysWhy() throws Exception {
        Map<String, String> escapes = Map.of(
                "<p th:text=\"${@notificationService.digest(false)}\">x</p>", "beans",
                "<p th:text=\"${T(" + Tripwire.class.getName() + ").trip()}\">x</p>", "types",
                "<p th:text=\"${new " + Tripwire.class.getName() + "()}\">x</p>", "creating objects",
                "<p th:text=\"__${T(java.lang.Runtime).getRuntime()}__\">x</p>", "preprocessing",
                "<p th:text=\"${digest.thisDoesNotExist}\">x</p>", "thisDoesNotExist",
                "<div th:replace=\"~{fragments/layout :: navbar('x')}\"></div>", "only email/fragments");
        for (Map.Entry<String, String> escape : escapes.entrySet()) {
            mockMvc.perform(put(USER_TEMPLATE).with(ADMIN).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(json.writeValueAsString(Map.of("html", escape.getKey()))))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.title").value("Template refused"))
                    .andExpect(jsonPath("$.problems").value(hasItem(containsString(escape.getValue()))));
        }
        String big = "<p>" + "x".repeat(SandboxPolicy.MAX_TEMPLATE_CHARS) + "</p>";
        mockMvc.perform(put(USER_TEMPLATE).with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("html", big))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.problems[0]").value(containsString("at most")));

        assertThat(versions.count()).isZero();
        assertThat(audited("email-template.changed")).isZero();
        assertThat(Tripwire.TRIPPED).isFalse();
    }

    /**
     * Past the first wall - written straight into the table, as a compromised database or a
     * restore of somebody else's might - and the round-up still runs nothing: the template is
     * refused as it is loaded, and the run says so as it does for any template that will not
     * build.
     */
    @Test
    void aForbiddenTemplateInTheDatabaseIsRefusedWhenARoundUpLoadsIt() {
        seedOlive();
        versions.save(new EmailTemplateVersion(EmailTemplate.EXPIRING_USER, 1, EmailTemplateVersion.Action.EDITED,
                "<p th:text=\"${T(" + Tripwire.class.getName() + ").trip()}\">x</p>",
                "[(${new " + Tripwire.class.getName() + "()})]", null, null, "nobody", Instant.now()));

        NotificationService.DigestResult result = notifications.digest(true);

        assertThat(result.failures()).isNotEmpty();
        assertThat(result.failures().getFirst().reason()).contains("not allowed in an email template");
        assertThat(result.emailsSent()).isZero();
        assertThat(Tripwire.TRIPPED).isFalse();
    }

    // -------------------------------------------------------------------------------------
    // Previews: sample or real, saved or drafted, and nothing kept
    // -------------------------------------------------------------------------------------

    @Test
    void aPreviewOfTheSampleSavesNothing() throws Exception {
        preview(USER_TEMPLATE, Map.of("text", ownText("drafted")), ADMIN)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sample").value(true))
                .andExpect(jsonPath("$.subject").value(containsString("credential(s)")))
                .andExpect(jsonPath("$.html").value(containsString("Hello Alice Archer,")))
                .andExpect(jsonPath("$.text").value(containsString("drafted")));
        preview(USER_TEMPLATE, Map.of("named", false), ADMIN)
                .andExpect(jsonPath("$.html").value(containsString("Hello,")));
        // The shared parts, shown in the message asked for.
        preview(API + "/fragments", Map.of("message", "expiring-server"), ADMIN)
                .andExpect(jsonPath("$.message").value("expiring-server"))
                .andExpect(jsonPath("$.html").value(containsString("Servers you are a contact for")));

        assertThat(versions.count()).isZero();
    }

    @Test
    void aPreviewOfARealPersonIsAddressedAsTheRoundUpWouldAddressIt() throws Exception {
        seedOlive();

        preview(USER_TEMPLATE, Map.of("entryId", olive.getId()), ADMIN)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sample").value(false))
                .andExpect(jsonPath("$.to").value("olive@example.gov"))
                .andExpect(jsonPath("$.about").value("Olive Owner"))
                .andExpect(jsonPath("$.html").value(containsString("CN=olive@example.gov")));
        preview(USER_TEMPLATE, Map.of("entryId", 999_999_999L), ADMIN).andExpect(status().isNotFound());
    }

    @Test
    void aDraftThatEscapesIsRefusedAtPreviewToo() throws Exception {
        preview(USER_TEMPLATE, Map.of("html", "<p th:text=\"${T(" + Tripwire.class.getName() + ").trip()}\">x</p>"),
                ADMIN)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.problems[0]").value(containsString("types")));
        assertThat(Tripwire.TRIPPED).isFalse();
    }

    @Test
    void withNoMailServerThereIsNoTestToSend() throws Exception {
        mockMvc.perform(post(USER_TEMPLATE + "/test").with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isConflict())
                // WEB-1: the reason is the point of the refusal, and used to be dropped.
                .andExpect(jsonPath("$.detail").value(containsString("No mail server is configured")));
        assertThat(audited("email-template.test-sent")).isZero();
    }

    // -------------------------------------------------------------------------------------
    // Who may do what
    // -------------------------------------------------------------------------------------

    @Test
    void anAuditorReadsAndPreviewsAndChangesNothing() throws Exception {
        mockMvc.perform(get(API).with(AUDITOR)).andExpect(status().isOk());
        mockMvc.perform(get(USER_TEMPLATE + "/versions").with(AUDITOR)).andExpect(status().isOk());
        preview(USER_TEMPLATE, Map.of("text", ownText("drafted")), AUDITOR).andExpect(status().isOk());

        assertThat(statusOf(as(AUDITOR, put(USER_TEMPLATE).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("html", "<p>x</p>")))))).isEqualTo(403);
        assertThat(statusOf(as(AUDITOR, delete(USER_TEMPLATE)))).isEqualTo(403);
        assertThat(statusOf(as(AUDITOR, post(USER_TEMPLATE + "/versions/1/revert")))).isEqualTo(403);
        assertThat(statusOf(as(AUDITOR, post(USER_TEMPLATE + "/test")
                .contentType(MediaType.APPLICATION_JSON).content("{}")))).isEqualTo(403);
        assertThat(versions.count()).isZero();
    }

    @Test
    void somebodyWhoIsNeitherSeesNone() throws Exception {
        mockMvc.perform(get(API).with(READER)).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/email-templates").with(READER)).andExpect(status().isForbidden());
        assertThat(statusOf(as(READER, post(USER_TEMPLATE + "/preview")
                .contentType(MediaType.APPLICATION_JSON).content("{}")))).isEqualTo(403);
    }

    @Test
    void thePageOffersSavingToAnAdministratorAndPreviewingToAnAuditor() throws Exception {
        mockMvc.perform(get("/admin/email-templates").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"template-save\"")))
                .andExpect(content().string(containsString("id=\"template-preview\"")))
                // No mail server in this context, so no test to offer.
                .andExpect(content().string(not(containsString("id=\"template-test\""))));
        mockMvc.perform(get("/admin/email-templates").with(AUDITOR))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("id=\"template-save\""))))
                .andExpect(content().string(containsString("id=\"template-preview\"")));
        // In the Administration menu, for both.
        mockMvc.perform(get("/admin").with(AUDITOR))
                .andExpect(content().string(containsString("href=\"/admin/email-templates\"")));
    }

    /**
     * Two replicas: another saved an edit, and this one's snapshot of the templates is from
     * before it. Before, the editor here showed the new version number over the old text,
     * and saving from it quietly put the old text back.
     */
    @Test
    void anEditSavedElsewhereIsShownAndASaveFromBeforeItIsRefused() throws Exception {
        String html = sources.packaged(EmailTemplate.EXPIRING_USER, Part.HTML);
        // Written as the other replica would, without this one's snapshot hearing of it.
        versions.save(new EmailTemplateVersion(EmailTemplate.EXPIRING_USER, 1, EmailTemplateVersion.Action.EDITED,
                null, ownText("from the other replica"), null, null, "bea", Instant.now()));

        mockMvc.perform(get(USER_TEMPLATE).with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(1))
                .andExpect(jsonPath("$.text.content").value(containsString("from the other replica")))
                .andExpect(jsonPath("$.latestVersion").value(1));

        // An editor opened before that edit, saving over it.
        Map<String, Object> stale = new HashMap<>();
        stale.put("html", html);
        stale.put("text", ownText("from an editor opened earlier"));
        stale.put("baseVersion", 0);
        mockMvc.perform(put(USER_TEMPLATE).with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(stale)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value(containsString("Version 1 was saved after version 0")));
        assertThat(versions.findByTemplateOrderByVersionDesc("expiring-user")).hasSize(1);

        // Made against what it now says, it is saved.
        stale.put("baseVersion", 1);
        mockMvc.perform(put(USER_TEMPLATE).with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(stale)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.latestVersion").value(2));
    }

    /** A change that cannot be audited is not made: the version and its record are one transaction. */
    @Test
    void anEditThatCannotBeAuditedIsNotSaved() {
        doThrow(new IllegalStateException("the audit trail could not be written"))
                .when(auditLog)
                .record(argThat(event -> event != null && "email-template.changed".equals(event.action())));

        assertThatThrownBy(() -> templates.save(EmailTemplate.EXPIRING_USER,
                        sources.packaged(EmailTemplate.EXPIRING_USER, Part.HTML), ownText("unaudited"), null, "ada"))
                .hasMessageContaining("audit trail");

        assertThat(versions.findByTemplateOrderByVersionDesc("expiring-user")).isEmpty();
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, Part.TEXT).content()).doesNotContain("unaudited");
    }

    @Test
    void theAuditCatalogueKnowsTheNewActions() {
        assertThat(com.winllc.certalert.audit.AuditActions.RECORDED).contains(
                "email-template.changed", "email-template.reverted", "email-template.reset",
                "email-template.test-sent");
    }

    // -------------------------------------------------------------------------------------

    private org.springframework.test.web.servlet.ResultActions save(String text, String note) throws Exception {
        Map<String, Object> body = new HashMap<>();
        body.put("html", sources.packaged(EmailTemplate.EXPIRING_USER, Part.HTML));
        body.put("text", text);
        if (note != null) {
            body.put("note", note);
        }
        return mockMvc.perform(put(USER_TEMPLATE).with(ADMIN).with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(body)));
    }

    private org.springframework.test.web.servlet.ResultActions preview(
            String template, Map<String, ?> body, RequestPostProcessor who) throws Exception {
        return mockMvc.perform(post(template + "/preview").with(who).with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(body)));
    }

    private org.springframework.mock.web.MockHttpServletResponse as(
            RequestPostProcessor who, MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request.with(who).with(csrf())).andReturn().getResponse();
    }

    private static int statusOf(org.springframework.mock.web.MockHttpServletResponse response) {
        return response.getStatus();
    }

    private static String ownText(String marker) {
        return "Hello [(${digest.recipientName})] (" + marker + ").\n\n" + OWN_WORDING + "\n";
    }

    private int audited(String action) {
        Integer count = jdbc.queryForObject(
                "select count(*) from audit_event where event_action = ? and seq > ?", Integer.class, action,
                auditedBefore);
        return count == null ? 0 : count;
    }

    private void seedOlive() {
        Instant now = Instant.now();
        DirectoryUser user = new DirectoryUser("uid=olive.templates,ou=people");
        user.setUid("olive.templates");
        user.setDisplayName("Olive Owner");
        user.refreshIdentifiers("olive@example.gov");
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", 0xE1A1L), "0E", "CN=olive@example.gov", "CN=Example CA",
                now.minus(Duration.ofDays(365)), now.plus(Duration.ofDays(4)), "SHA256withRSA", "SHA-256", "RSA",
                2048, null, now);
        certificate.updateStatus(CertificateStatus.EXPIRING_SOON, now);
        user.addCertificate(certificate);
        user.markSynced(now);
        user.refreshCertificateSummary();
        olive = users.save(user);
    }
}
