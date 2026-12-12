package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import java.time.Duration;
import java.time.Instant;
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

/**
 * The shared layout: a bar grouped into the inventory and an Administration menu, the current
 * page marked, the tables' filters folded behind a button with a column chooser beside them,
 * one main action per page, and a details page that leads with its summary.
 *
 * <p>What is folded away is still in the page - these check that it is there, and that the
 * button that opens it says what it controls; the axe-core scan (a11yTest) checks the rest.
 */
@SpringBootTest
@ActiveProfiles("test")
class LayoutTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private com.winllc.certalert.service.ProjectService projectService;

    @Autowired
    private DirectoryServerRepository servers;

    private MockMvc mockMvc;
    private Long userId;

    @BeforeEach
    void seed() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        servers.deleteAll();
        users.deleteAll();

        Instant now = Instant.now();
        DirectoryUser alice = new DirectoryUser("uid=alice,ou=people");
        alice.setUid("alice");
        alice.setDisplayName("Alice Archer");
        alice.refreshIdentifiers("alice@example.gov");
        alice.addCertificate(new CachedCertificate(
                String.format("%064x", 42L), "01", "CN=alice@example.gov", "CN=Example CA",
                now.minus(Duration.ofDays(365)), now.plus(Duration.ofDays(200)),
                "SHA256withRSA", "SHA-256", "RSA", 2048, null, now));
        alice.markSynced(now);
        alice.refreshCertificateSummary();
        userId = users.save(alice).getId();
    }

    @Test
    void theBarGroupsAdministrationAndMarksTheCurrentPage() throws Exception {
        String page = page("/users", admin());
        assertThat(page)
                .contains("id=\"navbar-admin-toggle\"", "href=\"/admin/integrations\"", "href=\"/admin/audit\"")
                // The page being looked at, said to a screen reader as well as drawn.
                .containsPattern("href=\"/users\"\\s+aria-current=\"page\"")
                .doesNotContainPattern("href=\"/servers\"\\s+aria-current=\"page\"");
        // The administration pages mark the menu that holds them.
        assertThat(page("/admin/audit", admin()))
                .containsPattern("href=\"/admin/audit\"\\s+aria-current=\"page\"");
    }

    @Test
    void aReaderIsNotOfferedTheAdministrationMenu() throws Exception {
        assertThat(page("/users", reader()))
                .doesNotContain("id=\"navbar-admin-toggle\"", "href=\"/admin/audit\"", "href=\"/admin/integrations\"");
    }

    @Test
    void theTablesFoldTheirFiltersBehindAButtonThatSaysSo() throws Exception {
        for (String path : new String[] {"/users", "/servers", "/certificates"}) {
            assertThat(page(path, admin()))
                    .as(path)
                    .containsPattern("id=\"filters-toggle\"[^>]*aria-expanded=\"false\"[^>]*aria-controls=\"filter-panel\"")
                    .contains("class=\"collapse\" id=\"filter-panel\"", "id=\"applied-filters\"",
                            "id=\"column-chooser\"", "type=\"search\"");
        }
        // The filters are all still there, folded.
        assertThat(page("/users", admin()))
                .contains("id=\"cert-state\"", "id=\"show-expired\"", "id=\"within-days\"", "id=\"poc-name\"",
                        "data-chip-off=\"Expired hidden\"");
    }

    @Test
    void theSweepIsTheMainActionOnTheDirectoryPagesAndNowhereElse() throws Exception {
        for (String path : new String[] {"/users", "/servers", "/certificates", "/admin"}) {
            assertThat(page(path, admin())).as(path).contains("id=\"sync-now\"");
        }
        for (String path : new String[] {"/admin/audit", "/admin/integrations", "/pqc"}) {
            assertThat(page(path, admin())).as(path).doesNotContain("id=\"sync-now\"");
        }
    }

    @Test
    void formsForMakingSomethingAreFoldedUntilWanted() throws Exception {
        assertThat(page("/admin/integrations", admin()))
                .containsPattern("aria-expanded=\"false\"\\s+aria-controls=\"api-token-panel\"")
                .contains("class=\"collapse\" id=\"api-token-panel\"", "id=\"api-token-form\"",
                        "class=\"collapse\" id=\"webhook-panel\"", "id=\"webhook-form\"");
        assertThat(page("/admin", admin()))
                .contains("class=\"collapse\" id=\"attribute-form-panel\"", "id=\"attribute-form\"");
        assertThat(page("/pqc", admin()))
                .containsPattern("aria-expanded=\"false\"\\s+aria-controls=\"pqc-policy-panel\"")
                .contains("class=\"collapse\" id=\"pqc-policy-panel\"", "id=\"pqc-policy-form\"");
        // A reader is offered neither the button nor the form.
        assertThat(page("/certificates", reader()))
                .doesNotContain("id=\"report-new\"", "id=\"report-form\"");
        assertThat(page("/pqc", reader()))
                .doesNotContain("pqc-policy-panel", "id=\"pqc-policy-form\"");
    }

    @Test
    void thePostQuantumPageIsOnTheBarAndFoldsItsFilters() throws Exception {
        String page = page("/pqc", reader());
        assertThat(page)
                .containsPattern("href=\"/pqc\"\\s+aria-current=\"page\"")
                .containsPattern("id=\"pqc-filters-toggle\"[^>]*aria-expanded=\"false\"[^>]*aria-controls=\"pqc-filter-panel\"")
                .contains("class=\"collapse\" id=\"pqc-filter-panel\"", "id=\"pqc-applied-filters\"")
                // The sources every value was read from, folded but there.
                .contains("class=\"collapse\" id=\"pqc-sources\"", "https://doi.org/10.6028/NIST.IR.8547");
        assertThat(page("/users", reader())).contains("href=\"/pqc\"");
        // On a details page, the readiness card follows the certificates it is about.
        String details = page("/users/" + userId, reader());
        assertThat(details.indexOf("<h2 class=\"card-title\">Certificates</h2>"))
                .isLessThan(details.indexOf("id=\"pqc-readiness\""));
        assertThat(details.indexOf("id=\"pqc-readiness\""))
                .isLessThan(details.indexOf("id=\"directory-entry\""));
    }

    @Test
    void aDetailsPageLeadsWithItsSummaryAndKeepsTheDirectoryRecordForLater() throws Exception {
        String page = page("/users/" + userId, reader());
        assertThat(page).contains("id=\"entry-summary\"", "Certificates published", "First to expire");
        assertThat(page.indexOf("id=\"entry-summary\""))
                .isLessThan(page.indexOf("<h2 class=\"card-title\">Certificates</h2>"));
        assertThat(page.indexOf("<h2 class=\"card-title\">Certificates</h2>"))
                .isLessThan(page.indexOf("id=\"directory-entry\""));
        // The fingerprint is in the page, behind a button that says whether it is open.
        assertThat(page)
                .contains(String.format("%064x", 42L), "SHA256withRSA")
                .containsPattern("aria-expanded=\"false\"\\s+data-bs-target=\"#cert-more-0\"\\s+aria-controls=\"cert-more-0\"")
                .contains("class=\"collapse\" id=\"cert-more-0\"");
    }

    /**
     * DataTables is loaded by the pages that build a table and no others, and its minified build;
     * the changelog badge, whose script asks the connector's status, is left out while the
     * connector is off.
     */
    @Test
    void onlyThePagesWithATableLoadDataTables() throws Exception {
        for (String path : List.of("/users", "/servers", "/pqc", "/users/" + userId)) {
            assertThat(page(path, admin())).as(path)
                    .contains("/webjars/datatables/js/dataTables.min.js", "/webjars/datatables/js/dataTables.bootstrap5.min.js")
                    .doesNotContain("/webjars/datatables/js/dataTables.js");
        }
        for (String path : List.of("/certificates", "/admin", "/admin/audit", "/admin/integrations", "/notifications")) {
            assertThat(page(path, admin())).as(path)
                    .contains("/webjars/jquery/jquery.min.js", "/js/sync.js")
                    .doesNotContain("/webjars/datatables/js/");
        }
        assertThat(page("/users", admin())).doesNotContain("id=\"changelog-status\"");
    }

    @Test
    void projectChangesAreOfferedOnlyToThoseWhoMayMakeThem() throws Exception {
        Long project = projectService.create("Layout " + System.nanoTime(), null, "root").getId();
        projectService.addMember(project, users.findByDn("uid=alice,ou=people").orElseThrow().getId());

        // Administrators may (contact-editors is ADMIN by default).
        assertThat(page("/projects", admin()))
                .contains("id=\"project-new\"", "id=\"project-create-card\"", "data-editable=\"true\"");
        assertThat(page("/projects/" + project, admin()))
                .contains("id=\"project-user-input\"", "id=\"project-server-input\"", "project-remove-user");

        // A reader and an auditor may not: no button that only leads to a refusal (FE-3).
        for (RequestPostProcessor who : List.of(reader(), auditor())) {
            assertThat(page("/projects", who))
                    .doesNotContain("id=\"project-new\"", "id=\"project-create-card\"")
                    .contains("data-editable=\"false\"");
            assertThat(page("/projects/" + project, who))
                    .doesNotContain("id=\"project-user-input\"", "id=\"project-server-input\"",
                            "project-remove-user", "Find a person below");
        }
    }

    private String page(String path, RequestPostProcessor who) throws Exception {
        return mockMvc.perform(get(path).with(who))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private RequestPostProcessor admin() {
        return SecurityMockMvcRequestPostProcessors.user("root").roles("USER", "ADMIN");
    }

    private RequestPostProcessor reader() {
        return SecurityMockMvcRequestPostProcessors.user("reader").roles("USER");
    }

    private RequestPostProcessor auditor() {
        return SecurityMockMvcRequestPostProcessors.user("auditor").roles("USER", "AUDITOR");
    }
}
