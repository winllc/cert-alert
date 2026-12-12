package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.audit.AuthenticationAudit;
import com.winllc.certalert.audit.StoredEvent;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.service.DirectorySyncService;
import com.winllc.certalert.support.EmbeddedDirectory;
import com.winllc.certalert.support.TestCa;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * SEC-1: a certificate is matched to the cached copy of the directory, which keeps an entry
 * the directory deleted until a prune and knows nothing of a disabled or locked account. With
 * the standing check on - its default outside the tests - the directory itself is asked, and
 * such a person is refused at their next request, with an {@code auth.login} failure saying why.
 */
@SpringBootTest
@ActiveProfiles("test")
class SignInStandingTest {

    private static EmbeddedDirectory directory;
    private static TestCa ca;
    private static TestCa.Issued stays;
    private static TestCa.Issued leaves;
    private static TestCa.Issued locked;
    private static boolean synced;

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private AuditStore auditStore;

    @Autowired
    private AuthenticationAudit authenticationAudit;

    private MockMvc mockMvc;

    @BeforeAll
    static void start() {
        ca = new TestCa("Example Standing CA");
        directory = new EmbeddedDirectory();
        Instant now = Instant.now();
        stays = ca.issue("stays@example.gov", now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(300)), null, null);
        leaves = ca.issue("leaves@example.gov", now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(300)), null, null);
        locked = ca.issue("locked@example.gov", now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(300)), null, null);
        directory.addUser("stays", "Stays Here", "stays@example.gov", stays.der());
        directory.addUser("leaves", "Leaves Soon", "leaves@example.gov", leaves.der());
        directory.addUser("locked", "Locked Out", "locked@example.gov", locked.der());
    }

    @AfterAll
    static void stop() {
        directory.close();
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.ldap.urls", () -> directory.url());
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
        registry.add("cert-alert.security.sign-in.check-standing", () -> "true");
        registry.add("ens.x509.revocation", () -> "off");
    }

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        if (!synced) {
            syncService.syncUsers();
            synced = true;
        }
    }

    @Test
    void somebodyWhoStillStandsSignsIn() throws Exception {
        mockMvc.perform(get("/users").with(x509(stays.certificate(), ca.certificate())))
                .andExpect(authenticated().withUsername("stays@example.gov"));
        // The yes is remembered: asked again at once, still in.
        mockMvc.perform(get("/users").with(x509(stays.certificate(), ca.certificate())))
                .andExpect(authenticated().withUsername("stays@example.gov"));
    }

    @Test
    void somebodyDeletedFromTheDirectoryIsRefusedThoughTheCacheStillHasThem() throws Exception {
        String dn = "uid=leaves," + EmbeddedDirectory.PEOPLE_DN;
        directory.delete(dn);
        assertThat(users.findByDn(dn)).as("still cached: no sweep or prune has run").isPresent();
        authenticationAudit.flush();
        long head = auditStore.headSeq();

        mockMvc.perform(get("/users").with(x509(leaves.certificate(), ca.certificate())))
                .andExpect(unauthenticated());

        authenticationAudit.flush();
        assertThat(failures(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"outcome\":\"failure\"", "\"method\":\"x509\"", "\"reason\":\"directory entry gone\""));
    }

    @Test
    void somebodyLockedInTheDirectoryIsRefused() throws Exception {
        directory.modify("uid=locked," + EmbeddedDirectory.PEOPLE_DN, "nsAccountLock", "true");
        authenticationAudit.flush();
        long head = auditStore.headSeq();

        mockMvc.perform(get("/users").with(x509(locked.certificate(), ca.certificate())))
                .andExpect(unauthenticated());

        authenticationAudit.flush();
        assertThat(failures(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"method\":\"x509\"", "\"reason\":\"account disabled or locked in the directory\""));
    }

    private List<String> failures(long head) {
        return auditStore.after(head, 1000).stream()
                .filter(event -> "auth.login".equals(event.action()))
                .map(StoredEvent::line)
                .filter(line -> line.contains("\"outcome\":\"failure\""))
                .toList();
    }
}
