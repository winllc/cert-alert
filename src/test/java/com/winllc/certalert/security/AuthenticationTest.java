package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.audit.AuthenticationAudit;
import com.winllc.certalert.audit.StoredEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.RevocationMethod;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.service.DirectorySyncService;
import com.winllc.certalert.support.EmbeddedDirectory;
import com.winllc.certalert.support.TestCertificates;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Both ways in: a client certificate the directory publishes, and a directory password for
 * a browser that presents none.
 */
@SpringBootTest(properties = {
    // A configuration written for an earlier release, which listed administrators by
    // address as well: the address is ignored, the uid and the DN still count.
    "cert-alert.security.admin-identifiers[0]=admin",
    "cert-alert.security.admin-identifiers[1]=admin@example.gov",
    "cert-alert.security.admin-identifiers[2]=" + AuthenticationTest.BOSS_DN
})
@ActiveProfiles("test")
class AuthenticationTest {

    private static EmbeddedDirectory directory;

    /** Synced once per class, whatever the shared database already holds under the same names. */
    private static boolean synced;

    /** Published by the directory for alice, so it authenticates her. */
    private static X509Certificate aliceCertificate;

    /** Never published, so it should not get in. */
    private static X509Certificate strangerCertificate;

    /** Published, but by a server: identifies a machine, not somebody who holds a session. */
    private static X509Certificate serverCertificate;

    /**
     * Can bind, and is never cached: not an icOrgPerson, so outside the sweep's filter - as
     * an account in a part of the tree the sweep does not read would be. Shares a common
     * name with the administrator and with somebody else the cache holds.
     */
    private static final String NEWCOMER_DN = "uid=ada.newcomer," + EmbeddedDirectory.PEOPLE_DN;

    /** Listed in admin-identifiers by the DN of their entry. */
    static final String BOSS_DN = "uid=boss," + EmbeddedDirectory.PEOPLE_DN;

    /**
     * Cached, with a certificate, and has set their own {@code mail} to the administrator's
     * address - which plenty of directories let a person do.
     */
    private static X509Certificate malloryCertificate;

    /** Never cached, and has done the same. */
    private static final String SELF_MAILER_DN = "uid=self.mailer," + EmbeddedDirectory.PEOPLE_DN;

    /** Also never cached, and called by the administrator's address. */
    private static final String NAMESAKE_DN = "uid=namesake," + EmbeddedDirectory.PEOPLE_DN;

    /** Published, and in date; each test that needs it revoked says so. */
    private static byte[] revocableCertificate;

    /** Published, and past its notAfter. */
    private static byte[] expiredCertificate;

    /** Published by two people: it names neither of them. */
    private static byte[] sharedCertificate;

    /** Published, and not valid for another week. */
    private static byte[] earlyCertificate;

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private DirectoryUserRepository userRepository;

    @Autowired
    private X509DirectoryUserDetailsService x509UserDetailsService;

    @Autowired
    private DirectoryPrincipalResolver resolver;

    @Autowired
    private CachedCertificateRepository certificateRepository;

    @Autowired
    private AuditStore auditStore;

    @Autowired
    private AuthenticationAudit authenticationAudit;

    private MockMvc mockMvc;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory();
        Instant now = Instant.now();

        byte[] alice = TestCertificates.der("alice@example.gov", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(365)));
        aliceCertificate = TestCertificates.certificateOf(alice);
        directory.addUser("alice", "Alice Archer", "alice@example.gov", alice);

        // The administrator, named in cert-alert.security.admin-identifiers for this profile.
        directory.addUser("admin", "Ada Admin", "admin@example.gov");
        // Somebody else of the same name, cached alongside.
        directory.addUser("ada.other", "Ada Admin", "ada.other@example.gov");
        directory.add(uncachedPerson(NEWCOMER_DN, "ada.newcomer", "Ada Admin"));
        directory.add(uncachedPerson(NAMESAKE_DN, "namesake", "admin@example.gov"));
        directory.addUser("boss", "Bo Ss", "boss@example.gov");

        byte[] mallory = TestCertificates.der("mallory@example.gov", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(365)));
        malloryCertificate = TestCertificates.certificateOf(mallory);
        directory.addUserWithExtraAttributes("mallory", "Mal Lory", "mallory@example.gov",
                java.util.Map.of("mail", List.of("admin@example.gov")), mallory);
        Entry selfMailer = uncachedPerson(SELF_MAILER_DN, "self.mailer", "Self Mailer");
        selfMailer.addAttribute(new Attribute("mail", "admin@example.gov"));
        directory.add(selfMailer);

        revocableCertificate = TestCertificates.der("revoked@example.gov", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(365)));
        directory.addUser("revoked", "Rev Oked", "revoked@example.gov", revocableCertificate);
        expiredCertificate = TestCertificates.expired("expired@example.gov", Duration.ofDays(2));
        directory.addUser("expired", "Ex Pired", "expired@example.gov", expiredCertificate);
        earlyCertificate = TestCertificates.der("early@example.gov", now.plus(Duration.ofDays(7)),
                now.plus(Duration.ofDays(365)));
        directory.addUser("early", "Ear Ly", "early@example.gov", earlyCertificate);

        sharedCertificate = TestCertificates.der("shared@example.gov", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(365)));
        directory.addUser("shared.reader", "Sha Red", "shared.reader@example.gov", sharedCertificate);
        directory.addUser("shared.boss", "Sha Red", "shared.boss@example.gov", sharedCertificate);

        byte[] server = TestCertificates.der("web01.example.gov", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(365)));
        serverCertificate = TestCertificates.certificateOf(server);
        directory.addServer("web01", "https://web01.example.gov", new String[] {"alice@example.gov"}, server);

        strangerCertificate = TestCertificates.certificate("stranger@elsewhere.gov",
                now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(365)));
    }

    private static Entry uncachedPerson(String dn, String uid, String commonName) {
        return new Entry(
                dn,
                new Attribute("objectClass", "top", "person", "organizationalPerson", "inetOrgPerson"),
                new Attribute("uid", uid),
                new Attribute("userPassword", "password"),
                new Attribute("cn", commonName),
                new Attribute("displayName", commonName),
                new Attribute("sn", "Person"));
    }

    @AfterAll
    static void stopDirectory() {
        if (directory != null) {
            directory.close();
        }
    }

    @DynamicPropertySource
    static void directoryProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.ldap.urls", () -> directory.url());
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
    }

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        // Once per class whatever the cache already holds, and again whenever a case here has
        // emptied it. The in-memory database is one database for the whole test JVM, and
        // another class caches an alice of its own under the same DN - with no certificate -
        // so "alice is cached" is not the same question as "this class's alice is cached",
        // and answering only the first leaves these cases depending on which class ran first.
        if (!synced || userRepository.findByDn("uid=alice," + EmbeddedDirectory.PEOPLE_DN).isEmpty()) {
            synced = true;
            syncService.syncUsers();
            syncService.syncServers();
        }
    }

    // --- nothing is open ---------------------------------------------------------------

    @Test
    void anAnonymousPageRequestIsSentToTheLoginForm() throws Exception {
        mockMvc.perform(get("/users"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void anAnonymousApiRequestIsRefusedRatherThanRedirected() throws Exception {
        // A table driven by fetch has no use for a login page in the response body.
        mockMvc.perform(post("/api/v1/datatables/users").with(csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist("Location"));
    }

    @Test
    void redirectsAreRelativeSoAProxyThatRenamesTheHostDoesNotBreakSigningIn() throws Exception {
        // The proxy reached this server as app:8080 and said so; the browser is at another origin. An
        // absolute redirect to http://app:8080/... is refused by form-action 'self' after the form posts.
        MockHttpSession session = (MockHttpSession) mockMvc.perform(get("/servers").header("Host", "app:8080")
                        .accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("/login"))
                .andReturn().getRequest().getSession(false);
        mockMvc.perform(post("/login").header("Host", "app:8080").session(session).with(csrf())
                        .param("username", "alice").param("password", "password"))
                .andExpect(redirectedUrl("/servers?continue"));
        mockMvc.perform(post("/login").header("Host", "app:8080").with(csrf())
                        .param("username", "alice").param("password", "password"))
                .andExpect(redirectedUrl("/"));
    }

    @Test
    void aSignInFormFromASessionThatHasEndedGoesBackToTheSignInPage() throws Exception {
        // The token on the form belongs to a session that is gone (timed out, the service restarted):
        // not processed, and the sign-in page again rather than a 403 at /login.
        mockMvc.perform(post("/login").param("username", "alice").param("password", "password"))
                .andExpect(redirectedUrl("/login?expired"))
                .andExpect(unauthenticated());
        mockMvc.perform(post("/login").param("username", "alice").param("password", "password")
                        .with(csrf().useInvalidToken()))
                .andExpect(redirectedUrl("/login?expired"))
                .andExpect(unauthenticated());
    }

    @Test
    void aStaleSignOutFormLeavesSomebodySignedInOnTheStartPage() throws Exception {
        // Sign-out needs its token too; without it nobody is signed out, but nor do they see a 403.
        MockHttpSession session = (MockHttpSession) mockMvc.perform(formLogin().user("alice").password("password"))
                .andExpect(authenticated())
                .andReturn().getRequest().getSession(false);
        mockMvc.perform(post("/logout").session(session).with(csrf().useInvalidToken()))
                .andExpect(redirectedUrl("/"));
        mockMvc.perform(get("/users").session(session)).andExpect(status().isOk());
    }

    @Test
    void otherRefusedTokensKeepTheir403() throws Exception {
        mockMvc.perform(post("/api/v1/sync/users").with(x509(aliceCertificate)).with(csrf().useInvalidToken()))
                .andExpect(status().isForbidden());
    }

    @Test
    void healthStaysOpenSoTheThingCanBeMonitored() throws Exception {
        mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    /**
     * OPS-8: with no roles configured, Spring Boot counted anybody signed in as authorized to
     * see the health details - which name the directory, the mail server and the audit sinks.
     */
    @Test
    void healthDetailsAreAnAdministratorsOnly() throws Exception {
        MockHttpSession reader = (MockHttpSession) mockMvc.perform(formLogin().user("alice").password("password"))
                .andReturn().getRequest().getSession(false);
        MockHttpSession admin = (MockHttpSession) mockMvc.perform(formLogin().user("admin").password("password"))
                .andReturn().getRequest().getSession(false);

        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.components")
                        .doesNotExist());
        mockMvc.perform(get("/actuator/health").session(reader))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.components")
                        .doesNotExist());
        mockMvc.perform(get("/actuator/health").session(admin))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.components")
                        .exists());
    }

    // --- X.509 -------------------------------------------------------------------------

    @Test
    void aCertificateTheDirectoryPublishesSignsThatPersonIn() throws Exception {
        mockMvc.perform(get("/users").with(x509(aliceCertificate)))
                .andExpect(status().isOk())
                .andExpect(authenticated().withUsername("alice@example.gov"));
    }

    @Test
    void aCertificateTheDirectoryDoesNotPublishIsRefused() throws Exception {
        // It is a perfectly valid certificate; it is simply not one of ours.
        mockMvc.perform(get("/users").with(x509(strangerCertificate)))
                .andExpect(unauthenticated());
    }

    @Test
    void aServersOwnCertificateDoesNotSignAnybodyIn() throws Exception {
        // Published by the directory, but it identifies a machine.
        mockMvc.perform(get("/users").with(x509(serverCertificate)))
                .andExpect(unauthenticated());
    }

    @Test
    void theCertificateIsMatchedByItsBytesNotItsName() {
        // Same subject as alice's, different key and serial: a name collision must not
        // authenticate, which is the whole reason for matching on the fingerprint.
        X509Certificate impostor = TestCertificates.certificate(
                "alice@example.gov", Instant.now().minus(Duration.ofDays(1)), Instant.now().plus(Duration.ofDays(30)));

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> x509UserDetailsService.loadUserDetails(
                        new PreAuthenticatedAuthenticationToken(
                                impostor.getSubjectX500Principal().getName(), impostor)))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void aCertificateHolderIsResolvedToTheirDirectoryEntry() {
        DirectoryPrincipal principal = (DirectoryPrincipal) x509UserDetailsService.loadUserDetails(
                new PreAuthenticatedAuthenticationToken(
                        aliceCertificate.getSubjectX500Principal().getName(), aliceCertificate));

        assertThat(principal.getDisplayName()).isEqualTo("Alice Archer");
        assertThat(principal.getDirectoryDn()).isEqualTo("uid=alice," + EmbeddedDirectory.PEOPLE_DN);
        assertThat(principal.getMethod()).isEqualTo(DirectoryPrincipal.AuthenticationMethod.X509);
        assertThat(principal.getAuthorities())
                .extracting(Object::toString)
                .containsExactly(DirectoryPrincipalResolver.ROLE_USER);
    }

    // --- a published certificate still has to be good --------------------------------

    /**
     * Revoked by its authority, still published by the directory - which keeps what it was
     * given. Refused, and recorded as an alert with the reason and the certificate.
     */
    @Test
    void aRevokedCertificateIsRefusedAndAudited() throws Exception {
        markRevocation(revocableCertificate, RevocationStatus.REVOKED);
        authenticationAudit.flush();
        long head = auditStore.headSeq();
        try {
            mockMvc.perform(get("/users").with(x509(TestCertificates.certificateOf(revocableCertificate))))
                    .andExpect(unauthenticated());
            authenticationAudit.flush();

            List<StoredEvent> refused = auditStore.after(head, 1000).stream()
                    .filter(event -> "auth.login".equals(event.action()))
                    .filter(event -> event.line().contains("\"reason\":\"certificate revoked\""))
                    .toList();
            assertThat(refused).hasSize(1);
            assertThat(refused.getFirst().line()).contains(
                    "\"outcome\":\"failure\"", "\"severity\":\"alert\"", "\"method\":\"x509\"",
                    "\"fingerprint\":\"" + TestCertificates.sha256(revocableCertificate) + "\"");
        } finally {
            markRevocation(revocableCertificate, RevocationStatus.NOT_CHECKED);
        }
    }

    /** The same certificate, before anybody revoked it, is fine: it is the revocation that refuses it. */
    @Test
    void theSameCertificateNotRevokedSignsIn() throws Exception {
        markRevocation(revocableCertificate, RevocationStatus.GOOD);
        mockMvc.perform(get("/users").with(x509(TestCertificates.certificateOf(revocableCertificate))))
                .andExpect(status().isOk())
                .andExpect(authenticated().withUsername("revoked@example.gov"));
    }

    @Test
    void anExpiredCertificateIsRefusedThoughTheDirectoryStillPublishesIt() {
        assertThatRefused(expiredCertificate, RefusedCertificateException.Reason.EXPIRED);
    }

    @Test
    void aCertificateNotYetValidIsRefused() {
        assertThatRefused(earlyCertificate, RefusedCertificateException.Reason.NOT_YET_VALID);
    }

    /**
     * The same certificate under two entries - a regular and a privileged account carrying
     * one card - leaves no way to tell which of them is holding it, so it signs in neither.
     */
    @Test
    void aCertificatePublishedByTwoPeopleIsRefused() throws Exception {
        assertThat(certificateRepository.findByFingerprint(TestCertificates.sha256(sharedCertificate)))
                .hasSize(2);
        assertThatRefused(sharedCertificate, RefusedCertificateException.Reason.AMBIGUOUS);
        mockMvc.perform(get("/users").with(x509(TestCertificates.certificateOf(sharedCertificate))))
                .andExpect(unauthenticated());
    }

    private void assertThatRefused(byte[] der, RefusedCertificateException.Reason reason) {
        X509Certificate certificate = TestCertificates.certificateOf(der);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> x509UserDetailsService.loadUserDetails(
                        new PreAuthenticatedAuthenticationToken(
                                certificate.getSubjectX500Principal().getName(), certificate)))
                .isInstanceOfSatisfying(RefusedCertificateException.class,
                        refused -> assertThat(refused.getReason()).isEqualTo(reason));
    }

    private void markRevocation(byte[] der, RevocationStatus status) {
        for (CachedCertificate cached : certificateRepository.findByFingerprint(TestCertificates.sha256(der))) {
            cached.recordRevocation(status, RevocationMethod.OCSP,
                    status == RevocationStatus.REVOKED ? Instant.now().minus(Duration.ofDays(1)) : null,
                    status == RevocationStatus.REVOKED ? "keyCompromise" : null, null, Instant.now());
            certificateRepository.save(cached);
        }
    }

    // --- LDAP fallback -----------------------------------------------------------------

    @Test
    void aDirectoryPasswordSignsSomebodyInWhenNoCertificateIsPresented() throws Exception {
        mockMvc.perform(formLogin().user("alice").password("password"))
                .andExpect(status().is3xxRedirection())
                .andExpect(authenticated().withUsername("alice@example.gov"));
    }

    @Test
    void theWrongPasswordIsRefused() throws Exception {
        mockMvc.perform(formLogin().user("alice").password("not-the-password"))
                .andExpect(unauthenticated())
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void anUnknownUsernameIsRefused() throws Exception {
        mockMvc.perform(formLogin().user("nobody").password("password")).andExpect(unauthenticated());
    }

    /**
     * Five failures in a row for one name are an alert. They are counted under the name typed -
     * the uid - and a person signs in as their address; signing in still starts the count
     * again, so one typo afterwards is not the fifth. Repeated failures are collapsed into one
     * event (AUD-5), but the first alert is written at once: had the count carried on, it
     * would be in the trail.
     */
    @Test
    void signingInStartsTheCountOfFailedPasswordsAgain() throws Exception {
        long head = auditStore.headSeq();
        for (int i = 0; i < 4; i++) {
            mockMvc.perform(formLogin().user("boss").password("not-the-password")).andExpect(unauthenticated());
        }
        mockMvc.perform(formLogin().user("boss").password("password"))
                .andExpect(authenticated().withUsername("boss@example.gov"));
        mockMvc.perform(formLogin().user("boss").password("not-the-password")).andExpect(unauthenticated());

        List<StoredEvent> failures = auditStore.after(head, 1000).stream()
                .filter(event -> "auth.login".equals(event.action()))
                .filter(event -> event.line().contains("\"outcome\":\"failure\"") && event.line().contains("\"boss\""))
                .toList();
        assertThat(failures).isNotEmpty();
        assertThat(failures).extracting(StoredEvent::severity).doesNotContain("alert");
    }

    @Test
    void someoneWhoSignsInWithAPasswordGetsTheSameIdentityAsWithACertificate() throws Exception {
        // Spring Security also records the factor used, so this checks the role is granted
        // rather than that it is the only authority present.
        mockMvc.perform(formLogin().user("alice").password("password"))
                .andExpect(authenticated()
                        .withUsername("alice@example.gov")
                        .withAuthentication(authentication -> assertThat(authentication.getAuthorities())
                                .extracting(GrantedAuthority::getAuthority)
                                .contains(DirectoryPrincipalResolver.ROLE_USER)));
    }

    /**
     * Signing in goes back to the page that asked for it, unless the person who signed in
     * may not read it - somebody else's administration page, left open when their session
     * ended - in which case they start at the beginning rather than on a 403.
     */
    @Test
    void signingInLandsOnAPageThatPersonMayRead() throws Exception {
        mockMvc.perform(signInFrom("/admin", "alice")).andExpect(redirectedUrl("/"));
        mockMvc.perform(signInFrom("/servers", "alice")).andExpect(redirectedUrl("/servers?continue"));
        mockMvc.perform(signInFrom("/admin", "admin")).andExpect(redirectedUrl("/admin?continue"));
    }

    /** Signing in with a password, from the sign-in page that asking for this page led to. */
    private MockHttpServletRequestBuilder signInFrom(String page, String username) throws Exception {
        MockHttpSession session = (MockHttpSession) mockMvc.perform(get(page).accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("/login"))
                .andReturn()
                .getRequest()
                .getSession(false);
        return post("/login").param("username", username).param("password", "password").session(session).with(csrf());
    }

    // --- a password signs in the entry it bound as --------------------------------------

    /**
     * Two people the cache holds under one common name, one of them the administrator, and
     * a third account of the same name that the cache has never seen. The sign-in search
     * covers more than the sweep does, so the third binds - and has to come out as
     * themselves, not as whichever of the others a lookup by name found first.
     */
    @Test
    void anAccountTheCacheDoesNotHoldIsNotTheCachedPersonOfTheSameName() throws Exception {
        assertThat(userRepository.findByIdentifier("ada admin")).hasSize(2);
        assertThat(userRepository.findByDn(NEWCOMER_DN)).isEmpty();

        mockMvc.perform(formLogin().user("ada.newcomer").password("password"))
                .andExpect(authenticated()
                        .withUsername("ada.newcomer")
                        .withAuthentication(authentication -> {
                            DirectoryPrincipal principal = (DirectoryPrincipal) authentication.getPrincipal();
                            assertThat(principal.getDirectoryUserId()).isNull();
                            assertThat(principal.getDirectoryDn()).isEqualTo(NEWCOMER_DN);
                            assertThat(authentication.getAuthorities())
                                    .extracting(GrantedAuthority::getAuthority)
                                    .contains(DirectoryPrincipalResolver.ROLE_USER)
                                    .doesNotContain(DirectoryPrincipalResolver.ROLE_ADMIN);
                        }));
    }

    /** And the cached one of the same name is themselves, not the administrator. */
    @Test
    void aCachedPersonSharingTheAdministratorsNameIsThemselves() throws Exception {
        mockMvc.perform(formLogin().user("ada.other").password("password"))
                .andExpect(authenticated()
                        .withUsername("ada.other@example.gov")
                        .withAuthentication(authentication -> assertThat(authentication.getAuthorities())
                                .extracting(GrantedAuthority::getAuthority)
                                .doesNotContain(DirectoryPrincipalResolver.ROLE_ADMIN)));
    }

    /**
     * A common name is whatever the entry says it is. One that happens to be an
     * administrator's address names nobody, and grants nothing.
     */
    @Test
    void aCommonNameThatIsAnAdministratorsIdentifierGrantsNothing() throws Exception {
        mockMvc.perform(formLogin().user("namesake").password("password"))
                .andExpect(authenticated()
                        .withUsername("namesake")
                        .withAuthentication(authentication -> {
                            DirectoryPrincipal principal = (DirectoryPrincipal) authentication.getPrincipal();
                            assertThat(principal.getDirectoryUserId()).isNull();
                            assertThat(authentication.getAuthorities())
                                    .extracting(GrantedAuthority::getAuthority)
                                    .doesNotContain(DirectoryPrincipalResolver.ROLE_ADMIN);
                        }));
    }

    /** The directory compares names without regard to case, so the lookup does too. */
    @Test
    void theCachedEntryIsFoundWhicheverWayItsNameIsCased() {
        assertThat(resolver.findByDn("UID=Alice,OU=People," + EmbeddedDirectory.BASE_DN.toUpperCase()))
                .get()
                .extracting(user -> user.getDn())
                .isEqualTo("uid=alice," + EmbeddedDirectory.PEOPLE_DN);
    }

    // --- roles -------------------------------------------------------------------------

    @Test
    void aReaderCannotTriggerASweepOfTheDirectory() throws Exception {
        mockMvc.perform(post("/api/v1/sync/users").with(x509(aliceCertificate)).with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    void anAdministratorCan() throws Exception {
        // The test profile lists the administrator by uid.
        // Accepted: it runs in the background, and the answer says where to ask after it.
        mockMvc.perform(post("/api/v1/sync/refresh").with(csrf())
                        .with(SecurityMockMvcRequestPostProcessors.user("admin@example.gov")
                                .roles("USER", "ADMIN")))
                .andExpect(status().isAccepted());
    }

    @Test
    void theAdminListGrantsTheRoleByUid() throws Exception {
        mockMvc.perform(formLogin().user("admin").password("password"))
                .andExpect(authenticated()
                        .withUsername("admin@example.gov")
                        .withAuthentication(authentication -> assertThat(authentication.getAuthorities())
                                .extracting(GrantedAuthority::getAuthority)
                                .contains(DirectoryPrincipalResolver.ROLE_ADMIN)));

        assertThat(userRepository
                        .findByIdentifier("admin@example.gov")
                        .stream()
                        .findFirst())
                .isPresent();
    }

    @Test
    void anAdministratorIsRecognisedBeforeTheDirectoryHasEverBeenScraped() throws Exception {
        // A fresh deployment has an empty cache. Roles have to come from the entry the
        // person just bound against, or nobody could trigger the first sync.
        userRepository.deleteAll();

        mockMvc.perform(formLogin().user("admin").password("password"))
                .andExpect(authenticated()
                        .withAuthentication(authentication -> assertThat(authentication.getAuthorities())
                                .extracting(GrantedAuthority::getAuthority)
                                .contains(DirectoryPrincipalResolver.ROLE_ADMIN)));
    }

    // --- administrator rights come from the DN or the uid, never an address ----------------

    /**
     * The 389 Directory Server default: a person may write their own {@code mail}. Setting
     * it to an administrator's address - which the configuration even lists - grants
     * nothing, by password or by certificate.
     */
    @Test
    void somebodyWhoSetsTheirMailToAnAdministratorsAddressIsNotOne() throws Exception {
        assertThat(userRepository.findByDn("uid=mallory," + EmbeddedDirectory.PEOPLE_DN))
                .get()
                .extracting(user -> user.getMail())
                .isEqualTo("admin@example.gov");

        mockMvc.perform(formLogin().user("mallory").password("password"))
                .andExpect(authenticated().withAuthentication(authentication -> {
                    assertThat(((DirectoryPrincipal) authentication.getPrincipal()).getDirectoryUserId()).isNotNull();
                    assertThat(authentication.getAuthorities())
                            .extracting(GrantedAuthority::getAuthority)
                            .contains(DirectoryPrincipalResolver.ROLE_USER)
                            .doesNotContain(DirectoryPrincipalResolver.ROLE_ADMIN);
                }));
        mockMvc.perform(post("/api/v1/sync/refresh").with(x509(malloryCertificate)).with(csrf()))
                .andExpect(status().isForbidden());
    }

    /** And the same for somebody the cache has never seen, judged by the entry they bound as. */
    @Test
    void anUncachedEntryWhoseMailIsAnAdministratorsAddressIsNotOne() throws Exception {
        mockMvc.perform(formLogin().user("self.mailer").password("password"))
                .andExpect(authenticated().withAuthentication(authentication -> {
                    assertThat(((DirectoryPrincipal) authentication.getPrincipal()).getDirectoryUserId()).isNull();
                    assertThat(authentication.getAuthorities())
                            .extracting(GrantedAuthority::getAuthority)
                            .contains(DirectoryPrincipalResolver.ROLE_USER)
                            .doesNotContain(DirectoryPrincipalResolver.ROLE_ADMIN);
                }));
    }

    /** Listed by the DN of their entry: an administrator, cached or not. */
    @Test
    void theDnOfAnEntryStillGrantsIt() throws Exception {
        mockMvc.perform(formLogin().user("boss").password("password"))
                .andExpect(authenticated().withAuthentication(authentication -> assertThat(
                                authentication.getAuthorities())
                        .extracting(GrantedAuthority::getAuthority)
                        .contains(DirectoryPrincipalResolver.ROLE_ADMIN)));

        userRepository.deleteAll();
        mockMvc.perform(formLogin().user("boss").password("password"))
                .andExpect(authenticated().withAuthentication(authentication -> {
                    assertThat(((DirectoryPrincipal) authentication.getPrincipal()).getDirectoryUserId()).isNull();
                    assertThat(authentication.getAuthorities())
                            .extracting(GrantedAuthority::getAuthority)
                            .contains(DirectoryPrincipalResolver.ROLE_ADMIN);
                }));
    }

    @Test
    void aReaderCannotReachTheManagementEndpoints() throws Exception {
        mockMvc.perform(get("/actuator/loggers").with(x509(aliceCertificate)))
                .andExpect(status().isForbidden());
    }
}
