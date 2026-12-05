package com.winllc.certalert.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.audit.StoredEvent;
import com.winllc.certalert.security.EnsSecurityProperties;
import com.winllc.certalert.security.SessionPolicy;
import com.winllc.certalert.service.DirectorySyncService;
import com.winllc.certalert.support.EmbeddedDirectory;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.session.Session;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Sessions in the database ({@code cert-alert.session.store=jdbc}): they outlast the replica
 * that made them, and the session controls still hold - across replicas, which share only
 * the database.
 */
@SpringBootTest(properties = {
    "cert-alert.session.store=jdbc",
    "ENS_SESSION_IDLE_TIMEOUT=20m"
})
@ActiveProfiles("test")
class StoredSessionsTest {

    private static EmbeddedDirectory directory;
    private static boolean synced;
    private static java.security.cert.X509Certificate coraCertificate;

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private EnsSecurityProperties properties;

    @Autowired
    @SuppressWarnings("rawtypes")
    private FindByIndexNameSessionRepository sessions;

    /** Spring Session's filter as the application registers it. */
    @Autowired
    @org.springframework.beans.factory.annotation.Qualifier("storedSessionsFilter")
    private org.springframework.boot.web.servlet.FilterRegistrationBean<jakarta.servlet.Filter> sessionFilter;

    @Autowired
    private SessionSweeper sweeper;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private AuditStore auditStore;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory();
        directory.addUser("sam", "Sam Stored", "sam@example.gov");
        directory.addUser("admin", "Ada Admin", "ada@example.gov");
        Instant now = Instant.now();
        byte[] cora = com.winllc.certalert.support.TestCertificates.der(
                "cora@example.gov", now.minus(Duration.ofDays(30)), now.plus(Duration.ofDays(365)));
        coraCertificate = com.winllc.certalert.support.TestCertificates.certificateOf(cora);
        directory.addUser("cora", "Cora Certificate", "cora@example.gov", cora);
    }

    @AfterAll
    static void stopDirectory() {
        directory.close();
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
        if (!synced) {
            syncService.syncUsers();
            synced = true;
        }
    }

    @AfterEach
    void restore() {
        properties.getSession().setMaxPerUser(0);
        jdbc.update("DELETE FROM SPRING_SESSION");
    }

    /**
     * A replica: its own filter chain, and nothing in common with another but the database.
     * The request context comes after the session filter, as in the application, so what reads
     * the request from it (the audit trail) sees the stored session.
     */
    private MockMvc replica() {
        return MockMvcBuilders.webAppContextSetup(context)
                .addFilters(sessionFilter.getFilter(), new org.springframework.web.filter.RequestContextFilter())
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    /** A browser: the session cookie it was last given. */
    private static final class Browser {
        private Cookie cookie;

        MvcResult perform(MockMvc replica, MockHttpServletRequestBuilder request) throws Exception {
            if (cookie != null) {
                request.cookie(cookie);
            }
            MvcResult result = replica.perform(request).andReturn();
            remember(result.getResponse());
            return result;
        }

        void remember(MockHttpServletResponse response) {
            Cookie given = response.getCookie("SESSION");
            if (given != null) {
                cookie = given;
            }
        }

        String sessionId() {
            return new String(Base64.getDecoder().decode(cookie.getValue()));
        }
    }

    private Browser signIn(MockMvc replica) throws Exception {
        return signIn(replica, "sam");
    }

    private Browser signIn(MockMvc replica, String uid) throws Exception {
        Browser browser = new Browser();
        MvcResult login = replica.perform(formLogin().user(uid).password("password")).andReturn();
        browser.remember(login.getResponse());
        assertThat(browser.cookie).as("a SESSION cookie").isNotNull();
        // The first signed-in request is where the session policy takes it on.
        assertThat(browser.perform(replica, get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(200);
        return browser;
    }

    @Test
    void aSessionIsServedByAnotherReplica() throws Exception {
        Browser browser = signIn(replica());

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class)).isEqualTo(1);
        assertThat(browser.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus())
                .isEqualTo(200);
        Session stored = sessions.findById(browser.sessionId());
        assertThat(stored).isNotNull();
        assertThat((Object) stored.getAttribute(SessionPolicy.SIGNED_IN_AT)).isInstanceOf(Instant.class);
        // Its stored expiry is a little beyond the idle limit, which the policy enforces itself.
        assertThat(stored.getMaxInactiveInterval()).isEqualTo(Duration.ofMinutes(25));
    }

    @Test
    void overTheLimitTheOldestSessionEndsWhicheverReplicaServesIt() throws Exception {
        properties.getSession().setMaxPerUser(1);
        long head = auditStore.headSeq();
        Browser first = signIn(replica());
        Browser second = signIn(replica());

        assertThat(first.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(401);
        assertThat(second.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(200);
        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"reason\":\"concurrent\""));
    }

    @Test
    void anIdleSessionIsRefusedAndRecordedOnItsNextRequest() throws Exception {
        Browser browser = signIn(replica());
        long head = auditStore.headSeq();
        Session stored = sessions.findById(browser.sessionId());
        stored.setAttribute("com.winllc.certalert.security.SessionPolicy.lastSeen", Instant.now().minus(Duration.ofMinutes(21)));
        save(stored);

        assertThat(browser.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(401);
        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"reason\":\"idle\""));
    }

    /** When the session was last used is written at most every half minute, not by every request. */
    @Test
    void whenASessionWasLastUsedIsNotWrittenByEveryRequest() throws Exception {
        Browser browser = signIn(replica());
        Object first = sessions.findById(browser.sessionId()).getAttribute(LAST_SEEN);

        assertThat(browser.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(200);
        assertThat((Object) sessions.findById(browser.sessionId()).getAttribute(LAST_SEEN)).isEqualTo(first);

        Session stored = sessions.findById(browser.sessionId());
        stored.setAttribute(LAST_SEEN, Instant.now().minus(Duration.ofSeconds(31)));
        save(stored);
        assertThat(browser.perform(replica(), get("/api/v1/stats/users")).getResponse().getStatus()).isEqualTo(200);
        assertThat((Instant) sessions.findById(browser.sessionId()).getAttribute(LAST_SEEN))
                .isAfter(Instant.now().minus(Duration.ofSeconds(5)));
    }

    private static final String LAST_SEEN = "com.winllc.certalert.security.SessionPolicy.lastSeen";

    /**
     * A page's requests that find its session over its idle limit together - here on several
     * replicas - end it once and record it once, not once each.
     */
    @Test
    void requestsFindingASessionIdleTogetherRecordItOnce() throws Exception {
        Browser browser = signIn(replica());
        long head = auditStore.headSeq();
        Session stored = sessions.findById(browser.sessionId());
        stored.setAttribute(LAST_SEEN, Instant.now().minus(Duration.ofMinutes(21)));
        save(stored);

        int together = 6;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(together);
        try {
            java.util.concurrent.CyclicBarrier start = new java.util.concurrent.CyclicBarrier(together);
            List<java.util.concurrent.Future<Integer>> answers = new java.util.ArrayList<>();
            for (int i = 0; i < together; i++) {
                MockMvc replica = replica();
                answers.add(pool.submit(() -> {
                    start.await();
                    return replica.perform(get("/api/v1/stats/users").cookie(browser.cookie))
                            .andReturn().getResponse().getStatus();
                }));
            }
            for (java.util.concurrent.Future<Integer> answer : answers) {
                assertThat(answer.get(60, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(401);
            }
        } finally {
            pool.shutdownNow();
        }

        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line).contains("\"reason\":\"idle\""));
        assertThat(sessions.findById(browser.sessionId())).isNull();
    }

    @Test
    void anExpiredSessionIsClearedAndRecordedAsIdle() throws Exception {
        Browser browser = signIn(replica());
        long head = auditStore.headSeq();
        jdbc.update("UPDATE SPRING_SESSION SET EXPIRY_TIME = ? WHERE SESSION_ID = ?",
                Instant.now().minus(Duration.ofMinutes(1)).toEpochMilli(), browser.sessionId());

        assertThat(sweeper.sweepOnce()).isEqualTo(1);

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class)).isZero();
        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"reason\":\"idle\""));
    }

    /**
     * A signed-in session is cleared, and recorded as idle, a little before its stored expiry
     * - minutes past its idle limit by then. Spring Session deletes a session it finds expired
     * when a request asks for it, unrecorded: one that came back after its stored expiry but
     * before the sweep went missing from the trail. A session nobody signed in to keeps its
     * whole time.
     */
    @Test
    void aSignedInSessionIsClearedAndRecordedAheadOfItsStoredExpiry() throws Exception {
        Browser browser = signIn(replica());
        long head = auditStore.headSeq();
        long soon = Instant.now().plus(Duration.ofSeconds(60)).toEpochMilli();
        jdbc.update("UPDATE SPRING_SESSION SET EXPIRY_TIME = ? WHERE SESSION_ID = ?", soon, browser.sessionId());
        jdbc.update("INSERT INTO SPRING_SESSION (PRIMARY_ID, SESSION_ID, CREATION_TIME, LAST_ACCESS_TIME, "
                + "MAX_INACTIVE_INTERVAL, EXPIRY_TIME) VALUES (?, ?, ?, ?, ?, ?)",
                java.util.UUID.randomUUID().toString(), "not-signed-in", soon, soon, 900, soon);

        assertThat(sweeper.sweepOnce()).isEqualTo(1);

        assertThat(sessions.findById(browser.sessionId())).isNull();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION WHERE SESSION_ID = 'not-signed-in'",
                Integer.class)).isEqualTo(1);
        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"reason\":\"idle\""));
    }

    /**
     * Sessions nobody signed in to - a visit to the sign-in page makes one - are cleared in
     * bulk, and a pass keeps going while there are more: more than one batch's worth of them
     * goes in one sweep, so a steady stream of them cannot outpace it.
     */
    @Test
    void manySessionsNobodySignedInToAreClearedInOneSweep() throws Exception {
        Browser browser = signIn(replica());
        long head = auditStore.headSeq();
        long expired = Instant.now().minus(Duration.ofMinutes(1)).toEpochMilli();
        jdbc.update("UPDATE SPRING_SESSION SET EXPIRY_TIME = ? WHERE SESSION_ID = ?", expired, browser.sessionId());
        List<Object[]> rows = new java.util.ArrayList<>();
        for (int i = 0; i < 1_200; i++) {
            String id = java.util.UUID.randomUUID().toString();
            rows.add(new Object[] {id, java.util.UUID.randomUUID().toString(), expired, expired, 900, expired});
        }
        jdbc.batchUpdate("INSERT INTO SPRING_SESSION (PRIMARY_ID, SESSION_ID, CREATION_TIME, LAST_ACCESS_TIME, "
                + "MAX_INACTIVE_INTERVAL, EXPIRY_TIME) VALUES (?, ?, ?, ?, ?, ?)", rows);

        assertThat(sweeper.sweepOnce()).isEqualTo(1_201);

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class)).isZero();
        assertThat(expiries(head)).singleElement().satisfies(line -> assertThat(line)
                .contains("\"reason\":\"idle\""));
    }

    /**
     * An API token is shown once, in the response that created it, and kept nowhere else:
     * not in the stored session (every attribute read back through the JDBC repository and
     * its allow-list, and serialised again), not in a cookie. A request with the token gets
     * no session at all.
     */
    @Test
    void anApiTokenIsNeverKeptInTheStoredSession() throws Exception {
        MockMvc replica = replica();
        Browser browser = signIn(replica, "admin");
        MvcResult created = browser.perform(replica, post(com.winllc.certalert.api.ApiTokenAdminController.PATH)
                .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .content("{\"name\":\"stored session\",\"scopes\":[\"certificates:read\"]}"));
        assertThat(created.getResponse().getStatus()).isEqualTo(201);
        String token = created.getResponse().getContentAsString().replaceAll(".*\"secret\":\"([^\"]+)\".*", "$1");
        assertThat(token).startsWith("cat_");

        // Read back from the database, through the same allow-list every replica uses.
        Session stored = sessions.findById(browser.sessionId());
        assertThat(stored).isNotNull();
        for (String name : stored.getAttributeNames()) {
            Object value = stored.getAttribute(name);
            assertThat(String.valueOf(value)).as(name).doesNotContain(token);
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
            try (java.io.ObjectOutputStream out = new java.io.ObjectOutputStream(bytes)) {
                out.writeObject(value);
            }
            assertThat(bytes.toString(java.nio.charset.StandardCharsets.ISO_8859_1)).as(name).doesNotContain(token);
        }
        // The raw rows too, attribute bytes and all.
        List<byte[]> raw = jdbc.queryForList("SELECT ATTRIBUTE_BYTES FROM SPRING_SESSION_ATTRIBUTES", byte[].class);
        assertThat(raw).noneMatch(bytes -> new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1).contains(token));

        // A request with the token makes no session.
        int before = jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class);
        MvcResult read = replica.perform(get("/api/v1/certificates").header("Authorization", "Bearer " + token)).andReturn();
        assertThat(read.getResponse().getStatus()).isEqualTo(200);
        assertThat(read.getResponse().getCookie("SESSION")).isNull();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class)).isEqualTo(before);
    }

    /**
     * Requests that arrive together on one session - a page's own requests, a second tab -
     * each write what the session did not have when they read it: the session policy's
     * first-request attributes, a CSRF token. They are written as one row per attribute,
     * and the second request to add the same one used to fail on its primary key
     * ("duplicate key value violates unique constraint spring_session_attributes_pk").
     */
    @Test
    void requestsArrivingTogetherOnOneSessionAllSucceed() throws Exception {
        int together = 8;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(together);
        try {
            for (int round = 0; round < 5; round++) {
                MvcResult login = replica().perform(formLogin().user("sam").password("password")).andReturn();
                Cookie cookie = login.getResponse().getCookie("SESSION");
                assertThat(cookie).as("a SESSION cookie").isNotNull();
                java.util.concurrent.CyclicBarrier start = new java.util.concurrent.CyclicBarrier(together);
                List<java.util.concurrent.Future<Integer>> answers = new java.util.ArrayList<>();
                for (int i = 0; i < together; i++) {
                    MockMvc replica = replica();
                    answers.add(pool.submit(() -> {
                        start.await();
                        return replica.perform(get("/api/v1/stats/users").cookie(cookie))
                                .andReturn().getResponse().getStatus();
                    }));
                }
                for (java.util.concurrent.Future<Integer> answer : answers) {
                    assertThat(answer.get(60, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(200);
                }
                jdbc.update("DELETE FROM SPRING_SESSION");
            }
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * A client certificate signs in on every request, so a certificate holder's session is
     * taken on by the request that made it - a page, whose own requests then follow it all at
     * once - and keeps its id. Those requests each used to give it a new one, and whichever
     * was written last left its own on the session: the browser, holding whichever cookie
     * came back last, was often left with an id the session no longer had, and started
     * afresh (another sign-in, the consent banner again). Here every cookie handed out still
     * finds the session, and the certificate signed in once.
     */
    @Test
    void aCertificateHoldersPageAndItsRequestsAtOnceKeepOneWorkingSession() throws Exception {
        int together = 8;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(together);
        try {
            for (int round = 0; round < 3; round++) {
                long head = auditStore.headSeq();
                // The page: it makes the session (its CSRF token), and hands out the cookie.
                MvcResult page = replica().perform(get("/users")
                                .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(coraCertificate)))
                        .andReturn();
                assertThat(page.getResponse().getStatus()).isEqualTo(200);
                Cookie first = page.getResponse().getCookie("SESSION");
                assertThat(first).as("a SESSION cookie").isNotNull();
                assertThat((Object) sessions.findById(idOf(first)).getAttribute(SessionPolicy.SIGNED_IN_AT))
                        .as("taken on by the request that made it").isInstanceOf(Instant.class);

                // Its own requests, all at once.
                java.util.concurrent.CyclicBarrier start = new java.util.concurrent.CyclicBarrier(together);
                List<java.util.concurrent.Future<MockHttpServletResponse>> answers = new java.util.ArrayList<>();
                for (int i = 0; i < together; i++) {
                    MockMvc replica = replica();
                    answers.add(pool.submit(() -> {
                        start.await();
                        return replica.perform(get("/api/v1/stats/users").cookie(first)
                                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(coraCertificate)))
                                .andReturn().getResponse();
                    }));
                }
                List<Cookie> handedOut = new java.util.ArrayList<>(List.of(first));
                for (java.util.concurrent.Future<MockHttpServletResponse> answer : answers) {
                    MockHttpServletResponse response = answer.get(60, java.util.concurrent.TimeUnit.SECONDS);
                    assertThat(response.getStatus()).isEqualTo(200);
                    if (response.getCookie("SESSION") != null) {
                        handedOut.add(response.getCookie("SESSION"));
                    }
                }

                // Whichever cookie the browser kept, it still finds the one session.
                assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM SPRING_SESSION", Integer.class)).isEqualTo(1);
                for (Cookie cookie : handedOut) {
                    assertThat(sessions.findById(idOf(cookie))).as("the session behind " + idOf(cookie)).isNotNull();
                    MockHttpServletResponse next = replica().perform(get("/users").cookie(cookie)
                                    .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(coraCertificate)))
                            .andReturn().getResponse();
                    assertThat(next.getStatus()).isEqualTo(200);
                    assertThat(next.getCookie("SESSION")).as("no new session for " + idOf(cookie)).isNull();
                }
                assertThat(auditStore.after(head, 1000).stream().filter(event -> "auth.login".equals(event.action())))
                        .as("one sign-in").hasSize(1);
                jdbc.update("DELETE FROM SPRING_SESSION");
            }
        } finally {
            pool.shutdownNow();
        }
    }

    private static String idOf(Cookie cookie) {
        return new String(Base64.getDecoder().decode(cookie.getValue()));
    }

    /**
     * What a page is made of neither reads nor writes the stored session: a page's dozen
     * asset requests each read it and wrote its row back, all at once - with a certificate,
     * signing in on each of them as well.
     */
    @Test
    void assetRequestsLeaveTheStoredSessionAlone() throws Exception {
        MockMvc replica = replica();
        MvcResult page = replica.perform(get("/users")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(coraCertificate)))
                .andReturn();
        Cookie cookie = page.getResponse().getCookie("SESSION");
        long head = auditStore.headSeq();
        jdbc.update("UPDATE SPRING_SESSION SET LAST_ACCESS_TIME = 1");

        for (String asset : List.of("/js/session-timeout.js", "/css/app.css", "/webjars/jquery/jquery.min.js")) {
            MockHttpServletResponse served = replica.perform(get(asset).cookie(cookie)
                            .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(coraCertificate)))
                    .andReturn().getResponse();
            assertThat(served.getStatus()).as(asset).isEqualTo(200);
            assertThat(served.getCookie("SESSION")).as(asset).isNull();
        }

        assertThat(jdbc.queryForObject("SELECT LAST_ACCESS_TIME FROM SPRING_SESSION", Long.class)).isEqualTo(1L);
        assertThat(auditStore.after(head, 1000)).isEmpty();
    }

    /**
     * The same attribute added to one session by two requests at once - here, two copies of
     * it read before either was written - is written by both: the later one wins.
     */
    @Test
    @SuppressWarnings("unchecked")
    void anAttributeAddedByTwoRequestsAtOnceIsWrittenByBoth() throws Exception {
        Browser browser = signIn(replica());
        Session first = sessions.findById(browser.sessionId());
        Session second = sessions.findById(browser.sessionId());
        first.setAttribute("added.together", "first");
        second.setAttribute("added.together", "second");

        save(first);
        save(second);

        assertThat((Object) sessions.findById(browser.sessionId()).getAttribute("added.together")).isEqualTo("second");
    }

    /**
     * A session another request ended while this one used it - a sign-out, a session pushed
     * out, the sweeper - cannot be saved (on PostgreSQL, the attributes' foreign key refuses
     * what this request added). That is logged and dropped, once: Spring Session saves a
     * request's session as its response is committed, again as it ends, and again for an error
     * page, and each of those used to try the same changes again and fail again.
     */
    @Test
    void aSessionEndedUnderARequestIsTriedOnceAndDroppedQuietly() throws Exception {
        Browser browser = signIn(replica());
        java.util.concurrent.atomic.AtomicInteger saves = new java.util.concurrent.atomic.AtomicInteger();
        SessionStoreConfig.SavedOnce<Session> savedOnce = new SessionStoreConfig.SavedOnce<>(failing(saves,
                new org.springframework.dao.DataIntegrityViolationException("spring_session_attributes_fk")));
        Session session = savedOnce.findById(browser.sessionId());
        jdbc.update("DELETE FROM SPRING_SESSION");
        session.setAttribute("added.after.it.ended", "value");

        savedOnce.save(session);
        savedOnce.save(session);
        savedOnce.save(session);

        assertThat(saves).hasValue(1);
    }

    /** Any other failure is thrown - once, not again for the same changes. */
    @Test
    void aSessionThatCannotBeSavedFailsOnce() throws Exception {
        Browser browser = signIn(replica());
        java.util.concurrent.atomic.AtomicInteger saves = new java.util.concurrent.atomic.AtomicInteger();
        SessionStoreConfig.SavedOnce<Session> savedOnce = new SessionStoreConfig.SavedOnce<>(failing(saves,
                new org.springframework.dao.QueryTimeoutException("slow")));
        Session session = savedOnce.findById(browser.sessionId());
        session.setAttribute("added", "value");

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> savedOnce.save(session))
                .isInstanceOf(org.springframework.dao.QueryTimeoutException.class);
        savedOnce.save(session);
        savedOnce.save(session);

        assertThat(saves).hasValue(1);
    }

    /** The stored sessions, but every save fails with {@code failure}. */
    @SuppressWarnings("unchecked")
    private org.springframework.session.SessionRepository<Session> failing(
            java.util.concurrent.atomic.AtomicInteger saves, RuntimeException failure) {
        return new org.springframework.session.SessionRepository<>() {
            @Override
            public Session createSession() {
                return (Session) sessions.createSession();
            }

            @Override
            public void save(Session session) {
                saves.incrementAndGet();
                throw failure;
            }

            @Override
            public Session findById(String id) {
                return sessions.findById(id);
            }

            @Override
            public void deleteById(String id) {
                sessions.deleteById(id);
            }
        };
    }

    @SuppressWarnings("unchecked")
    private void save(Session session) {
        sessions.save(session);
    }

    private List<String> expiries(long head) {
        return auditStore.after(head, 1000).stream()
                .filter(event -> "auth.session-expired".equals(event.action()))
                .map(StoredEvent::line)
                .toList();
    }
}
