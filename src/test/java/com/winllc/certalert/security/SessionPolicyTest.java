package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.winllc.certalert.audit.SessionAudit;
import jakarta.servlet.http.HttpSessionEvent;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * The limit on how many sessions one person holds, with sessions in memory, under sign-ins and
 * session ends happening at the same moment: however they interleave, once they have settled
 * the person holds no more sessions than the limit.
 */
class SessionPolicyTest {

    private static final List<GrantedAuthority> READER = List.of(new SimpleGrantedAuthority("ROLE_USER"));

    private static final Authentication PAT = UsernamePasswordAuthenticationToken.authenticated(
            new DirectoryPrincipal("pat@example.gov", "Pat", 1L, "uid=pat,ou=people",
                    DirectoryPrincipal.AuthenticationMethod.LDAP, READER),
            null, READER);

    private static final Authentication QUINN = UsernamePasswordAuthenticationToken.authenticated(
            new DirectoryPrincipal("quinn@example.gov", "Quinn", 2L, "uid=quinn,ou=people",
                    DirectoryPrincipal.AuthenticationMethod.LDAP, READER),
            null, READER);

    private final AtomicLong ids = new AtomicLong();
    private SessionPolicy policy;
    private ExecutorService threads;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        EnsSecurityProperties properties = new EnsSecurityProperties();
        properties.getSession().setMaxPerUser(1);
        policy = new SessionPolicy(properties, mock(SessionAudit.class), Clock.systemUTC(),
                mock(ObjectProvider.class), mock(ObjectProvider.class));
        threads = Executors.newFixedThreadPool(4);
    }

    @AfterEach
    void stop() throws Exception {
        threads.shutdownNow();
        assertThat(threads.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
    }

    /**
     * Pat signs in, and again, while other sessions end all the while. Ending one swept every
     * person's empty list out of the register - including the one Pat's sign-in had just made
     * and not yet added to - so that sign-in was counted nowhere and never pushed out: Pat kept
     * it alongside the next one.
     */
    @Test
    void sessionsEndingAsPatSignsInDoNotLetPatOverTheLimit() throws Exception {
        AtomicBoolean done = new AtomicBoolean();
        Future<?> churn = threads.submit(() -> {
            while (!done.get()) {
                MockHttpSession quinns = session();
                signIn(quinns, QUINN);
                destroy(quinns);
            }
            return null;
        });
        try {
            for (int round = 0; round < 20_000; round++) {
                MockHttpSession first = session();
                MockHttpSession second = session();
                signIn(first, PAT);
                signIn(second, PAT);

                assertThat(Stream.of(first, second).filter(this::stillHeld).toList())
                        .as("the sessions Pat still holds after round %d", round)
                        .containsExactly(second);

                destroy(first);
                destroy(second);
            }
        } finally {
            done.set(true);
            churn.get(10, TimeUnit.SECONDS);
        }
    }

    /**
     * Pat signing in on four threads at once, thousands of times, with some of those sessions
     * ending as they go: once it settles, the last sign-in is the one session left.
     */
    @Test
    void manySignInsAtOnceLeaveOneSession() throws Exception {
        Set<MockHttpSession> all = ConcurrentHashMap.newKeySet();
        CyclicBarrier together = new CyclicBarrier(4);
        List<Future<?>> running = new ArrayList<>();
        for (int t = 0; t < 4; t++) {
            running.add(threads.submit(() -> {
                together.await();
                MockHttpSession previous = null;
                for (int i = 0; i < 2_000; i++) {
                    MockHttpSession next = session();
                    all.add(next);
                    signIn(next, PAT);
                    if (previous != null && i % 2 == 0) {
                        destroy(previous);
                        all.remove(previous);
                    }
                    previous = next;
                }
                return null;
            }));
        }
        for (Future<?> task : running) {
            task.get(60, TimeUnit.SECONDS);
        }
        MockHttpSession latest = session();
        signIn(latest, PAT);
        all.add(latest);

        assertThat(all.stream().filter(this::stillHeld).toList()).containsExactly(latest);
    }

    /**
     * A session that signs in again as somebody else stops counting against the first person:
     * once it ends, the first person's next sign-in is their only session, not one too many.
     * And signing in twice in the same session is one session, not two.
     */
    @Test
    void aSessionThatSignsInAsSomebodyElseStopsCountingForTheFirst() {
        EnsSecurityProperties properties = new EnsSecurityProperties();
        properties.getSession().setMaxPerUser(2);
        policy = new SessionPolicy(properties, mock(SessionAudit.class), Clock.systemUTC(),
                mockProvider(), mockProvider());

        MockHttpSession shared = session();
        signIn(shared, PAT);
        signIn(shared, QUINN);
        destroy(shared);

        MockHttpSession first = session();
        MockHttpSession second = session();
        signIn(first, PAT);
        signIn(first, PAT);
        signIn(second, PAT);

        assertThat(Stream.of(first, second).filter(this::stillHeld).toList())
                .containsExactly(first, second);
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> mockProvider() {
        return mock(ObjectProvider.class);
    }

    private MockHttpSession session() {
        return new MockHttpSession(null, "session-" + ids.incrementAndGet());
    }

    private void signIn(MockHttpSession session, Authentication who) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setSession(session);
        policy.signedInBy(request, who);
    }

    private void destroy(MockHttpSession session) {
        policy.sessionDestroyed(new HttpSessionEvent(session));
    }

    private boolean stillHeld(MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setSession(session);
        return policy.check(request, session, PAT) == null;
    }
}
