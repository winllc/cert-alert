package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.security.DirectoryPrincipal;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Repeated password failures for one name are raised as an alert, and a successful sign-in
 * starts the count again - whichever name the failures were counted under. They are counted
 * under the name as typed, which is the uid; the person signs in as their address.
 *
 * <p>Each test has names of its own: the count is held by the shared context's bean.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuthenticationAuditTest {

    private static final List<GrantedAuthority> READER = List.of(new SimpleGrantedAuthority("ROLE_USER"));

    @Autowired
    private AuthenticationAudit authenticationAudit;

    @Autowired
    private AuditStore auditStore;

    @Autowired
    private DirectoryUserRepository users;

    /** A cached person a test added to the shared database, removed again after it. */
    private Long saved;

    @AfterEach
    void cleanUp() {
        RequestContextHolder.resetRequestAttributes();
        if (saved != null) {
            users.deleteById(saved);
        }
    }

    @Test
    void signingInWithThePasswordStartsTheCountAgainForTheNameTyped() {
        long head = auditStore.headSeq();
        failTimes("sec8.typist", AuthenticationAudit.REPEATED_FAILURES - 1);

        // Typed as the uid, with stray spaces the form's filter trims; named by their address.
        MockHttpServletRequest form = new MockHttpServletRequest("POST", "/login");
        form.addParameter("username", " Sec8.Typist ");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(form));
        succeed(UsernamePasswordAuthenticationToken.authenticated(
                person("sec8.typist@example.gov", null, DirectoryPrincipal.AuthenticationMethod.LDAP), null, READER));
        RequestContextHolder.resetRequestAttributes();

        failTimes("sec8.typist", 1);
        assertThat(lastFailure(head, "sec8.typist").severity()).isNotEqualTo("alert");
        assertThat(lastFailure(head, "sec8.typist").line()).doesNotContain("recentFailures");
    }

    /** Failing the password and then signing in with a certificate: nothing was typed, so the uid. */
    @Test
    void signingInAnotherWayStartsTheCountAgainForTheUid() {
        DirectoryUser user = new DirectoryUser("uid=sec8.holder,ou=people");
        user.setUid("sec8.holder");
        user.setIcEmail("sec8.holder@example.gov");
        user.refreshIdentifiers("sec8.holder@example.gov");
        user.markSynced(Instant.now());
        Long id = saved = users.save(user).getId();
        long head = auditStore.headSeq();
        failTimes("sec8.holder", AuthenticationAudit.REPEATED_FAILURES - 1);

        succeed(new PreAuthenticatedAuthenticationToken(
                person("sec8.holder@example.gov", id, DirectoryPrincipal.AuthenticationMethod.X509), null, READER));

        failTimes("sec8.holder", 1);
        assertThat(lastFailure(head, "sec8.holder").severity()).isNotEqualTo("alert");
    }

    /** A sign-in clears only its own names: not one put in a request it happens to come with. */
    @Test
    void somebodyElsesSignInLeavesTheCountAlone() {
        long head = auditStore.headSeq();
        failTimes("sec8.target", AuthenticationAudit.REPEATED_FAILURES - 1);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/users");
        request.addParameter("username", "sec8.target");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        succeed(new PreAuthenticatedAuthenticationToken(
                person("sec8.other@example.gov", null, DirectoryPrincipal.AuthenticationMethod.X509), null, READER));
        RequestContextHolder.resetRequestAttributes();

        failTimes("sec8.target", 1);
        StoredEvent last = lastFailure(head, "sec8.target");
        assertThat(last.severity()).isEqualTo("alert");
        assertThat(last.line()).contains("\"recentFailures\":" + AuthenticationAudit.REPEATED_FAILURES);
    }

    private void failTimes(String typed, int times) {
        for (int i = 0; i < times; i++) {
            authenticationAudit.failed(new AuthenticationFailureBadCredentialsEvent(
                    UsernamePasswordAuthenticationToken.unauthenticated(typed, "not-the-password"),
                    new BadCredentialsException("Bad credentials")));
        }
    }

    private void succeed(Authentication authentication) {
        authenticationAudit.succeeded(new AuthenticationSuccessEvent(authentication));
    }

    private static DirectoryPrincipal person(String username, Long id, DirectoryPrincipal.AuthenticationMethod method) {
        return new DirectoryPrincipal(username, username, id, null, method, READER);
    }

    private StoredEvent lastFailure(long head, String typed) {
        List<StoredEvent> failures = auditStore.after(head, 1000).stream()
                .filter(event -> "auth.login".equals(event.action()))
                .filter(event -> event.line().contains("\"outcome\":\"failure\""))
                .filter(event -> event.line().contains("\"" + typed + "\""))
                .toList();
        assertThat(failures).as("failures recorded for " + typed).isNotEmpty();
        return failures.getLast();
    }
}
