package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.repository.AuditSpecifications;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * AUD-7: what is typed into the audit searches is looked for as typed. The terms went into
 * LIKE patterns as they were, so an {@code _} or a {@code %} in one was a wildcard. A DN as
 * LDAP writes it - {@code cn=Smith\, John} - was already found as written (Hibernate turns off
 * the backslash escape H2 and PostgreSQL would otherwise apply, with {@code escape ''}), and is
 * checked here so that escaping the wildcards keeps it so.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuditSearchTermsTest {

    @Autowired
    private AuditLog audit;

    @Autowired
    private AuditStore store;

    @Autowired
    private AuditEventRepository repository;

    /** A change to a server, by whoever, recorded as the entry histories record one. */
    private void recordAbout(String dn, String actor) {
        AuditEvent entry = AuditEvent.about(new AuditEvent.SubjectRef(OwnerType.SERVER, 77L, dn, "web"),
                        AuditAction.CONTACT_ADDED, "Added a contact", Instant.now())
                .by(actor);
        audit.record(AuditLog.entry(entry));
    }

    private List<String> subjects(String term) {
        return repository.findAll(AuditSpecifications.subjectLike(term)).stream()
                .map(AuditEvent::getSubjectDn).toList();
    }

    private List<String> actors(String term) {
        return repository.findAll(AuditSpecifications.actorLike(term)).stream().map(AuditEvent::getActor).toList();
    }

    /** The audit log page's filters (AuditQuery), on actor or on target. */
    private List<AuditEvent> logged(String actor, String target) {
        return store.search(new AuditQuery(null, null, null, null, null, null, actor, target, null, null), 0, 50)
                .getContent();
    }

    @Test
    void aDnWithAnEscapedCommaIsFoundAsWritten() {
        String run = Long.toString(System.nanoTime());
        String dn = "cn=Smith\\, John " + run + ",ou=servers";
        recordAbout(dn, "alice");

        // The entry histories and the administration page's entry table...
        assertThat(subjects("cn=Smith\\, John " + run)).containsExactly(dn);
        // ... and the audit log's target filter.
        assertThat(logged(null, "cn=Smith\\, John " + run)).extracting(AuditEvent::getTargetId).containsExactly(dn);
        // An unescaped comma is not the escaped one stored.
        assertThat(subjects("cn=Smith, John " + run)).isEmpty();
    }

    @Test
    void anUnderscoreOrAPercentIsThatCharacterAndNotAWildcard() {
        String run = Long.toString(System.nanoTime());
        recordAbout("cn=a_c" + run + ",ou=servers", "svc_one" + run);
        recordAbout("cn=abc" + run + ",ou=servers", "svcxone" + run);
        recordAbout("cn=100%" + run + ",ou=servers", "x");
        recordAbout("cn=1000" + run + ",ou=servers", "x");

        assertThat(subjects("a_c" + run)).containsExactly("cn=a_c" + run + ",ou=servers");
        assertThat(subjects("100%" + run)).containsExactly("cn=100%" + run + ",ou=servers");
        assertThat(actors("svc_one" + run)).containsExactly("svc_one" + run);
        assertThat(logged("svc_one" + run, null)).extracting(AuditEvent::getActorId).containsExactly("svc_one" + run);
        assertThat(logged(null, "a_c" + run)).extracting(AuditEvent::getTargetId)
                .containsExactly("cn=a_c" + run + ",ou=servers");
        // The escape character itself is an ordinary character to search for, too.
        recordAbout("cn=wow!" + run + ",ou=servers", "x");
        assertThat(subjects("wow!" + run)).containsExactly("cn=wow!" + run + ",ou=servers");
    }
}
