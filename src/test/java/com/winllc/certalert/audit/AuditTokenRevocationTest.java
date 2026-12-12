package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.repository.AuditApiTokenRepository;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A pull that authenticates while an administrator revokes the same token must not bring the
 * token back (AUD-3). Recording the use used to rewrite the whole row as it was read - with
 * revoked_at still null - after the revocation had committed.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuditTokenRevocationTest {

    @Autowired
    private AuditTokens tokens;

    @Autowired
    private AuditApiTokenRepository repository;

    @Autowired
    private AuditLog audit;

    @Autowired
    private PlatformTransactionManager transactions;

    /** A clock that, the first time it is asked inside authenticate, revokes the token first. */
    private static final class RevokingClock extends Clock {
        private final Instant now;
        private final AtomicBoolean armed = new AtomicBoolean();
        private Runnable onFirstRead = () -> {};

        RevokingClock(Instant now) {
            this.now = now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            if (armed.compareAndSet(true, false)) {
                onFirstRead.run();
            }
            return now;
        }
    }

    @Test
    void aRevocationThatCommitsWhileAPullAuthenticatesStays() throws Exception {
        AuditTokens.Created created = tokens.create("revocation race", "root");
        Long id = created.token().getId();

        RevokingClock clock = new RevokingClock(Instant.now());
        AuditTokens pulling = new AuditTokens(repository, audit, clock);
        clock.onFirstRead = () -> {
            // The administrator, on another thread and in a transaction of their own.
            Thread admin = new Thread(() -> tokens.revoke(id, "root"));
            admin.start();
            try {
                admin.join(10_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        clock.armed.set(true);

        TransactionTemplate pull = new TransactionTemplate(transactions);
        pull.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        // The token was live when the pull read it, so this pull itself is let through.
        java.util.Optional<AuditApiToken> let = pull.execute(status -> pulling.authenticate(created.secret()));
        assertThat(let).isPresent();

        AuditApiToken after = repository.findById(id).orElseThrow();
        assertThat(after.isRevoked()).as("the token is still revoked").isTrue();
        assertThat(after.getRevokedBy()).isEqualTo("root");
        assertThat(tokens.authenticate(created.secret())).as("and the next pull is refused").isEmpty();
    }

    @Test
    void aUseIsRecordedAtMostOnceAMinute() {
        AuditTokens.Created created = tokens.create("use throttle", "root");
        Long id = created.token().getId();
        Instant start = Instant.parse("2026-01-01T00:00:00Z");
        Clock first = Clock.fixed(start, ZoneOffset.UTC);
        TransactionTemplate pull = new TransactionTemplate(transactions);

        pull.execute(status -> new AuditTokens(repository, audit, first).authenticate(created.secret()));
        assertThat(repository.findById(id).orElseThrow().getLastUsedAt()).isEqualTo(start);

        Clock later = Clock.fixed(start.plusSeconds(30), ZoneOffset.UTC);
        pull.execute(status -> new AuditTokens(repository, audit, later).authenticate(created.secret()));
        assertThat(repository.findById(id).orElseThrow().getLastUsedAt())
                .as("a second pull within the minute writes nothing")
                .isEqualTo(start);

        Clock muchLater = Clock.fixed(start.plusSeconds(90), ZoneOffset.UTC);
        pull.execute(status -> new AuditTokens(repository, audit, muchLater).authenticate(created.secret()));
        assertThat(repository.findById(id).orElseThrow().getLastUsedAt()).isEqualTo(start.plusSeconds(90));
    }
}
