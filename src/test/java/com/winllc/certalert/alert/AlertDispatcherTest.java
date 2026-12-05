package com.winllc.certalert.alert;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.service.AuditService;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A channel that fails inside the transaction of the page that raised the alert must not
 * take that page down with it, and an alert from a page that never commits is not sent.
 */
@SpringBootTest
@ActiveProfiles("test")
class AlertDispatcherTest {

    private static final AtomicLong OWNERS = new AtomicLong(970_000);

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private AuditService audit;

    /** A channel that writes in whatever transaction it is given, and fails while doing so. */
    private final class Broken implements AlertNotifier {
        @Override
        public void send(CertificateAlert alert) {
            new TransactionTemplate(transactions).executeWithoutResult(status -> {
                throw new IllegalStateException("lock timeout");
            });
        }

        @Override
        public String channelName() {
            return "broken";
        }
    }

    private static final class Recording implements AlertNotifier {
        final List<CertificateAlert> sent = new CopyOnWriteArrayList<>();

        @Override
        public void send(CertificateAlert alert) {
            sent.add(alert);
        }

        @Override
        public String channelName() {
            return "recording";
        }
    }

    @Test
    void aChannelThatFailsInTheTransactionDoesNotRollTheCallerBack() {
        Recording recording = new Recording();
        AlertDispatcher dispatcher = new AlertDispatcher(List.of(new Broken(), recording), audit, transactions);
        CertificateAlert alert = alert();

        // Before, the broken channel marked the page's transaction rollback-only, and its
        // commit threw UnexpectedRollbackException - taking the "delivery failed" record
        // with it.
        new TransactionTemplate(transactions).executeWithoutResult(status -> dispatcher.dispatch(alert));

        assertThat(recording.sent).containsExactly(alert);
        assertThat(actions(alert)).containsExactlyInAnyOrder(AuditAction.ALERT_FAILED, AuditAction.ALERT_SENT);
    }

    @Test
    void anAlertFromAPageThatRollsBackIsNotSent() {
        Recording recording = new Recording();
        AlertDispatcher dispatcher = new AlertDispatcher(List.of(recording), audit, transactions);
        CertificateAlert alert = alert();

        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            dispatcher.dispatch(alert);
            status.setRollbackOnly();
        });

        assertThat(recording.sent).isEmpty();
        assertThat(actions(alert)).isEmpty();
    }

    @Test
    void anAlertRaisedOutsideATransactionIsSentStraightAway() {
        Recording recording = new Recording();
        AlertDispatcher dispatcher = new AlertDispatcher(List.of(recording), audit, transactions);
        CertificateAlert alert = alert();

        dispatcher.dispatch(alert);

        assertThat(recording.sent).containsExactly(alert);
        assertThat(actions(alert)).containsExactly(AuditAction.ALERT_SENT);
    }

    private List<AuditAction> actions(CertificateAlert alert) {
        return audit.history(OwnerType.SERVER, alert.ownerId(), PageRequest.of(0, 10)).stream()
                .map(AuditEvent::getAction)
                .toList();
    }

    private static CertificateAlert alert() {
        long owner = OWNERS.incrementAndGet();
        return new CertificateAlert(OwnerType.SERVER, owner, "server-" + owner, "cn=server-" + owner + ",dc=example",
                null, CertificateStatus.EXPIRING_SOON, Severity.WARNING, "CN=server-" + owner, "ab" + owner, "01",
                Instant.now().plusSeconds(86_400 * 10), 10L, Instant.now());
    }
}
