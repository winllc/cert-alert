package com.winllc.certalert.alert;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.service.AuditService;
import jakarta.persistence.EntityManager;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * NOTIFY-3: delivering an alert must not need a second database connection while the
 * transaction that raised it still holds its first. Delivery used to run in the commit
 * callback, where the committed transaction still holds its connection, and each channel
 * opened a transaction of its own on another: two job threads committing alerts at once, on
 * a pool of two, each held one connection and waited for the other's, until the pool's
 * timeout failed both deliveries - recorded as failed, and never retried.
 */
@SpringBootTest(properties = {
    "spring.datasource.hikari.maximum-pool-size=2",
    "spring.datasource.hikari.minimum-idle=0",
    "spring.datasource.hikari.connection-timeout=2000"
})
@ActiveProfiles("test")
class AlertDeliveryPoolTest {

    private static final AtomicLong OWNERS = new AtomicLong(980_000);

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private AuditService audit;

    @Autowired
    private EntityManager entityManager;

    /** A channel that writes, as three of the real ones do, in the transaction it is given. */
    private final class Writing implements AlertNotifier {
        final List<CertificateAlert> sent = new CopyOnWriteArrayList<>();

        @Override
        public void send(CertificateAlert alert) {
            entityManager.createNativeQuery("select 1").getSingleResult();
            sent.add(alert);
        }

        @Override
        public String channelName() {
            return "writing";
        }
    }

    @Test
    void twoThreadsCommittingAlertsAtOnceOnAPoolOfTwoDeliverBoth() throws Exception {
        Writing channel = new Writing();
        AlertDispatcher dispatcher = new AlertDispatcher(List.of(channel), audit, transactions);
        CertificateAlert first = alert();
        CertificateAlert second = alert();
        CyclicBarrier together = new CyclicBarrier(2);

        ExecutorService jobs = Executors.newFixedThreadPool(2);
        try {
            List<Future<?>> pages = List.of(
                    jobs.submit(() -> page(dispatcher, first, together)),
                    jobs.submit(() -> page(dispatcher, second, together)));
            for (Future<?> page : pages) {
                page.get(30, TimeUnit.SECONDS);
            }
            assertThat(dispatcher.awaitDelivered(Duration.ofSeconds(30))).isTrue();
        } finally {
            jobs.shutdownNow();
            dispatcher.stopDelivery();
        }

        assertThat(channel.sent).containsExactlyInAnyOrder(first, second);
        assertThat(actions(first)).containsExactly(AuditAction.ALERT_SENT);
        assertThat(actions(second)).containsExactly(AuditAction.ALERT_SENT);
    }

    /** A page: holds a connection, raises its alert, and commits alongside the other. */
    private void page(AlertDispatcher dispatcher, CertificateAlert alert, CyclicBarrier together) {
        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            entityManager.createNativeQuery("select 1").getSingleResult();
            dispatcher.dispatch(alert);
            try {
                together.await(10, TimeUnit.SECONDS);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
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
