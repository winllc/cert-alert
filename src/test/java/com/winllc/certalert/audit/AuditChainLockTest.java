package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.winllc.certalert.repository.AuditDeliveryRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * AUD-9: the chain-head lock every audit writer takes as it commits. A transaction's own
 * changes reach the database before it asks for the lock, so two transactions changing the
 * same row cannot each hold what the other waits for; and a writer waiting for the lock gives
 * up after a while rather than waiting for ever behind a long holder. Run on PostgreSQL as well
 * (CERT_ALERT_TEST_POSTGRES_URL and SPRING_DATASOURCE_*), where the old code deadlocked and
 * where a lock wait had no limit.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuditChainLockTest {

    @Autowired
    private AuditLog audit;

    @Autowired
    private AuditStore store;

    @Autowired
    private AuditDeliveryRepository cursors;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    private final ExecutorService threads = Executors.newFixedThreadPool(2);

    private String output;

    @AfterEach
    void tearDown() {
        threads.shutdownNow();
        audit.headLockTimeout(AuditLog.HEAD_LOCK_TIMEOUT);
        if (output != null) {
            cursors.deleteById(output);
        }
    }

    private static AuditRecord event(String action) {
        return AuditRecord.of(AuditRecord.Category.SYSTEM, action).actor(AuditRecord.Actor.system("test"));
    }

    /**
     * The first transaction changes a row and leaves the change to be flushed as it commits; the
     * second changes the same row and flushes at once, holding the row's lock, and commits a
     * moment after the first has begun to. The first used to take the head lock and then flush,
     * waiting for the row; the second then waited for the head: a deadlock, which failed one of
     * them. Flushed before the lock, the first waits for the row with nothing held, and both commit.
     */
    @Test
    void twoTransactionsChangingOneRowBothCommitWithTheirEvents() throws Exception {
        output = "lock-order-" + System.nanoTime();
        cursors.save(new AuditDelivery(output, 0));
        TransactionTemplate transaction = new TransactionTemplate(transactions);
        CountDownLatch secondFlushed = new CountDownLatch(1);
        long head = store.headSeq();

        Future<?> first = threads.submit(() -> transaction.executeWithoutResult(status -> {
            cursors.findById(output).orElseThrow().failed("first", Instant.now());
            audit.record(event("test.lock-order.first"));
            await(secondFlushed);
        }));
        Future<?> second = threads.submit(() -> transaction.executeWithoutResult(status -> {
            cursors.findById(output).orElseThrow().failed("second", Instant.now());
            cursors.flush();
            secondFlushed.countDown();
            // The first is committing meanwhile, and waits for this row.
            sleep(500);
            audit.record(event("test.lock-order.second"));
        }));

        second.get(30, TimeUnit.SECONDS);
        first.get(30, TimeUnit.SECONDS);
        assertThat(store.after(head, 10)).extracting(StoredEvent::action)
                .containsExactlyInAnyOrder("test.lock-order.first", "test.lock-order.second");
        // The first committed last, with its change.
        assertThat(cursors.findById(output).orElseThrow().getLastError()).isEqualTo("first");
    }

    /** A writer behind a transaction holding the head lock fails after the timeout, and writes nothing. */
    @Test
    void aWriterWaitingForTheHeadLockGivesUpAfterTheTimeout() throws Exception {
        audit.headLockTimeout(Duration.ofSeconds(1));
        TransactionTemplate transaction = new TransactionTemplate(transactions);
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<?> holder = threads.submit(() -> transaction.executeWithoutResult(status -> {
            jdbc.queryForObject("select last_seq from audit_chain_head where id = 1 for update", Long.class);
            held.countDown();
            await(release);
        }));
        try {
            assertThat(held.await(10, TimeUnit.SECONDS)).isTrue();
            long head = store.headSeq();
            Future<?> waiter = threads.submit(() -> audit.record(event("test.lock-timeout")));
            long started = System.nanoTime();

            assertThatThrownBy(() -> waiter.get(15, TimeUnit.SECONDS))
                    .isInstanceOf(java.util.concurrent.ExecutionException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(10));
            release.countDown();
            holder.get(10, TimeUnit.SECONDS);
            assertThat(store.headSeq()).isEqualTo(head);
        } finally {
            release.countDown();
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(20, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out waiting");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
