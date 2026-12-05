package com.winllc.certalert.cluster;

import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import javax.sql.DataSource;
import net.javacrumbs.shedlock.core.LockConfiguration;
import net.javacrumbs.shedlock.core.LockProvider;
import net.javacrumbs.shedlock.core.SimpleLock;
import net.javacrumbs.shedlock.provider.jdbctemplate.JdbcTemplateLockProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * One run of a job at a time, across every replica: a lock per job, held in the database
 * ({@code shedlock}, see V21).
 *
 * <p>Every scheduled job takes its lock before it runs, and so does the same job started by
 * hand, so "Sync directory" pressed while the nightly sweep is running stands down rather
 * than sweeping alongside it - on this replica or another. A job that finds its lock held
 * does nothing and says so.
 *
 * <p>The lock is renewed while the job runs, so a sweep of a large directory that outlasts
 * {@code cert-alert.cluster.lock-at-most-for} keeps it; a replica that dies holding one
 * releases it once that has passed. The database's clock decides, not the replicas', so
 * replicas whose clocks disagree still agree on who holds what.
 *
 * <p>A renewal can fail: the database fails over, or the renewal is held up past the lock's
 * end and another replica takes it. The job holding it is then no longer alone, and is told
 * so: long jobs call {@link #ensureHeld()} between pages and batches, and stop with a
 * {@link LockLostException} rather than carry on alongside a second run of the same job.
 *
 * <p>Not reentrant: a job that asks for a lock it already holds is refused it, as any other
 * caller would be.
 */
@Component
public class JobLocks {

    private static final Logger log = LoggerFactory.getLogger(JobLocks.class);

    private static final Duration MINIMUM = Duration.ofSeconds(30);

    /** The locks the current thread holds, innermost last: what {@link #ensureHeld()} asks about. */
    private static final ThreadLocal<Deque<Held>> HELD = ThreadLocal.withInitial(ArrayDeque::new);

    private final LockProvider provider;
    private final Duration lockAtMostFor;
    private final Duration scheduledAtLeastFor;
    private final ScheduledExecutorService renewals = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "job-lock-renewal");
        thread.setDaemon(true);
        return thread;
    });

    @Autowired
    public JobLocks(DataSource dataSource, ClusterProperties properties) {
        this(dataSource, properties, MINIMUM);
    }

    /** With a shorter floor on how long a lock lasts between renewals, for a test. */
    JobLocks(DataSource dataSource, ClusterProperties properties, Duration minimum) {
        this.lockAtMostFor = properties.getLockAtMostFor().compareTo(minimum) < 0
                ? minimum
                : properties.getLockAtMostFor();
        Duration atLeast = properties.getScheduledLockAtLeastFor();
        this.scheduledAtLeastFor = atLeast == null || atLeast.isNegative() ? Duration.ZERO : atLeast;
        JdbcTemplateLockProvider jdbc = new JdbcTemplateLockProvider(JdbcTemplateLockProvider.Configuration.builder()
                .withJdbcTemplate(new JdbcTemplate(dataSource))
                .withTableName("shedlock")
                .usingDbTime()
                .build());
        this.provider = jdbc;
    }

    /** The job's lock was lost while it ran: another replica may be running it now. */
    public static final class LockLostException extends IllegalStateException {
        public LockLostException(String job) {
            super("The lock on " + job + " could not be renewed and may now be held by another replica; "
                    + "this run stopped rather than run alongside another");
        }
    }

    /**
     * Stops the calling job if a lock it holds has been lost. Cheap - no database - so a job
     * can ask between every page. Does nothing on a thread holding no lock.
     *
     * @throws LockLostException where one has been lost
     */
    public static void ensureHeld() {
        for (Held held : HELD.get()) {
            if (held.lost) {
                throw new LockLostException(held.name);
            }
        }
    }

    /**
     * Runs the work if nobody else is running the job named, on this replica or any other.
     *
     * @return what it returned, or empty where the job was already running and this did
     *     nothing (a job that returns null also comes back empty)
     */
    public <T> Optional<T> runExclusively(String job, Supplier<T> work) {
        return runExclusively(job, Duration.ZERO, work);
    }

    /**
     * A scheduled run: as {@link #runExclusively(String, Runnable)}, and the lock is then held
     * for {@code cert-alert.cluster.scheduled-lock-at-least-for} from when it was taken, however
     * soon the job finished - so a replica whose schedule fires a little later does not run the
     * same firing again.
     */
    public boolean runScheduled(String job, Runnable work) {
        return runExclusively(job, scheduledAtLeastFor, () -> {
            work.run();
            return Boolean.TRUE;
        }).isPresent();
    }

    private <T> Optional<T> runExclusively(String job, Duration atLeastFor, Supplier<T> work) {
        Duration atMost = atLeastFor.compareTo(lockAtMostFor) >= 0 ? atLeastFor.plus(lockAtMostFor) : lockAtMostFor;
        Optional<SimpleLock> lock = provider.lock(new LockConfiguration(Instant.now(), job, atMost, atLeastFor));
        if (lock.isEmpty()) {
            log.info("Not running {}: it is already running", job);
            return Optional.empty();
        }
        Held held = new Held(job, lock.get(), atMost, atLeastFor);
        Deque<Held> mine = HELD.get();
        mine.addLast(held);
        try {
            return Optional.ofNullable(work.get());
        } finally {
            mine.removeLastOccurrence(held);
            if (mine.isEmpty()) {
                HELD.remove();
            }
            held.release();
        }
    }

    /** Whether the work ran: for work that returns nothing. */
    public boolean runExclusively(String job, Runnable work) {
        return runExclusively(job, () -> {
            work.run();
            return Boolean.TRUE;
        }).isPresent();
    }

    @PreDestroy
    void stop() {
        renewals.shutdownNow();
    }

    /**
     * One lock while its job runs: renewed at half its length, for as long as the job runs.
     *
     * <p>What ShedLock's own keep-alive does, except that a renewal that fails is not
     * forgotten. A renewal the database refuses means somebody else has the lock; one that
     * throws - the database is failing over - is tried again at the next renewal, and the
     * lock counts as lost only once it has run out unrenewed, which is when another replica
     * may take it.
     */
    private final class Held {

        private final String name;
        private final Duration atMost;
        private final Duration period;
        private final ScheduledFuture<?> renewal;
        private SimpleLock lock;
        private Duration atLeastLeft;
        private Instant until;
        private boolean finished;
        private volatile boolean lost;

        Held(String name, SimpleLock lock, Duration atMost, Duration atLeastFor) {
            this.name = name;
            this.lock = lock;
            this.atMost = atMost;
            this.atLeastLeft = atLeastFor;
            this.until = Instant.now().plus(atMost);
            this.period = atMost.dividedBy(2);
            this.renewal = renewals.scheduleAtFixedRate(
                    this::renew, period.toMillis(), period.toMillis(), TimeUnit.MILLISECONDS);
        }

        private synchronized void renew() {
            if (finished || lost) {
                return;
            }
            Instant now = Instant.now();
            atLeastLeft = atLeastLeft.minus(period);
            if (atLeastLeft.isNegative()) {
                atLeastLeft = Duration.ZERO;
            }
            try {
                Optional<SimpleLock> extended = lock.extend(atMost, atLeastLeft);
                if (extended.isPresent()) {
                    lock = extended.get();
                    until = now.plus(atMost);
                    return;
                }
                lose("the database no longer has it as this replica's");
            } catch (RuntimeException e) {
                if (!now.isBefore(until)) {
                    lose("it could not be renewed before it ran out: " + e);
                } else {
                    log.warn("Could not renew the lock on {}; trying again in {}s: {}",
                            name, period.toSeconds(), e.toString());
                }
            }
        }

        private void lose(String why) {
            lost = true;
            renewal.cancel(false);
            log.error("Lost the lock on {}: {}. The job stops at its next page rather than run alongside "
                    + "another replica's run", name, why);
        }

        synchronized void release() {
            finished = true;
            renewal.cancel(false);
            if (lost) {
                // Not ours to release any more: it may be another replica's by now.
                return;
            }
            try {
                lock.unlock();
            } catch (RuntimeException e) {
                // Released when lock-at-most-for passes instead.
                log.warn("Could not release the lock on {}: {}", name, e.getMessage());
            }
        }
    }
}
