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
 * {@link LockLostException} rather than carry on alongside a second run of the same job. A
 * renewal that throws is tried again within seconds rather than a period later, and every
 * statement on the lock table has a timeout, so a renewal cannot hang unnoticed; and
 * {@link #ensureHeld()} also stops a job whose lock has run out by this replica's clock,
 * whether or not a renewal has said so yet.
 *
 * <p>Not reentrant: a job that asks for a lock it already holds is refused it, as any other
 * caller would be.
 */
@Component
public class JobLocks {

    private static final Logger log = LoggerFactory.getLogger(JobLocks.class);

    private static final Duration MINIMUM = Duration.ofSeconds(30);

    /** The longest a statement on the lock table may take before it counts as failed. */
    private static final Duration STATEMENT_TIMEOUT = Duration.ofSeconds(15);

    /** How soon a renewal that threw is tried again, at most. */
    private static final Duration RETRY = Duration.ofSeconds(5);

    /** Allowance, at most, for the database's clock and this replica's disagreeing. */
    private static final Duration SKEW = Duration.ofSeconds(30);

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
        this(jdbcProvider(dataSource, atMostFor(properties, minimum)), properties, minimum);
    }

    /** Over a lock provider of a test's own, to make renewals fail or hang. */
    JobLocks(LockProvider provider, ClusterProperties properties, Duration minimum) {
        this.lockAtMostFor = atMostFor(properties, minimum);
        Duration atLeast = properties.getScheduledLockAtLeastFor();
        this.scheduledAtLeastFor = atLeast == null || atLeast.isNegative() ? Duration.ZERO : atLeast;
        this.provider = provider;
    }

    private static Duration atMostFor(ClusterProperties properties, Duration minimum) {
        return properties.getLockAtMostFor().compareTo(minimum) < 0 ? minimum : properties.getLockAtMostFor();
    }

    /**
     * The lock table, read and written by the database's clock, with a timeout on every
     * statement. Without one, a renewal over a connection the network has black-holed waits
     * for ever - PostgreSQL's driver has no socket timeout by default - and while it waits no
     * renewal fails, and nothing tells the job the lock has run out.
     */
    private static LockProvider jdbcProvider(DataSource dataSource, Duration lockAtMostFor) {
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);
        // Well inside the time a renewal has before the lock runs out.
        Duration timeout = min(STATEMENT_TIMEOUT, lockAtMostFor.dividedBy(8));
        jdbc.setQueryTimeout((int) Math.max(1, timeout.toSeconds()));
        return new JdbcTemplateLockProvider(JdbcTemplateLockProvider.Configuration.builder()
                .withJdbcTemplate(jdbc)
                .withTableName("shedlock")
                .usingDbTime()
                .build());
    }

    private static Duration min(Duration a, Duration b) {
        return a.compareTo(b) <= 0 ? a : b;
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
        Instant now = Instant.now();
        for (Held held : HELD.get()) {
            // Lost, or run out by this replica's clock - less an allowance for the database's
            // disagreeing - with no renewal through. The renewal may be the thing that is stuck.
            if (held.lost || !now.isBefore(held.until.minus(held.skew))) {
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
        return runExclusively(job, Duration.ZERO, work, false);
    }

    /**
     * As {@link #runExclusively(String, Supplier)}, for a loop that asks every few seconds:
     * finding the job running on another replica is what it expects there, and is logged at
     * DEBUG rather than said every time it asks.
     */
    public <T> Optional<T> runExclusivelyQuietly(String job, Supplier<T> work) {
        return runExclusively(job, Duration.ZERO, work, true);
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
        }, false).isPresent();
    }

    private <T> Optional<T> runExclusively(String job, Duration atLeastFor, Supplier<T> work, boolean quietly) {
        Duration atMost = atLeastFor.compareTo(lockAtMostFor) >= 0 ? atLeastFor.plus(lockAtMostFor) : lockAtMostFor;
        Optional<SimpleLock> lock = provider.lock(new LockConfiguration(Instant.now(), job, atMost, atLeastFor));
        if (lock.isEmpty()) {
            if (quietly) {
                log.debug("Not running {}: it is already running", job);
            } else {
                log.info("Not running {}: it is already running", job);
            }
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
     * One lock while its job runs: renewed at a quarter of its length, for as long as the job
     * runs.
     *
     * <p>What ShedLock's own keep-alive does, except that a renewal that fails is not
     * forgotten. A renewal the database refuses means somebody else has the lock; one that
     * throws - the database is failing over - is tried again within seconds, and the lock
     * counts as lost only once it has run out unrenewed, which is when another replica may
     * take it.
     */
    private final class Held {

        private final String name;
        private final Duration atMost;
        private final Duration atLeastFor;
        private final Duration period;
        private final Duration retry;
        private final Duration skew;
        private SimpleLock lock;
        private ScheduledFuture<?> renewal;
        /** When the lock runs out unrenewed, by this replica's clock: read by the job's thread. */
        private volatile Instant until;
        private boolean finished;
        private volatile boolean lost;

        Held(String name, SimpleLock lock, Duration atMost, Duration atLeastFor) {
            this.name = name;
            this.lock = lock;
            this.atMost = atMost;
            this.atLeastFor = atLeastFor;
            this.until = Instant.now().plus(atMost);
            // Three tries before it runs out, rather than one: the second at half its length
            // was a coin flip against the database's own deadline.
            this.period = atMost.dividedBy(4);
            this.retry = min(RETRY, period.dividedBy(2));
            this.skew = min(SKEW, atMost.dividedBy(10));
            schedule(period);
        }

        private synchronized void schedule(Duration delay) {
            if (!finished && !lost) {
                renewal = renewals.schedule(this::renew, delay.toMillis(), TimeUnit.MILLISECONDS);
            }
        }

        /**
         * Renews outside the lock on this object, so a job that ends while a renewal is held
         * up - by the database, up to the statement timeout - is not held up with it.
         */
        private void renew() {
            SimpleLock current;
            synchronized (this) {
                if (finished || lost) {
                    return;
                }
                current = lock;
            }
            Instant now = Instant.now();
            Optional<SimpleLock> extended;
            try {
                // The same lock-at-least-for as when it was taken: ShedLock measures it from
                // locked_at, which a renewal does not move. Counting it down here released
                // a scheduled job's lock early when it outlasted a renewal.
                extended = current.extend(atMost, atLeastFor);
            } catch (RuntimeException e) {
                synchronized (this) {
                    if (finished || lost) {
                        return;
                    }
                    if (!Instant.now().isBefore(until)) {
                        lose("it could not be renewed before it ran out: " + e);
                    } else {
                        log.warn("Could not renew the lock on {}; trying again in {}ms: {}",
                                name, retry.toMillis(), e.toString());
                        schedule(retry);
                    }
                }
                return;
            }
            synchronized (this) {
                if (extended.isPresent() && finished) {
                    // The job ended while this was renewing: let go of what it renewed.
                    unlock(extended.get());
                } else if (extended.isPresent()) {
                    lock = extended.get();
                    until = now.plus(atMost);
                    schedule(period);
                } else if (!finished) {
                    lose("the database no longer has it as this replica's");
                }
            }
        }

        private void lose(String why) {
            lost = true;
            log.error("Lost the lock on {}: {}. The job stops at its next page rather than run alongside "
                    + "another replica's run", name, why);
        }

        synchronized void release() {
            finished = true;
            if (renewal != null) {
                renewal.cancel(false);
            }
            if (lost) {
                // Not ours to release any more: it may be another replica's by now.
                return;
            }
            unlock(lock);
        }

        private void unlock(SimpleLock which) {
            try {
                which.unlock();
            } catch (RuntimeException e) {
                // Released when lock-at-most-for passes instead.
                log.warn("Could not release the lock on {}: {}", name, e.getMessage());
            }
        }
    }
}
