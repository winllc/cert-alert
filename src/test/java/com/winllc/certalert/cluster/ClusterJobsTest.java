package com.winllc.certalert.cluster;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.SyncJob;
import com.winllc.certalert.repository.JobRunRepository;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.support.JobRunsAwait;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import net.javacrumbs.shedlock.core.LockConfiguration;
import net.javacrumbs.shedlock.core.LockProvider;
import net.javacrumbs.shedlock.core.SimpleLock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;

/**
 * More than one replica: one run of a job at a time across all of them, and jobs started by
 * hand that answer at once and are asked after.
 *
 * <p>A second replica is stood in for by a second {@link JobLocks} on the same database -
 * which is all two replicas share.
 */
@SpringBootTest
@ActiveProfiles("test")
class ClusterJobsTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JobLocks locks;

    @Autowired
    private JobRuns jobRuns;

    @Autowired
    private JobRunRepository runs;

    @Autowired
    private AuditEventRepository audit;

    @Autowired
    private TransactionTemplate transactions;

    @Autowired
    private TaskScheduler scheduler;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @AfterEach
    void clear() {
        runs.deleteAll();
    }

    private static RequestPostProcessor admin() {
        return user("admin").roles("USER", "ADMIN");
    }

    @Test
    void aJobRunsOnOneReplicaAtATime() throws Exception {
        JobLocks otherReplica = new JobLocks(dataSource, new ClusterProperties());
        CountDownLatch holding = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread other = new Thread(() -> otherReplica.runExclusively("test-job", () -> {
            holding.countDown();
            await(release);
        }));
        other.start();
        try {
            assertThat(holding.await(10, TimeUnit.SECONDS)).isTrue();
            AtomicBoolean ran = new AtomicBoolean();
            assertThat(locks.runExclusively("test-job", () -> ran.set(true))).isFalse();
            assertThat(ran).isFalse();
            // A different job is not held up by it.
            assertThat(locks.runExclusively("another-job", () -> ran.set(true))).isTrue();
        } finally {
            release.countDown();
            other.join(10_000);
        }
        // Released when the other replica finished, so the next run goes ahead.
        assertThat(locks.runExclusively("test-job", () -> {})).isTrue();
    }

    /**
     * A replica whose schedule fires a little late must not run the same firing again: a
     * scheduled run holds its lock for a while after finishing.
     */
    @Test
    void aScheduledRunHoldsItsLockAfterItFinishes() {
        ClusterProperties held = new ClusterProperties();
        held.setScheduledLockAtLeastFor(java.time.Duration.ofMinutes(10));
        JobLocks first = new JobLocks(dataSource, held);
        JobLocks late = new JobLocks(dataSource, held);
        java.util.concurrent.atomic.AtomicInteger runs = new java.util.concurrent.atomic.AtomicInteger();

        assertThat(first.runScheduled("test-digest", runs::incrementAndGet)).isTrue();
        assertThat(late.runScheduled("test-digest", runs::incrementAndGet)).isFalse();
        assertThat(runs).hasValue(1);
        new org.springframework.jdbc.core.JdbcTemplate(dataSource).update("DELETE FROM shedlock WHERE name = 'test-digest'");
    }

    @Test
    void aRunStartedByHandAnswersAtOnceAndIsAskedAfter() throws Exception {
        long requested = audit.count();
        JobRunsAwait.finished(mockMvc,
                        mockMvc.perform(post("/api/v1/sync/refresh").with(admin()).with(csrf()))
                                .andExpect(header().string("Location", org.hamcrest.Matchers.startsWith("/api/v1/jobs/")))
                                .andExpect(jsonPath("$.job").value("expiry refresh"))
                                .andExpect(jsonPath("$.statusUrl").exists()),
                        admin())
                .andExpect(jsonPath("$.state").value("SUCCEEDED"))
                .andExpect(jsonPath("$.finished").value(true))
                .andExpect(jsonPath("$.result.job").value("REFRESH"))
                .andExpect(jsonPath("$.result.entriesSeen").exists());
        assertThat(audit.findAll()).anySatisfy(event -> assertThat(event.getLine())
                .contains("\"action\":\"job.requested\""));
        assertThat(audit.findAll()).anySatisfy(event -> assertThat(event.getLine())
                .contains("\"action\":\"job.completed\"")
                .contains("\"runId\""));
        assertThat(audit.count()).isGreaterThan(requested);
    }

    /** "Sync directory" pressed while the scheduled run is going - on any replica - stands down. */
    @Test
    void aRunStartedWhileTheJobIsRunningIsSkipped() throws Exception {
        JobLocks otherReplica = new JobLocks(dataSource, new ClusterProperties());
        CountDownLatch holding = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread scheduled = new Thread(() -> otherReplica.runExclusively(SyncJob.REFRESH.lockName(), () -> {
            holding.countDown();
            await(release);
        }));
        scheduled.start();
        try {
            assertThat(holding.await(10, TimeUnit.SECONDS)).isTrue();
            JobRunsAwait.finished(mockMvc,
                            mockMvc.perform(post("/api/v1/sync/refresh").with(admin()).with(csrf())), admin())
                    .andExpect(jsonPath("$.state").value("SKIPPED"))
                    .andExpect(jsonPath("$.error").value(org.hamcrest.Matchers.containsString("this run did nothing")));
        } finally {
            release.countDown();
            scheduled.join(10_000);
        }
    }

    @Test
    void aRunWhoseReplicaStoppedIsMarkedFailed() {
        Instant long_ago = Instant.now().minus(Duration.ofHours(1));
        transactions.executeWithoutResult(status -> {
            JobRun run = new JobRun("00000000-0000-0000-0000-000000000001", "user sweep", "admin", long_ago);
            run.started(long_ago);
            runs.save(run);
        });
        jobRuns.housekeeping();
        JobRun run = runs.findById("00000000-0000-0000-0000-000000000001").orElseThrow();
        assertThat(run.getState()).isEqualTo(JobRun.State.FAILED);
        assertThat(run.getError()).contains("stopped");
    }

    /**
     * A run waiting behind two long ones is still this replica's: housekeeping must not mark
     * it failed while it waits, and one that has been marked failed must not then run.
     */
    @Test
    void aRunWaitingForAWorkerIsNotFailedAndAFailedOneDoesNotRun() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch bothBusy = new CountDownLatch(2);
        java.util.concurrent.atomic.AtomicInteger lateRuns = new java.util.concurrent.atomic.AtomicInteger();
        try {
            for (int i = 0; i < 2; i++) {
                jobRuns.submit("long job", step -> {
                    bothBusy.countDown();
                    await(release);
                    return java.util.Map.of();
                });
            }
            assertThat(bothBusy.await(10, TimeUnit.SECONDS)).isTrue();
            String waitingId = jobRuns.submit("waiting job", step -> java.util.Map.of()).id();
            String failedId = jobRuns.submit("late job", step -> {
                lateRuns.incrementAndGet();
                return java.util.Map.of();
            }).id();

            // Long enough ago that, unbeaten, both would count as abandoned.
            org.springframework.jdbc.core.JdbcTemplate jdbc = new org.springframework.jdbc.core.JdbcTemplate(dataSource);
            Instant longAgo = Instant.now().minus(Duration.ofHours(1));
            jdbc.update("UPDATE job_run SET heartbeat_at = ? WHERE id = ?", java.sql.Timestamp.from(longAgo), waitingId);
            jobRuns.housekeeping();
            assertThat(runs.findById(waitingId).orElseThrow().getState()).isEqualTo(JobRun.State.QUEUED);

            // As another replica's housekeeping would leave it had this one stopped beating.
            jdbc.update("UPDATE job_run SET state = 'FAILED' WHERE id = ?", failedId);
            release.countDown();
            awaitFinished(waitingId);
            Thread.sleep(200);
            assertThat(runs.findById(failedId).orElseThrow().getState()).isEqualTo(JobRun.State.FAILED);
            assertThat(lateRuns).hasValue(0);
        } finally {
            release.countDown();
        }
    }

    /** A run whose record could not be written gives its place in the queue back. */
    @Test
    void aRunThatCouldNotBeRecordedDoesNotKeepItsPlaceInTheQueue() {
        // Longer than the column, so every insert is refused.
        String tooLong = "x".repeat(200);
        for (int i = 0; i < 30; i++) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> jobRuns.submit(tooLong, step -> java.util.Map.of()))
                    .isNotInstanceOf(java.util.concurrent.RejectedExecutionException.class);
        }
        String id = jobRuns.submit("after the failures", step -> java.util.Map.of()).id();
        awaitFinished(id);
        assertThat(runs.findById(id).orElseThrow().getState()).isEqualTo(JobRun.State.SUCCEEDED);
    }

    /**
     * A renewal the database refuses - another replica has the lock now - stops the job at
     * its next page, rather than letting it carry on alongside the other run.
     */
    @Test
    void aJobWhoseLockIsLostIsToldSo() {
        ClusterProperties shortLived = new ClusterProperties();
        shortLived.setLockAtMostFor(Duration.ofSeconds(2));
        JobLocks quick = new JobLocks(dataSource, shortLived, Duration.ofSeconds(1));
        org.springframework.jdbc.core.JdbcTemplate jdbc = new org.springframework.jdbc.core.JdbcTemplate(dataSource);
        try {
            java.util.concurrent.atomic.AtomicReference<RuntimeException> stopped = new java.util.concurrent.atomic.AtomicReference<>();
            boolean ran = quick.runExclusively("test-lost-lock", () -> {
                JobLocks.ensureHeld();
                jdbc.update("UPDATE shedlock SET locked_by = 'another replica' WHERE name = 'test-lost-lock'");
                Instant deadline = Instant.now().plusSeconds(10);
                while (Instant.now().isBefore(deadline)) {
                    try {
                        JobLocks.ensureHeld();
                        Thread.sleep(50);
                    } catch (JobLocks.LockLostException e) {
                        stopped.set(e);
                        return;
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            });
            assertThat(ran).isTrue();
            assertThat(stopped.get()).isNotNull().hasMessageContaining("test-lost-lock");
            // Not released: it is the other replica's now.
            assertThat(jdbc.queryForObject("SELECT locked_by FROM shedlock WHERE name = 'test-lost-lock'", String.class))
                    .isEqualTo("another replica");
            // Nothing held, nothing to lose.
            JobLocks.ensureHeld();
        } finally {
            jdbc.update("DELETE FROM shedlock WHERE name = 'test-lost-lock'");
            quick.stop();
        }
    }

    /**
     * A renewal that throws once - a database blip - is tried again within seconds. Before,
     * the retry came a full period later, as the lock ran out in the database, and the
     * database refused it.
     */
    @Test
    void aRenewalThatFailsOnceIsTriedAgainInTime() {
        ClusterProperties shortLived = new ClusterProperties();
        shortLived.setLockAtMostFor(Duration.ofSeconds(2));
        FakeLocks database = new FakeLocks(1, false);
        JobLocks quick = new JobLocks(database, shortLived, Duration.ofSeconds(1));
        try {
            java.util.concurrent.atomic.AtomicReference<RuntimeException> stopped = new java.util.concurrent.atomic.AtomicReference<>();
            boolean ran = quick.runExclusively("test-blip", () -> holdFor(Duration.ofSeconds(3), stopped));
            assertThat(ran).isTrue();
            assertThat(stopped.get()).isNull();
            assertThat(database.extended.get()).isGreaterThanOrEqualTo(2);
        } finally {
            quick.stop();
        }
    }

    /**
     * A renewal that hangs - a connection the network black-holed - cannot fail, so it never
     * says the lock is lost. The job is stopped all the same once the lock has run out by this
     * replica's clock, rather than running on alongside the replica that took it.
     */
    @Test
    void aJobIsStoppedWhenItsLockRunsOutWhileARenewalHangs() {
        ClusterProperties shortLived = new ClusterProperties();
        shortLived.setLockAtMostFor(Duration.ofSeconds(2));
        FakeLocks database = new FakeLocks(0, true);
        JobLocks quick = new JobLocks(database, shortLived, Duration.ofSeconds(1));
        try {
            java.util.concurrent.atomic.AtomicReference<RuntimeException> stopped = new java.util.concurrent.atomic.AtomicReference<>();
            Instant started = Instant.now();
            boolean ran = quick.runExclusively("test-hang", () -> holdFor(Duration.ofSeconds(10), stopped));
            assertThat(ran).isTrue();
            assertThat(stopped.get()).isNotNull().hasMessageContaining("test-hang");
            assertThat(Duration.between(started, Instant.now())).isLessThan(Duration.ofSeconds(5));
        } finally {
            database.hang.countDown();
            quick.stop();
        }
    }

    /**
     * ShedLock measures lock-at-least-for from when the lock was taken, which a renewal does
     * not move. Counting it down at each renewal released a scheduled job's lock early when
     * the job outlasted a renewal, and a replica firing a little later ran it again.
     */
    @Test
    void aScheduledRunThatOutlastsARenewalStillHoldsItsLockForAtLeastItsMinimum() {
        ClusterProperties held = new ClusterProperties();
        held.setLockAtMostFor(Duration.ofSeconds(2));
        held.setScheduledLockAtLeastFor(Duration.ofSeconds(3));
        JobLocks first = new JobLocks(dataSource, held, Duration.ofSeconds(1));
        org.springframework.jdbc.core.JdbcTemplate jdbc = new org.springframework.jdbc.core.JdbcTemplate(dataSource);
        try {
            // Past a renewal at either cadence: half, or a quarter, of lock-at-least-for plus at-most.
            assertThat(first.runScheduled("test-at-least", () -> sleep(Duration.ofMillis(2800)))).isTrue();
            java.sql.Timestamp lockedAt = jdbc.queryForObject(
                    "SELECT locked_at FROM shedlock WHERE name = 'test-at-least'", java.sql.Timestamp.class);
            java.sql.Timestamp lockUntil = jdbc.queryForObject(
                    "SELECT lock_until FROM shedlock WHERE name = 'test-at-least'", java.sql.Timestamp.class);
            assertThat(Duration.between(lockedAt.toInstant(), lockUntil.toInstant()))
                    .isGreaterThanOrEqualTo(Duration.ofSeconds(3));
        } finally {
            jdbc.update("DELETE FROM shedlock WHERE name = 'test-at-least'");
            first.stop();
        }
    }

    /**
     * The changelog and audit delivery loops ask for their lock every few seconds, and every
     * replica but one finds it taken. That is said at DEBUG, not as an INFO line each time.
     */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aLoopThatFindsItsJobRunningElsewhereSaysSoQuietly(CapturedOutput output) throws Exception {
        JobLocks otherReplica = new JobLocks(dataSource, new ClusterProperties());
        CountDownLatch holding = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread other = new Thread(() -> otherReplica.runExclusively("test-quiet", () -> {
            holding.countDown();
            await(release);
        }));
        other.start();
        try {
            assertThat(holding.await(10, TimeUnit.SECONDS)).isTrue();
            assertThat(locks.runExclusivelyQuietly("test-quiet", () -> Boolean.TRUE)).isEmpty();
            assertThat(refusalsAtInfo(output)).isZero();
            assertThat(locks.runExclusively("test-quiet", () -> Boolean.TRUE)).isEmpty();
            assertThat(refusalsAtInfo(output)).isOne();
        } finally {
            release.countDown();
            other.join(10_000);
        }
    }

    /** The test profile logs this application at DEBUG, so the level is what tells them apart. */
    private static long refusalsAtInfo(CapturedOutput output) {
        return output.getOut().lines()
                .filter(line -> line.contains(" INFO ") && line.contains("Not running test-quiet"))
                .count();
    }

    private static void holdFor(Duration length, java.util.concurrent.atomic.AtomicReference<RuntimeException> stopped) {
        Instant deadline = Instant.now().plus(length);
        while (Instant.now().isBefore(deadline)) {
            try {
                JobLocks.ensureHeld();
            } catch (JobLocks.LockLostException e) {
                stopped.set(e);
                return;
            }
            sleep(Duration.ofMillis(50));
        }
    }

    private static void sleep(Duration length) {
        try {
            Thread.sleep(length.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * A lock table with the database's rule that a lock can be renewed only before it runs
     * out, whose renewals can throw a number of times first, or hang.
     */
    private static final class FakeLocks implements LockProvider {

        private final java.util.concurrent.atomic.AtomicInteger failuresLeft;
        private final boolean hangs;
        final CountDownLatch hang = new CountDownLatch(1);
        final java.util.concurrent.atomic.AtomicInteger extended = new java.util.concurrent.atomic.AtomicInteger();

        FakeLocks(int failures, boolean hangs) {
            this.failuresLeft = new java.util.concurrent.atomic.AtomicInteger(failures);
            this.hangs = hangs;
        }

        @Override
        public java.util.Optional<SimpleLock> lock(LockConfiguration configuration) {
            return java.util.Optional.of(new Lock(Instant.now().plus(configuration.getLockAtMostFor())));
        }

        private final class Lock implements SimpleLock {

            private final Instant until;

            Lock(Instant until) {
                this.until = until;
            }

            @Override
            public void unlock() {}

            @Override
            public java.util.Optional<SimpleLock> extend(Duration lockAtMostFor, Duration lockAtLeastFor) {
                if (hangs) {
                    await(hang);
                }
                if (failuresLeft.getAndDecrement() > 0) {
                    throw new org.springframework.dao.TransientDataAccessResourceException("database failing over");
                }
                if (!Instant.now().isBefore(until)) {
                    return java.util.Optional.empty();
                }
                extended.incrementAndGet();
                return java.util.Optional.of(new Lock(Instant.now().plus(lockAtMostFor)));
            }
        }
    }

    private void awaitFinished(String id) {
        Instant deadline = Instant.now().plusSeconds(30);
        while (runs.findById(id).map(run -> !run.getState().finished()).orElse(true)) {
            if (Instant.now().isAfter(deadline)) {
                throw new AssertionError("The run " + id + " did not finish");
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    @Test
    void scheduledJobsShareMoreThanOneThread() {
        // One thread would let a long sweep hold up the outboxes, the audit flush and the rest.
        assertThat(scheduler).isInstanceOf(ThreadPoolTaskScheduler.class);
        assertThat(((ThreadPoolTaskScheduler) scheduler).getScheduledThreadPoolExecutor().getCorePoolSize())
                .isEqualTo(8);
    }

    @Test
    void runsAreHeartBeatenOffTheSharedScheduler() throws Exception {
        // A sweep holding the scheduler's threads must not stop this replica saying its runs
        // are going, or another replica fails them while they run.
        assertThat(JobRuns.class.getMethod("housekeeping")
                        .isAnnotationPresent(org.springframework.scheduling.annotation.Scheduled.class))
                .isFalse();
        assertThat(Thread.getAllStackTraces().keySet())
                .anyMatch(thread -> thread.getName().equals("job-run-heartbeat") && thread.isAlive());
    }

    @Test
    void anUnknownRunIsNotFound() throws Exception {
        mockMvc.perform(get("/api/v1/jobs/nope").with(admin())).andExpect(status().isNotFound());
    }

    @Test
    void aReaderCannotStartOneNorReadThem() throws Exception {
        mockMvc.perform(post("/api/v1/sync/refresh").with(user("reader").roles("USER")).with(csrf()))
                .andExpect(status().isForbidden());
        // A run's result can name the people a round-up wrote to.
        mockMvc.perform(get("/api/v1/jobs").with(user("reader").roles("USER"))).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/jobs/nope").with(user("reader").roles("USER"))).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/jobs").with(user("auditor").roles("USER", "AUDITOR"))).andExpect(status().isOk());
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
