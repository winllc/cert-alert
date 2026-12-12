package com.winllc.certalert.service;

import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.audit.JobAudit;
import com.winllc.certalert.domain.ChangelogCursor;
import com.winllc.certalert.domain.SyncJob;
import com.winllc.certalert.ldap.ChangelogBounds;
import com.winllc.certalert.ldap.ChangelogEntry;
import com.winllc.certalert.ldap.ChangelogProperties;
import com.winllc.certalert.ldap.LdapChangelogClient;
import com.winllc.certalert.license.Licensing;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Service;

/**
 * Follows the directory's changelog continuously, keeping the cache current between sweeps.
 *
 * <p>The scheduled sweeps read the whole tree; on a directory of 100,000+ entries that is
 * something you do nightly, not something you do to find out that somebody's certificate was
 * replaced twenty minutes ago. This connector closes that window: it reads the changelog
 * from where it last got to, applies each change, and records its new position.
 *
 * <p>It does not populate a cache, it keeps one current, so the first start with no stored
 * position reads the whole directory before it begins following - otherwise switching the
 * connector on against an empty cache would leave it empty until the first sweep.
 *
 * <p>Its position lives in the database, so a restart resumes rather than replaying the
 * directory's history or skipping whatever happened while it was down. Three things it takes
 * care to get right:
 *
 * <ul>
 *   <li><b>Only moving forward.</b> The cursor advances one change at a time and is written
 *       after each batch, so a crash mid-batch re-applies at most that batch - and applying
 *       a change is idempotent.
 *   <li><b>Noticing a gap.</b> A changelog is trimmed as it ages. If the directory has
 *       discarded changes this connector never reached, the cache is missing them, and no
 *       amount of further reading will find them. That triggers a full sweep rather than
 *       carrying on quietly wrong.
 *   <li><b>Backing off.</b> A directory that is down should not be hammered once per poll
 *       interval; the wait grows to a configured ceiling and resets on the first success.
 * </ul>
 *
 * <p>This runs in every instance that starts it. Running more than one against the same
 * database would have them apply the same changes twice - harmless, since applying is
 * idempotent, but wasteful; see the README on leader election.
 */
@Service
@ConditionalOnProperty(prefix = "cert-alert.ldap.changelog", name = "enabled", havingValue = "true")
public class ChangelogConnector implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(ChangelogConnector.class);

    private final LdapChangelogClient changelogClient;
    private final DirectoryChangeApplier applier;
    private final ChangelogCursorStore cursorStore;
    private final DirectorySyncService syncService;
    private final ChangelogProperties properties;
    private final Licensing licensing;
    private final JobAudit jobs;
    private final Clock clock;
    private final JobLocks locks;

    /** The lock a poll holds, from the loop or started by hand. */
    public static final String LOCK = "changelog";

    /** Tries at a change that keeps failing as if it could succeed later, before stepping over it. */
    static final int ATTEMPTS_PER_CHANGE = 5;

    private final AtomicBoolean running = new AtomicBoolean(false);

    /** The change that failed last, and how many times in a row; only the lock holder polls. */
    private long failingChange = -1;
    private int failures;

    /** Whether the last poll moved past numbers with nothing to apply, and so may have more. */
    private volatile boolean movedPastNothing;
    private volatile Thread worker;

    public ChangelogConnector(
            LdapChangelogClient changelogClient,
            DirectoryChangeApplier applier,
            ChangelogCursorStore cursorStore,
            DirectorySyncService syncService,
            ChangelogProperties properties,
            Licensing licensing,
            JobAudit jobs,
            Clock clock,
            JobLocks locks) {
        this.changelogClient = changelogClient;
        this.applier = applier;
        this.cursorStore = cursorStore;
        this.syncService = syncService;
        this.properties = properties;
        this.licensing = licensing;
        this.jobs = jobs;
        this.clock = clock;
        this.locks = locks;
    }

    // --- lifecycle ---------------------------------------------------------------------

    @Override
    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        Thread thread = new Thread(this::run, "changelog-connector");
        thread.setDaemon(true);
        this.worker = thread;
        thread.start();
        log.info("Changelog connector started, following '{}'", properties.getBaseDn());
    }

    @Override
    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        Thread thread = this.worker;
        if (thread != null) {
            // It spends most of its life asleep between polls; interrupting cuts that short
            // rather than making shutdown wait out a poll interval.
            thread.interrupt();
            try {
                thread.join(Duration.ofSeconds(10).toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        log.info("Changelog connector stopped");
    }

    @Override
    public boolean isRunning() {
        return running.get();
    }

    @Override
    public boolean isAutoStartup() {
        return properties.isAutoStart();
    }

    /** Late, so the schema and the rest of the application are ready before it reads. */
    @Override
    public int getPhase() {
        return Integer.MAX_VALUE - 1000;
    }

    // --- the loop ----------------------------------------------------------------------

    private void run() {
        Duration backoff = Duration.ZERO;
        boolean waitingForLicense = false;
        while (running.get()) {
            // Changelog sync is a licensed feature, and pauses with every other sync while
            // the license is not in full effect. The loop idles rather than ending, so a
            // license installed while it runs is picked up at the next poll.
            if (!licensing.isEnabled("changelog-sync")) {
                if (!waitingForLicense) {
                    log.info("Changelog connector idle: {}", licensing.isFullyLicensed()
                            ? "changelog sync is not included in the license"
                            : licensing.current().message());
                    waitingForLicense = true;
                }
                if (!sleep(properties.getPollInterval())) {
                    return;
                }
                continue;
            }
            waitingForLicense = false;
            Instant started = Instant.now(clock);
            try {
                // One replica follows the changelog at a time; on the others this finds the
                // lock taken and waits out an interval before asking again.
                movedPastNothing = false;
                int applied = locks.runExclusivelyQuietly(LOCK, this::pollOnce).orElse(0);
                // One audit event per poll that found something, and one per run of
                // failures - an idle poll every few seconds is not worth recording.
                if (applied > 0) {
                    jobs.completed("changelog sync", started, false, java.util.Map.of("changes", applied));
                }
                backoff = Duration.ZERO;
                // Something was there: come straight back rather than sleeping, so a burst
                // of changes drains at the speed of the directory rather than the clock. The
                // same when the poll only moved past numbers with nothing to apply: a filter
                // that selects few changes would otherwise follow a batch per interval, and
                // fall behind a directory writing faster than that.
                if (!sleep(applied > 0 || movedPastNothing ? Duration.ZERO : properties.getPollInterval())) {
                    return;
                }
            } catch (RuntimeException e) {
                if (backoff.isZero()) {
                    jobs.failed("changelog sync", started, false, e);
                }
                backoff = nextBackoff(backoff);
                recordError(e);
                log.error("Changelog poll failed; retrying in {}s", backoff.toSeconds(), e);
                if (!sleep(backoff)) {
                    return;
                }
            }
        }
    }

    /**
     * Reads and applies one batch.
     *
     * <p>Public so a poll can be driven by hand - by an operator through the API, or by a
     * test - as well as by the loop.
     *
     * @return how many changes were read, so the caller can decide whether to wait
     */
    public int pollOnce() {
        Instant now = Instant.now(clock);
        ChangelogBounds bounds = changelogClient.readBounds();
        // Asked for separately, and outside a transaction, because starting fresh may mean
        // reading the whole directory first - which is not something to do with a database
        // connection held open. Once there is a cursor this is one indexed read per poll.
        ChangelogCursor cursor = cursorStore.find().orElseGet(() -> startFresh(bounds, now));
        movedPastNothing = false;

        if (aheadOfDirectory(cursor, bounds)) {
            handleReset(cursor, bounds);
            return 0;
        }
        if (hasGap(cursor, bounds)) {
            handleGap(cursor, bounds);
            return 0;
        }

        LdapChangelogClient.Batch batch = changelogClient.readChanges(cursor.getLastChangeNumber(),
                properties.getBatchSize(), bounds.last());
        List<ChangelogEntry> changes = batch.changes();
        cursorStore.recordPoll(cursor.getId(), now, bounds);

        if (!changes.isEmpty()) {
            log.debug("Applying {} change(s) from {}", changes.size(), cursor.getLastChangeNumber() + 1);
        }
        for (ChangelogEntry change : changes) {
            // Shutdown interrupts the worker; that, rather than the lifecycle flag, is what
            // cuts a batch short. Keying this off the flag would mean a poll triggered by
            // hand - with the loop not running - read its changes and applied none of them.
            if (Thread.currentThread().isInterrupted()) {
                log.info("Stopping mid-batch at change {}", change.changeNumber());
                return changes.size();
            }
            applyAndAdvance(cursor.getId(), change, now);
        }
        // Numbers the read accounted for but found nothing at - trimmed, filtered out, never
        // written - are passed over, so the next read starts after them rather than asking
        // for them again.
        long last = changes.isEmpty() ? cursor.getLastChangeNumber() : changes.getLast().changeNumber();
        if (batch.readThrough() > last) {
            cursorStore.passTo(cursor.getId(), batch.readThrough());
            movedPastNothing = true;
        }
        return changes.size();
    }

    /** One change, then its position, so the cursor never runs ahead of the work. */
    private void applyAndAdvance(Long cursorId, ChangelogEntry change, Instant now) {
        DirectoryChangeApplier.Outcome outcome;
        try {
            outcome = applier.apply(change, now);
            failingChange = -1;
        } catch (RuntimeException e) {
            if (couldSucceedLater(e) && !givenUpOn(change)) {
                // The directory or the database failed, not the change: stop here, without
                // moving past it, and let the loop back off and try it again. Stepping over
                // it would lose the change until the next sweep - and every change after it
                // in the batch with it, as the directory went on failing.
                log.warn("Could not apply change {} at '{}' ({}); stopping this batch to try it again",
                        change.changeNumber(), change.targetDn(), e.toString());
                throw e;
            }
            // Step over a change that cannot be applied rather than wedging on it; the
            // nightly sweep is the backstop, and the error is counted and surfaced.
            recordError(e);
            log.error("Could not apply change {} at '{}'; skipping it", change.changeNumber(), change.targetDn(), e);
            outcome = DirectoryChangeApplier.Outcome.IGNORED;
            failingChange = -1;
        }
        cursorStore.advance(cursorId, change.changeNumber(), now, outcome == DirectoryChangeApplier.Outcome.APPLIED);
    }

    /**
     * Whether this is the change's last try. A failure that looks passing but comes back
     * every time - one entry the directory times out on, say - must not stop the connector
     * for good either.
     */
    private boolean givenUpOn(ChangelogEntry change) {
        if (change.changeNumber() != failingChange) {
            failingChange = change.changeNumber();
            failures = 0;
        }
        failures++;
        if (failures < ATTEMPTS_PER_CHANGE) {
            return false;
        }
        log.error("Change {} has failed {} times in a row; giving up on it", change.changeNumber(), failures);
        return true;
    }

    /**
     * A failure to reach the directory or the database - a dropped or refused connection, a
     * read that timed out, a pool with no connection to give - rather than anything about the
     * change itself.
     */
    static boolean couldSucceedLater(Throwable failure) {
        return com.winllc.certalert.ldap.TransientFailure.couldSucceedLater(failure);
    }

    // --- gap handling ------------------------------------------------------------------

    /** True when the directory has discarded changes this cursor had not reached. */
    private boolean hasGap(ChangelogCursor cursor, ChangelogBounds bounds) {
        return bounds.first() != null
                && cursor.getLastChangeNumber() > 0
                && cursor.getLastChangeNumber() < bounds.first() - 1;
    }

    /**
     * True when this cursor has read further than the directory says it has written: its
     * changelog was re-initialised or restored from a backup, or this is another server,
     * whose retro changelog numbers its own changes. Left alone, the connector would read
     * nothing until the new numbering caught up with the old, then carry on from there with
     * everything before it unseen.
     */
    private static boolean aheadOfDirectory(ChangelogCursor cursor, ChangelogBounds bounds) {
        return bounds.last() != null && cursor.getLastChangeNumber() > bounds.last();
    }

    /**
     * Recovers from a trimmed changelog.
     *
     * <p>The sweep runs before the cursor moves. Moved first, a sweep that failed, or was cut
     * short by a restart, would leave a cursor that looks contiguous with the changelog, and
     * nothing would ever run the recovery again. Left where it is, the next poll finds the
     * same gap and tries again.
     */
    private void handleGap(ChangelogCursor cursor, ChangelogBounds bounds) {
        log.error(
                "Changelog gap: the cache is at change {} but the directory now keeps only {} onwards. "
                        + "Changes in between are lost to this connector.",
                cursor.getLastChangeNumber(),
                bounds.first());
        recover(cursor, bounds, "Running a full sweep to recover from the changelog gap", bounds.first() - 1);
    }

    private void handleReset(ChangelogCursor cursor, ChangelogBounds bounds) {
        log.error(
                "Changelog reset: the cache is at change {} but the directory has recorded changes only up to {}. "
                        + "Its changelog was re-initialised or restored, or this is a different server with its "
                        + "own numbering; changes made meanwhile are unknown to this connector.",
                cursor.getLastChangeNumber(),
                bounds.last());
        recover(cursor, bounds, "Running a full sweep to recover from the changelog reset",
                bounds.first() == null ? 0 : bounds.first() - 1);
    }

    /**
     * Reads the tree again, where that is switched on, and only then takes up a new position.
     *
     * <p>After a sweep, everything up to the newest change the bounds named is in the cache:
     * the bounds were read before the sweep began. So the cursor follows on from there rather
     * than replaying what the directory still holds. Without a sweep it replays what it can.
     */
    private void recover(ChangelogCursor cursor, ChangelogBounds bounds, String reason, long withoutSweep) {
        long position;
        if (properties.isFullSyncOnGap()) {
            // The only way back to a correct cache is to read the tree again. A failure here
            // leaves the cursor as it is, for the next poll to find and recover again.
            fullSweep(reason);
            position = bounds.last() != null ? bounds.last() : withoutSweep;
        } else {
            log.warn("cert-alert.ldap.changelog.full-sync-on-gap is off; the cache may be stale until the next sweep");
            position = withoutSweep;
        }
        cursorStore.recordGap(cursor.getId(), position);
    }

    // --- reading the whole tree ----------------------------------------------------------

    /**
     * Reads the directory in full, on this thread.
     *
     * <p>It is the same sweep the schedule runs, under the same locks, so it is recorded as a
     * sync run and a job and attributed like one. On a large directory it takes a while, and
     * the poll loop waits for it: there is nothing useful to apply on top of a cache that is
     * not there yet.
     */
    private void fullSweep(String reason) {
        log.warn(reason);
        sweep(SyncJob.USERS, "user sweep", syncService::syncUsers);
        // Shutdown interrupts the worker; between the two sweeps is a place to notice,
        // rather than making a stop wait out a second read of the tree.
        if (Thread.currentThread().isInterrupted()) {
            throw new IllegalStateException("Interrupted between sweeps");
        }
        sweep(SyncJob.SERVERS, "server sweep", syncService::syncServers);
    }

    /**
     * One sweep, under the lock the scheduled and manual sweeps take.
     *
     * <p>Without it a gap recovery or a first start could read the tree alongside the 02:00
     * sweep or a "Sync directory" - twice the load on the directory, both inserting the same
     * new entries, and both seeing the same certificate change status and alerting on it. A
     * sweep already running is waited out, a poll interval at a time, and this one run after
     * it rather than skipped: the one running may have read the entries before the changes
     * this connector lost.
     */
    private void sweep(SyncJob job, String name, Supplier<?> work) {
        boolean waiting = false;
        // Quietly: waiting is said once below, not on every try.
        while (locks.runExclusivelyQuietly(job.lockName(), () -> {
            jobs.run(name, work);
            return Boolean.TRUE;
        }).isEmpty()) {
            if (!waiting) {
                log.info("Waiting for the {} already running to finish before running another", name);
                waiting = true;
            }
            if (!sleep(properties.getPollInterval())) {
                throw new IllegalStateException("Interrupted waiting for the " + name);
            }
        }
    }

    // --- cursor persistence ------------------------------------------------------------

    /**
     * Starts following from nothing: imports the directory, then takes up a position.
     *
     * <p>Following a changelog keeps a cache current; it never populates one. Switched on
     * against an empty cache, the connector would park at the newest change and apply what
     * happened after it, leaving everything that was already there unseen until a sweep. So
     * the first start reads the tree.
     *
     * <p>Two orderings matter. The bounds were read <em>before</em> the import, so anything
     * that changes while it runs is read again afterwards rather than falling between the
     * two - applying a change is idempotent, so the overlap costs nothing. And the cursor is
     * written <em>after</em> the import, so an import that fails leaves no position behind
     * and the next poll starts it over rather than following on from a cache that was never
     * filled.
     */
    private ChangelogCursor startFresh(ChangelogBounds bounds, Instant now) {
        if (properties.isFullSyncOnFirstRun()) {
            fullSweep("No changelog position stored yet; importing the directory before following it");
        }
        return cursorStore.loadOrCreate(startingPoint(bounds), now);
    }

    /**
     * Where to begin with no stored position.
     *
     * <p>From the latest change by default: the cache has just been populated by a full
     * sweep, and replaying the directory's entire retained history to arrive at the same
     * state would be work for nothing.
     */
    private long startingPoint(ChangelogBounds bounds) {
        if (properties.getStartFrom() == ChangelogProperties.StartPosition.BEGINNING) {
            return bounds.first() == null ? 0 : bounds.first() - 1;
        }
        if (bounds.last() == null) {
            // Only when the directory does not publish it: a read that failed is thrown
            // before this, rather than starting from 0 by mistake.
            log.warn("The directory publishes no '{}'; following its changelog from the beginning of what it keeps",
                    properties.getLastChangeNumberAttribute());
            return 0;
        }
        return bounds.last();
    }

    private void recordError(Exception e) {
        cursorStore.recordError(e.toString());
    }

    // --- helpers -----------------------------------------------------------------------

    private Duration nextBackoff(Duration current) {
        if (current.isZero()) {
            return properties.getPollInterval();
        }
        Duration doubled = current.multipliedBy(2);
        return doubled.compareTo(properties.getMaxBackoff()) > 0 ? properties.getMaxBackoff() : doubled;
    }

    /** @return false when interrupted, meaning the loop should end */
    private boolean sleep(Duration duration) {
        if (duration.isZero() || duration.isNegative()) {
            return true;
        }
        try {
            Thread.sleep(duration.toMillis());
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
