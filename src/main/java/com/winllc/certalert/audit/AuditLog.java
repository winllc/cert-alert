package com.winllc.certalert.audit;

import com.enssolutions.license.LicenseManager;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.license.LicensingConfiguration;
import com.winllc.certalert.observability.EnsMetrics;
import com.winllc.certalert.service.AuditActors;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import jakarta.persistence.TypedQuery;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.info.BuildProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The one writer of the audit trail: appends {@code ens-audit/1} events to the store, in the
 * database, and hands them to the outputs.
 *
 * <p><b>Synchronous, and in the caller's transaction.</b> An event joins whatever transaction
 * caused it, so the change and its record commit together or not at all. Where there is no
 * transaction it gets one of its own. The events are held until the transaction is about to
 * commit and written then, in one go.
 *
 * <p><b>Serialised by a row lock.</b> At that moment the writer flushes the transaction's own
 * changes, then locks the single {@code audit_chain_head} row ({@code SELECT ... FOR UPDATE}),
 * numbers its events from the head's seq, chains each to the previous hash, inserts them and
 * moves the head - and the commit releases the lock. Holding it only from just before the
 * commit keeps it short, whatever the transaction did first; and because it is a database
 * lock, two instances sharing one database cannot interleave either. Seq is therefore gapless
 * and in commit order, and the chain never forks. A writer waits for the lock for at most
 * {@link #HEAD_LOCK_TIMEOUT}, and then fails.
 *
 * <p><b>Failure.</b> {@link #record} is for security actions - a sign-in, a role, settings, the
 * license: if the event cannot be written the transaction fails and the action with it, so
 * nothing changes unaudited. {@link #recordQuietly} is for system and job events: it writes
 * in a transaction of its own and logs, rather than throws, when it cannot.
 *
 * <p><b>History.</b> Rows written before the format existed have no seq. Startup (see
 * {@link AuditStartup}) numbers and chains them, oldest first, {@link #HISTORY_BATCH} at a time:
 * each batch in a transaction of its own, which takes the head lock, numbers the next rows,
 * commits, and hands their lines to the outputs before the next begins. A long history from an
 * old installation therefore never sits in memory, nor in one transaction holding the lock
 * that every writer waits for; an interrupted run keeps what it committed, and the next start
 * carries on from there; and replicas starting together take turns at the lock, each batch
 * numbering whatever is oldest and still unnumbered. An append made before that is done first
 * numbers the next batch itself, ahead of its own events, so the history is finished even
 * where startup's run failed. Each row keeps its time and carries {@code details.migrated=true}.
 */
@Service
public class AuditLog {

    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);

    /**
     * Rows from before the format numbered in one transaction. Small enough that a batch holds
     * the head lock for well under a second, so writers waiting behind it are not held up for
     * long (nor past H2's two-second lock timeout).
     */
    static final int HISTORY_BATCH = 1_000;

    /** How often, in rows, a long history's chaining reports its progress. */
    private static final int HISTORY_PROGRESS = 10_000;

    /**
     * How long a writer waits for the chain-head lock. Each holder has it for the moment it
     * takes to append, so a wait this long means something is wrong, and an audited action
     * fails with the reason rather than hanging, its connection with it.
     */
    static final Duration HEAD_LOCK_TIMEOUT = Duration.ofSeconds(10);

    private static final String LOCK_TIMEOUT_HINT = "jakarta.persistence.lock.timeout";

    @PersistenceContext
    private EntityManager entityManager;

    private final TransactionTemplate joining;
    private final TransactionTemplate independent;
    private final AuditSinks sinks;
    private final LicenseManager licenses;
    private final ObjectProvider<BuildProperties> build;
    private final ObjectProvider<AuditDeliveryService> delivery;
    private final ObjectProvider<EnsMetrics> metrics;
    private final Clock clock;

    private volatile AuditFormat.Origin origin;
    private volatile boolean historyChained;
    private volatile Duration headLockTimeout = HEAD_LOCK_TIMEOUT;
    private volatile int historyBatch = HISTORY_BATCH;

    public AuditLog(
            PlatformTransactionManager transactions,
            AuditSinks sinks,
            LicenseManager licenses,
            ObjectProvider<BuildProperties> build,
            ObjectProvider<AuditDeliveryService> delivery,
            ObjectProvider<EnsMetrics> metrics,
            Clock clock) {
        this.joining = new TransactionTemplate(transactions);
        this.independent = new TransactionTemplate(transactions);
        this.independent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.sinks = sinks;
        this.licenses = licenses;
        this.build = build;
        this.delivery = delivery;
        this.metrics = metrics;
        this.clock = clock;
    }

    /**
     * Records a security event: in the caller's transaction, failing it if the event cannot
     * be written.
     */
    public void record(AuditRecord event) {
        recordAll(List.of(event));
    }

    public void recordAll(Collection<AuditRecord> events) {
        if (events.isEmpty()) {
            return;
        }
        List<AuditRecord> prepared = prepare(events);
        TransactionTemplate template = TransactionSynchronizationManager.isActualTransactionActive()
                        && TransactionSynchronizationManager.isCurrentTransactionReadOnly()
                ? independent
                : joining;
        template.executeWithoutResult(status -> pending().add(prepared));
    }

    /**
     * Records a system or job event in a transaction of its own. Never throws: a failure is
     * logged, and the work it describes carries on.
     *
     * @return whether it was written
     */
    public boolean recordQuietly(AuditRecord event) {
        try {
            List<AuditRecord> prepared = prepare(List.of(event));
            independent.executeWithoutResult(status -> pending().add(prepared));
            return true;
        } catch (RuntimeException e) {
            log.error("Could not record the audit event {}: {}", event.action(), e.toString(), e);
            return false;
        }
    }

    /**
     * Numbers and chains whatever history predates the format, a batch at a time, each
     * committed and its lines emitted before the next. Run at startup; harmless to run again,
     * and on several replicas at once. Throws when a batch fails, keeping the batches before it.
     */
    public void chainHistory() {
        Long waiting = independent.execute(status -> entityManager
                .createQuery("select count(e) from AuditEvent e where e.seq is null", Long.class)
                .getSingleResult());
        if (waiting == null || waiting == 0) {
            historyChained = true;
            return;
        }
        int batchSize = historyBatch;
        log.info("Chaining {} audit record(s) from before ens-audit/1 into the audit trail, {} at a time",
                waiting, batchSize);
        HistoryCursor after = null;
        long chained = 0;
        try {
            while (true) {
                HistoryCursor from = after;
                HistoryBatch batch = java.util.Objects.requireNonNull(
                        independent.execute(status -> chainHistory(lockHead(), from, batchSize)));
                // Committed: its lines go out now, and are not kept for the batches after it.
                emit(batch.lines(), batch.lastSeq());
                chained += batch.lines().size();
                if (batch.last()) {
                    break;
                }
                after = batch.after();
                if (chained % HISTORY_PROGRESS < batchSize) {
                    log.info("Chained {} of {} audit record(s) from before ens-audit/1", chained, waiting);
                }
            }
        } catch (RuntimeException e) {
            log.warn("Chained {} of {} audit record(s) from before ens-audit/1 before failing; the rest are "
                    + "chained with the next event or at the next start", chained, waiting);
            throw e;
        }
        historyChained = true;
        log.info("Chained {} audit record(s) from before ens-audit/1 into the audit trail", chained);
    }

    /** Rows from before the format numbered per transaction: a test's. */
    void historyBatch(int rows) {
        this.historyBatch = Math.max(1, rows);
    }

    /** How long an origin without the installation id is used before the id is asked for again. */
    static final java.time.Duration INSTALLATION_RETRY = java.time.Duration.ofMinutes(1);

    /** An origin whose installation id could not be read, and when to try again; null for none. */
    private volatile Incomplete incomplete;

    private record Incomplete(AuditFormat.Origin origin, long retryAt) {}

    /**
     * The fields every event from this installation carries. Kept once complete; where the
     * installation id cannot be read - the license store briefly unreachable at startup -
     * the events go out without it meanwhile, and it is asked for again a minute later,
     * rather than left off every event for the life of the process.
     */
    public AuditFormat.Origin origin() {
        AuditFormat.Origin current = origin;
        if (current != null) {
            return current;
        }
        Incomplete waiting = incomplete;
        if (waiting != null && System.nanoTime() - waiting.retryAt() < 0) {
            return waiting.origin();
        }
        String version = build.getIfAvailable() == null ? null : build.getIfAvailable().getVersion();
        String installation;
        try {
            installation = licenses.installationId();
        } catch (RuntimeException e) {
            log.warn("The installation id could not be read for the audit trail; events go without it until it "
                    + "can be: {}", e.getMessage());
            installation = null;
        }
        current = new AuditFormat.Origin(
                LicensingConfiguration.PRODUCT,
                version == null || version.isBlank() ? "dev" : version,
                hostname(),
                installation);
        if (installation != null) {
            origin = current;
            incomplete = null;
        } else {
            incomplete = new Incomplete(current, System.nanoTime() + INSTALLATION_RETRY.toNanos());
        }
        return current;
    }

    /** Asks for the installation id again at the next event: for a test. */
    void retryOriginNow() {
        Incomplete waiting = incomplete;
        if (waiting != null) {
            incomplete = new Incomplete(waiting.origin(), System.nanoTime());
        }
    }

    private List<AuditRecord> prepare(Collection<AuditRecord> events) {
        Instant now = Instant.now(clock);
        List<AuditRecord> prepared = new ArrayList<>(events.size());
        for (AuditRecord event : events) {
            AuditContext.capture(event);
            if (event.time() == null) {
                event.time(now);
            }
            prepared.add(event);
        }
        return prepared;
    }

    /** This transaction's pending events, registered with it on first use. */
    private Pending pending() {
        for (TransactionSynchronization synchronization : TransactionSynchronizationManager.getSynchronizations()) {
            if (synchronization instanceof Pending pending && pending.owner == this) {
                return pending;
            }
        }
        Pending pending = new Pending(this);
        TransactionSynchronizationManager.registerSynchronization(pending);
        return pending;
    }

    /** Appends under the chain-head lock. Runs just before the transaction commits. */
    private Written write(List<AuditRecord> events) {
        // The transaction's own changes go to the database first, taking their row locks before
        // the head's, as every transaction then does. Flushed after the head was locked, a change
        // to a row another transaction had already flushed waited for that transaction while
        // holding the head, which that one in turn waited for as it committed: a deadlock (AUD-9).
        entityManager.flush();
        AuditChainHead head = lockHead();

        List<String> lines = new ArrayList<>();
        boolean historyDone = historyChained;
        if (!historyDone) {
            // History that startup has not finished numbering goes first: one batch of it, so the
            // append stays short. The next append, or startup's run, takes the batch after.
            HistoryBatch batch = chainHistory(head, null, historyBatch);
            lines.addAll(batch.lines());
            historyDone = batch.last();
        }
        AuditFormat.Origin from = origin();
        for (AuditRecord event : events) {
            AuditEvent row = event.entity() != null ? event.entity() : AuditEvent.event(event.time(), null);
            lines.add(append(head, event, row, from));
            entityManager.persist(row);
        }
        entityManager.flush();
        return new Written(lines, head.getLastSeq(), historyDone, events);
    }

    /**
     * The chain head, locked for the rest of the transaction and read afresh. A writer waits at
     * most {@link #HEAD_LOCK_TIMEOUT} for it and then fails, as the database reports, rather than
     * waiting for ever behind a transaction that holds it. On PostgreSQL, whose lock waits have
     * no limit by default, Hibernate turns the hint into {@code set local lock_timeout} around
     * the lock statement. On H2 it ignores the hint; there the session's own
     * {@code LOCK_TIMEOUT} (two seconds unless the URL sets another) already bounds every wait.
     */
    private AuditChainHead lockHead() {
        AuditChainHead head = entityManager.find(AuditChainHead.class, AuditChainHead.ID);
        if (head == null) {
            throw new IllegalStateException("The audit chain head row is missing");
        }
        entityManager.refresh(head, LockModeType.PESSIMISTIC_WRITE,
                Map.of(LOCK_TIMEOUT_HINT, headLockTimeout.toMillis()));
        return head;
    }

    /** How long a writer waits for the chain head: a test's. */
    void headLockTimeout(Duration timeout) {
        this.headLockTimeout = timeout;
    }

    private String append(AuditChainHead head, AuditRecord event, AuditEvent row, AuditFormat.Origin from) {
        long seq = head.getLastSeq() + 1;
        String body = AuditFormat.body(seq, event, from, head.getLastHash());
        String hash = AuditFormat.hash(head.getLastHash(), body);
        String line = AuditFormat.line(body, hash);
        AuditRecord.Actor actor = event.actor();
        AuditRecord.Target target = event.target();
        AuditRecord.Source source = event.source();
        row.chain(
                seq,
                event.id(),
                event.category().id(),
                event.action(),
                event.outcome().id(),
                event.severity().id(),
                actor.type().id(),
                actor.id(),
                target == null ? null : target.type(),
                target == null ? null : target.id(),
                source == null ? null : source.ip(),
                hash,
                line);
        head.advance(seq, hash);
        return line;
    }

    /**
     * Numbers the next rows from before the format, oldest first (by time, then id), under the
     * head lock the caller holds: at most {@code limit} of them, after {@code after} where that
     * is given. Every row before the cursor is numbered already - by this run, or by another
     * replica's, whose batches take the oldest unnumbered rows just the same - so reading on
     * from it finds the same rows a read from the start would, without stepping over all those
     * numbered so far. The rows leave the persistence context once written.
     */
    private HistoryBatch chainHistory(AuditChainHead head, HistoryCursor after, int limit) {
        TypedQuery<AuditEvent> query = entityManager.createQuery(after == null
                        ? "select e from AuditEvent e where e.seq is null order by e.occurredAt, e.id"
                        : "select e from AuditEvent e where e.seq is null and (e.occurredAt > :at "
                                + "or (e.occurredAt = :at and e.id > :id)) order by e.occurredAt, e.id",
                        AuditEvent.class)
                .setMaxResults(limit);
        if (after != null) {
            query.setParameter("at", after.occurredAt()).setParameter("id", after.id());
        }
        List<AuditEvent> rows = query.getResultList();
        AuditFormat.Origin from = origin();
        List<String> lines = new ArrayList<>(rows.size());
        for (AuditEvent row : rows) {
            lines.add(append(head, fromEntry(row, true), row, from));
        }
        entityManager.flush();
        rows.forEach(entityManager::detach);
        HistoryCursor last = rows.isEmpty()
                ? after
                : new HistoryCursor(rows.getLast().getOccurredAt(), rows.getLast().getId());
        return new HistoryBatch(lines, head.getLastSeq(), last, rows.size() < limit);
    }

    /** An entry change as it is recorded now, by whoever is acting. */
    public static AuditRecord entry(AuditEvent entry) {
        return fromEntry(entry, false);
    }

    /**
     * An entry change - the records this application has always kept about the directory -
     * as an {@code ens-audit/1} event. Its kind maps onto a dotted action id and a category
     * ({@link AuditAction#id()}); the entry is the target, named by its DN.
     */
    static AuditRecord fromEntry(AuditEvent entry, boolean migrated) {
        AuditAction action = entry.getAction();
        AuditRecord event = AuditRecord.of(AuditRecord.Category.of(action.category()), action.id())
                .outcome(AuditRecord.Outcome.of(action.outcome()))
                .severity(AuditRecord.Severity.of(action.severity()))
                .time(entry.getOccurredAt())
                .entity(entry);
        if (entry.getSubjectType() != null) {
            event.target(entry.getSubjectType().name().toLowerCase(Locale.ROOT), entry.getSubjectDn(),
                    entry.getSubjectName());
        }
        event.detail("summary", entry.getSummary());
        if (entry.getSubjectId() != null) {
            event.detail("entryId", entry.getSubjectId());
        }
        if (entry.getCertificateFingerprint() != null) {
            event.detail("certificateFingerprint", entry.getCertificateFingerprint());
        }
        if (entry.getChannel() != null) {
            event.detail("channel", entry.getChannel());
        }
        if (entry.getTarget() != null) {
            event.detail("to", entry.getTarget());
        }
        if (event.outcome() != AuditRecord.Outcome.SUCCESS) {
            event.reason(entry.getSummary());
        }
        if (migrated) {
            event.detail("migrated", true);
            event.actor(actorNamed(entry.getActor(), false));
            event.markContextCaptured();
        } else {
            event.actor(actorNamed(entry.getActor(), true));
        }
        return event;
    }

    /** One of the jobs, or a person - in full, where it is whoever is signed in. */
    static AuditRecord.Actor actorNamed(String actor, boolean live) {
        if (actor == null || AuditActors.isJob(actor)) {
            return AuditRecord.Actor.system(actor);
        }
        if (live) {
            AuditRecord.Actor current = AuditContext.currentActor();
            if (actor.equals(current.id())) {
                return current;
            }
        }
        return new AuditRecord.Actor(AuditRecord.ActorType.USER, actor, null, List.of());
    }

    private void committed(Written written) {
        if (written.historyDone()) {
            historyChained = true;
        }
        EnsMetrics counting = metrics.getIfAvailable();
        if (counting != null) {
            written.events().forEach(event -> counting.auditEvent(event.category().id(), event.outcome().id()));
        }
        emit(written.lines(), written.lastSeq());
    }

    /** Committed lines to stdout and the file, and the forwarders told there is more. */
    private void emit(List<String> lines, long lastSeq) {
        sinks.emit(lines, lastSeq);
        AuditDeliveryService forwarders = delivery.getIfAvailable();
        if (forwarders != null && !lines.isEmpty()) {
            forwarders.wake();
        }
    }

    private static String hostname() {
        String env = System.getenv("HOSTNAME");
        if (env != null && !env.isBlank()) {
            return env;
        }
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "unknown";
        }
    }

    /** What an append wrote; {@code historyDone} once no row from before the format is left. */
    private record Written(List<String> lines, long lastSeq, boolean historyDone, List<AuditRecord> events) {}

    /** Where a run of history batches has got to: the last row it numbered. */
    private record HistoryCursor(Instant occurredAt, long id) {}

    /** One batch of history: its lines, the head after it, and whether it was the last. */
    private record HistoryBatch(List<String> lines, long lastSeq, HistoryCursor after, boolean last) {}

    /** The events a transaction has recorded, written as it commits. */
    private static final class Pending implements TransactionSynchronization {

        private final AuditLog owner;
        private final List<AuditRecord> events = new ArrayList<>();
        private Written written;

        Pending(AuditLog owner) {
            this.owner = owner;
        }

        void add(List<AuditRecord> more) {
            events.addAll(more);
        }

        @Override
        public void beforeCommit(boolean readOnly) {
            if (events.isEmpty()) {
                return;
            }
            written = owner.write(List.copyOf(events));
            events.clear();
        }

        @Override
        public void afterCommit() {
            if (written != null) {
                owner.committed(written);
            }
        }

        @Override
        public int getOrder() {
            // After anything else that writes before the commit, so the lock is held for
            // as short a time as possible.
            return LOWEST_PRECEDENCE;
        }
    }
}
