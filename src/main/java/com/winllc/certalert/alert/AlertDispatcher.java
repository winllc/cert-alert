package com.winllc.certalert.alert;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.audit.AuditContext;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.service.AuditActors;
import com.winllc.certalert.service.AuditService;
import jakarta.annotation.PreDestroy;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Fans an alert out to every configured notifier, isolating channel failures.
 *
 * <p>Every attempt is audited, successful or not, against the entry the certificate belongs
 * to. "Was anybody told, and when" is the question this exists to answer, and a channel
 * that threw is a more important answer than one that did not.
 *
 * <p>An alert raised inside a transaction - a refresh page, a sweep batch - is held until
 * that transaction commits, and then each channel delivers it in a transaction of its own.
 * Three of the channels write to the database (the mail outbox, the webhook deliveries, the
 * notifications), and a channel that failed while joining the caller's transaction used to
 * mark it rollback-only: the page then failed at commit, its "delivery failed" records went
 * with it, and the same certificates were alerted, and failed, again next hour. Waiting for
 * the commit also means a page that rolls back - a sweep batch that is then retried entry by
 * entry - sends nothing, since the state that raised its alerts did not happen either, and
 * that its channels' queries no longer flush, or lock against, the page's pending changes.
 * The cost is a short window, between the commit and the delivery, in which a process that
 * dies loses alerts it had already marked as sent.
 *
 * <p>The delivery itself runs on a thread of its own (NOTIFY-3). The commit callback still
 * runs while the committed transaction holds its database connection, and each channel - and
 * the audit write - opened a second one there, for every alert the page raised: a few job
 * threads delivering a burst of alerts at once could hold half the pool while waiting for the
 * rest, and a channel that timed out waiting was recorded as failed and never retried. Handed
 * on, the committing thread releases its connection at once and delivery needs one at a
 * time. The queue is bounded; when it is full the committing thread delivers the alerts
 * itself, as it used to, rather than dropping them. Whoever raised the alert, and the request
 * it came from, go with it, so the audit trail reads as before. Alerts still queued when the
 * application stops are delivered before it does, for up to {@link #SHUTDOWN_WAIT}.
 */
@Component
public class AlertDispatcher {

    private static final Logger log = LoggerFactory.getLogger(AlertDispatcher.class);

    /** How many committed transactions' alerts may wait for delivery before commits deliver their own. */
    static final int QUEUE_CAPACITY = 10_000;

    /** How long a stopping application waits for queued alerts to be delivered. */
    static final java.time.Duration SHUTDOWN_WAIT = java.time.Duration.ofSeconds(30);

    private final List<AlertNotifier> notifiers;
    private final AuditService auditService;
    private final TransactionTemplate independent;
    private final ThreadPoolExecutor delivery;

    public AlertDispatcher(
            List<AlertNotifier> notifiers, AuditService auditService, PlatformTransactionManager transactions) {
        this.notifiers = notifiers;
        this.auditService = auditService;
        this.independent = new TransactionTemplate(transactions);
        this.independent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        // One thread keeps alerts in the order their transactions committed; a second starts
        // only once the queue is full, and past that the committing thread delivers.
        this.delivery = new ThreadPoolExecutor(1, 2, 60, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(QUEUE_CAPACITY),
                Thread.ofPlatform().name("alert-delivery-", 0).daemon(true).factory(),
                // Caller runs, also once shut down: the JDK's own policy drops the task then.
                (task, executor) -> task.run());
    }

    /**
     * Waits until every alert handed on so far has been delivered, or the time is up.
     *
     * @return whether nothing is left to deliver
     */
    public boolean awaitDelivered(java.time.Duration within) throws InterruptedException {
        long deadline = System.nanoTime() + within.toNanos();
        while (delivery.getActiveCount() > 0 || !delivery.getQueue().isEmpty()
                || delivery.getCompletedTaskCount() < delivery.getTaskCount()) {
            if (System.nanoTime() >= deadline) {
                return false;
            }
            Thread.sleep(5);
        }
        return true;
    }

    @PreDestroy
    void stopDelivery() throws InterruptedException {
        delivery.shutdown();
        if (!delivery.awaitTermination(SHUTDOWN_WAIT.toSeconds(), TimeUnit.SECONDS)) {
            log.warn("Stopped with {} alert batch(es) not yet delivered", delivery.getQueue().size());
            delivery.shutdownNow();
        }
    }

    public void dispatch(CertificateAlert alert) {
        if (notifiers.isEmpty()) {
            log.warn("No alert notifiers configured, dropping alert: {}", LogSafe.oneLine(alert.summary()));
            return;
        }
        String actor = AuditActors.current(AuditActors.SYSTEM);
        if (!TransactionSynchronizationManager.isActualTransactionActive()
                || !TransactionSynchronizationManager.isSynchronizationActive()) {
            deliver(alert, actor);
            return;
        }
        Pending pending = (Pending) TransactionSynchronizationManager.getResource(this);
        if (pending == null) {
            pending = new Pending();
            TransactionSynchronizationManager.bindResource(this, pending);
            TransactionSynchronizationManager.registerSynchronization(pending);
        }
        pending.add(alert, actor);
    }

    /** The alerts one transaction has raised, delivered in order once it commits. */
    private final class Pending implements TransactionSynchronization {

        private final List<CertificateAlert> alerts = new ArrayList<>();
        private final List<String> actors = new ArrayList<>();

        void add(CertificateAlert alert, String actor) {
            alerts.add(alert);
            actors.add(actor);
        }

        @Override
        public void afterCommit() {
            List<CertificateAlert> raised = List.copyOf(alerts);
            List<String> by = List.copyOf(actors);
            AuditContext.Carried origin = AuditContext.carry();
            Runnable work = () -> AuditContext.runCarried(origin, () -> {
                for (int i = 0; i < raised.size(); i++) {
                    deliver(raised.get(i), by.get(i));
                }
            });
            delivery.execute(work);
        }

        @Override
        public void afterCompletion(int status) {
            TransactionSynchronizationManager.unbindResourceIfPossible(AlertDispatcher.this);
            if (status != STATUS_COMMITTED && !alerts.isEmpty()) {
                log.debug("Dropping {} alert(s) raised in a transaction that did not commit", alerts.size());
            }
        }
    }

    private void deliver(CertificateAlert alert, String actor) {
        List<AuditEvent> records = new ArrayList<>(notifiers.size());
        for (AlertNotifier notifier : notifiers) {
            if (!notifier.isActive()) {
                log.debug("Alert channel '{}' is inactive; not delivering alert for target '{}'",
                        notifier.channelName(), LogSafe.oneLine(alert.ownerName()));
                continue;
            }
            try {
                // Each channel commits, or fails, on its own: what one of them wrote before
                // failing cannot drag the others' work down with it.
                independent.executeWithoutResult(status -> notifier.send(alert));
                records.add(record(alert, AuditAction.ALERT_SENT, notifier.channelName(), actor, null));
            } catch (RuntimeException e) {
                // The owner's name is the directory's, and so somebody's free text: kept to
                // one line here and below (NOTIFY-10).
                log.error("Alert channel '{}' failed to deliver alert for target '{}'",
                        notifier.channelName(), LogSafe.oneLine(alert.ownerName()), e);
                records.add(record(alert, AuditAction.ALERT_FAILED, notifier.channelName(), actor, e.toString()));
            }
        }
        try {
            independent.executeWithoutResult(status -> auditService.recordAll(records));
        } catch (RuntimeException e) {
            log.error("Could not record the delivery of an alert for target '{}': {}",
                    LogSafe.oneLine(alert.ownerName()),
                    LogSafe.oneLine(records.stream().map(AuditEvent::getSummary).toList()), e);
        }
    }

    private AuditEvent record(
            CertificateAlert alert, AuditAction action, String channel, String actor, String failure) {

        // The badge says what happened and the aside says through what, so the summary is
        // the alert itself rather than a restatement of both.
        String summary = action == AuditAction.ALERT_SENT
                ? alert.summary()
                : "%s - delivery failed: %s".formatted(alert.summary(), failure);
        return AuditEvent.about(
                        new AuditEvent.SubjectRef(
                                alert.ownerType(), alert.ownerId(), alert.ownerDn(), alert.ownerName()),
                        action,
                        truncate(summary, 1000),
                        alert.raisedAt())
                .by(actor)
                .through(channel)
                .to(truncate(alert.contact(), 320))
                .forCertificate(alert.certificateFingerprint());
    }

    /** The columns are bounded; a channel's exception, or a long list of contacts, is not. */
    private static String truncate(String value, int limit) {
        if (value == null || value.length() <= limit) {
            return value;
        }
        return value.substring(0, limit - 3) + "...";
    }
}
