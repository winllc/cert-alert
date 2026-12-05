package com.winllc.certalert.alert;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.service.AuditActors;
import com.winllc.certalert.service.AuditService;
import java.util.ArrayList;
import java.util.List;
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
 */
@Component
public class AlertDispatcher {

    private static final Logger log = LoggerFactory.getLogger(AlertDispatcher.class);

    private final List<AlertNotifier> notifiers;
    private final AuditService auditService;
    private final TransactionTemplate independent;

    public AlertDispatcher(
            List<AlertNotifier> notifiers, AuditService auditService, PlatformTransactionManager transactions) {
        this.notifiers = notifiers;
        this.auditService = auditService;
        this.independent = new TransactionTemplate(transactions);
        this.independent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public void dispatch(CertificateAlert alert) {
        if (notifiers.isEmpty()) {
            log.warn("No alert notifiers configured, dropping alert: {}", alert.summary());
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
            for (int i = 0; i < alerts.size(); i++) {
                deliver(alerts.get(i), actors.get(i));
            }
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
                        notifier.channelName(), alert.ownerName());
                continue;
            }
            try {
                // Each channel commits, or fails, on its own: what one of them wrote before
                // failing cannot drag the others' work down with it.
                independent.executeWithoutResult(status -> notifier.send(alert));
                records.add(record(alert, AuditAction.ALERT_SENT, notifier.channelName(), actor, null));
            } catch (RuntimeException e) {
                log.error("Alert channel '{}' failed to deliver alert for target '{}'",
                        notifier.channelName(), alert.ownerName(), e);
                records.add(record(alert, AuditAction.ALERT_FAILED, notifier.channelName(), actor, e.toString()));
            }
        }
        try {
            independent.executeWithoutResult(status -> auditService.recordAll(records));
        } catch (RuntimeException e) {
            log.error("Could not record the delivery of an alert for target '{}': {}",
                    alert.ownerName(), records.stream().map(AuditEvent::getSummary).toList(), e);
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
