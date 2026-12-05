package com.winllc.certalert.audit;

import com.winllc.certalert.config.AuditProperties;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Pruning: the only thing that ever deletes from the audit trail.
 *
 * <p>Off unless configured: {@code ENS_AUDIT_RETENTION_DAYS} (default 0, keep forever) or,
 * where that is 0, the older {@code cert-alert.audit.retention.enabled} and
 * {@code .after}, which keep working. Removes events older than the window that every
 * enabled forwarding output has already delivered, never the newest event (the chain's
 * head), and records {@code audit.pruned} with the count and the seq range removed.
 */
@Component
public class AuditRetention {

    private static final Logger log = LoggerFactory.getLogger(AuditRetention.class);

    @PersistenceContext
    private EntityManager entityManager;

    private final EnsAuditProperties properties;
    private final AuditProperties legacy;
    private final AuditStore store;
    private final AuditDeliveryService delivery;
    private final AuditLog audit;
    private final TransactionTemplate transaction;
    private final Clock clock;

    public AuditRetention(
            EnsAuditProperties properties,
            AuditProperties legacy,
            AuditStore store,
            AuditDeliveryService delivery,
            AuditLog audit,
            PlatformTransactionManager transactions,
            Clock clock) {
        this.properties = properties;
        this.legacy = legacy;
        this.store = store;
        this.delivery = delivery;
        this.audit = audit;
        this.transaction = new TransactionTemplate(transactions);
        this.clock = clock;
    }

    /** The retention window in days; 0 keeps everything. */
    public int retentionDays() {
        if (properties.getRetentionDays() > 0) {
            return properties.getRetentionDays();
        }
        AuditProperties.Retention old = legacy.getRetention();
        if (old.isEnabled() && old.getAfter() != null && !old.getAfter().isNegative()) {
            return (int) Math.max(1, old.getAfter().toDays());
        }
        return 0;
    }

    /** Where the setting came from, for the audit page. */
    public String describe() {
        int days = retentionDays();
        if (days == 0) {
            return "Kept forever (ENS_AUDIT_RETENTION_DAYS=0)";
        }
        String source = properties.getRetentionDays() > 0
                ? "ENS_AUDIT_RETENTION_DAYS"
                : "cert-alert.audit.retention.after";
        return "Events older than " + days + " day(s) are pruned daily once every output has delivered them ("
                + source + ")";
    }

    /** @return how many events were removed */
    public int prune() {
        int days = retentionDays();
        if (days <= 0) {
            return 0;
        }
        Instant cutoff = Instant.now(clock).minus(Duration.ofDays(days));
        long head = store.headSeq();
        long delivered = delivery.deliveredEverywhere(head);
        // Never the newest event: the head of the chain has to survive.
        long ceiling = Math.min(delivered, head - 1);
        if (ceiling <= 0) {
            return 0;
        }
        Long first = store.firstSeq();
        Long last = transaction.execute(status -> lastPrunable(ceiling, cutoff));
        if (first == null || last == null || last < first) {
            return 0;
        }
        // A chunk at a time, each its own transaction: the first run after retention is turned
        // on (or after a forwarder that had stalled catches up) can have millions of events to
        // remove, lines of up to 100 KB each. One statement for all of them held its locks and
        // its transaction for as long as that took, and a run that failed rolled back
        // everything and failed the same way the next day. Each chunk moves the anchor that
        // verification starts from with it, so the trail is whole after every one.
        long from = first;
        long through = from - 1;
        int removed = 0;
        try {
            while (through < last) {
                long upTo = Math.min(through + chunk, last);
                Chunk done = transaction.execute(status -> removeThrough(upTo));
                if (done == null) {
                    break;
                }
                removed += done.removed();
                through = done.through();
            }
        } finally {
            if (removed > 0) {
                recordPruned(removed, from, through, days, cutoff);
            }
        }
        return removed;
    }

    /** Events removed per transaction. */
    int chunk = 5_000;

    /**
     * The newest event that may go: no newer than {@code ceiling}, and before the first event at
     * or after the cutoff, so that what is pruned is an unbroken run from the oldest retained
     * event and the trail stays one contiguous stretch of the chain with one anchor.
     */
    private Long lastPrunable(long ceiling, Instant cutoff) {
        Long gap = entityManager.createQuery(
                        "select min(e.seq) from AuditEvent e where e.seq <= :ceiling and e.occurredAt >= :cutoff",
                        Long.class)
                .setParameter("ceiling", ceiling)
                .setParameter("cutoff", cutoff)
                .getSingleResult();
        long upTo = gap == null ? ceiling : gap - 1;
        return entityManager.createQuery("select max(e.seq) from AuditEvent e where e.seq <= :upTo", Long.class)
                .setParameter("upTo", upTo)
                .getSingleResult();
    }

    /** Removes the events up to {@code upTo}, and moves the anchor to the last of them. */
    private Chunk removeThrough(long upTo) {
        Object[] newest = entityManager.createQuery(
                        "select e.seq, e.hash from AuditEvent e where e.seq <= :upTo order by e.seq desc", Object[].class)
                .setParameter("upTo", upTo)
                .setMaxResults(1)
                .getResultStream().findFirst().orElse(null);
        if (newest == null) {
            return null;
        }
        long through = ((Number) newest[0]).longValue();
        int removed = entityManager.createQuery("delete from AuditEvent e where e.seq <= :through")
                .setParameter("through", through)
                .executeUpdate();
        // What verification anchors on, in the same transaction as the delete.
        entityManager.createQuery("update AuditChainHead h set h.prunedThroughSeq = :through, "
                        + "h.prunedThroughHash = :hash where h.id = :id and h.prunedThroughSeq < :through")
                .setParameter("through", through)
                .setParameter("hash", newest[1])
                .setParameter("id", AuditChainHead.ID)
                .executeUpdate();
        return new Chunk(through, removed);
    }

    private record Chunk(long through, int removed) {}

    private void recordPruned(int removed, long from, long to, int days, Instant cutoff) {
        log.info("Pruned {} audit event(s), seq {} to {}, older than {} day(s)", removed, from, to, days);
        audit.recordQuietly(AuditRecord.of(AuditRecord.Category.AUDIT, "audit.pruned")
                .actor(AuditRecord.Actor.system("audit retention"))
                .severity(AuditRecord.Severity.NOTICE)
                .detail("count", removed)
                .detail("fromSeq", from)
                .detail("toSeq", to)
                .detail("retentionDays", days)
                .detail("cutoff", AuditFormat.time(cutoff)));
    }
}
