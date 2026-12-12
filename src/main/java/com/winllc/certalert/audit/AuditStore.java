package com.winllc.certalert.audit;

import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.repository.AuditEventRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Slice;
import org.springframework.data.domain.SliceImpl;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Reads the audit store: by seq for delivery and verification, by filter for the audit page. */
@Component
public class AuditStore {

    @PersistenceContext
    private EntityManager entityManager;

    private final AuditEventRepository repository;

    /** How long the recorded actions are used before they are read again. */
    static final Duration ACTIONS_FOR = Duration.ofHours(1);

    private volatile List<String> actions;
    private volatile long actionsReadAt;

    private final com.winllc.certalert.api.ApiProperties api;

    /** How many events each recent filter matched, and when that was counted (System.nanoTime). */
    private record Kept(long count, long at) {}

    /** The most recently used filters' counts; a handful, as a few people at a time read the log. */
    private final java.util.Map<AuditQuery, Kept> keptCounts = new java.util.LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(java.util.Map.Entry<AuditQuery, Kept> eldest) {
            return size() > KEPT_COUNTS;
        }
    };

    private static final int KEPT_COUNTS = 64;

    public AuditStore(AuditEventRepository repository, com.winllc.certalert.api.ApiProperties api) {
        this.repository = repository;
        this.api = api;
    }

    /** The last seq handed out. */
    @Transactional(readOnly = true)
    public long headSeq() {
        AuditChainHead head = entityManager.find(AuditChainHead.class, AuditChainHead.ID);
        return head == null ? 0 : head.getLastSeq();
    }

    /** The chain head: its seq and hash, and the last seq retention pruned and that event's hash. */
    public record ChainState(long lastSeq, String lastHash, long prunedThroughSeq, String prunedThroughHash) {}

    /** The chain head as it is now, read afresh. */
    @Transactional(readOnly = true)
    public ChainState chainState() {
        List<Object[]> rows = entityManager
                .createQuery("select h.lastSeq, h.lastHash, h.prunedThroughSeq, h.prunedThroughHash "
                        + "from AuditChainHead h where h.id = :id", Object[].class)
                .setParameter("id", AuditChainHead.ID)
                .getResultList();
        if (rows.isEmpty()) {
            return new ChainState(0, AuditFormat.GENESIS, 0, null);
        }
        Object[] row = rows.getFirst();
        return new ChainState(((Number) row[0]).longValue(), (String) row[1], ((Number) row[2]).longValue(),
                (String) row[3]);
    }

    /** Events after this seq, ascending, at most {@code limit}. */
    @Transactional(readOnly = true)
    public List<StoredEvent> after(long seq, int limit) {
        return entityManager
                .createQuery(
                        "select new com.winllc.certalert.audit.StoredEvent(e.seq, e.occurredAt, e.eventAction, "
                                + "e.severity, e.line) from AuditEvent e where e.seq > :seq order by e.seq",
                        StoredEvent.class)
                .setParameter("seq", seq)
                .setMaxResults(limit)
                .getResultList();
    }

    @Transactional(readOnly = true)
    public Optional<AuditEvent> bySeq(long seq) {
        return entityManager
                .createQuery("select e from AuditEvent e where e.seq = :seq", AuditEvent.class)
                .setParameter("seq", seq)
                .getResultStream()
                .findFirst();
    }

    /** Newest first: the {@code page}th page of {@code size}. Not counted; see {@link #count}. */
    @Transactional(readOnly = true)
    public Slice<AuditEvent> search(AuditQuery query, int page, int size) {
        return search(query, page, size, null);
    }

    /**
     * Newest first, without counting the matches (AUD-6). With {@code before}, the {@code size}
     * matches just below that seq - the page after one ending there - read by seq's index rather
     * than by skipping every row ahead of it, which gets slower the further back the page is.
     */
    @Transactional(readOnly = true)
    public Slice<AuditEvent> search(AuditQuery query, int page, int size, @org.jspecify.annotations.Nullable Long before) {
        int bounded = Math.clamp(size, 1, 200);
        Sort newestFirst = Sort.by(Sort.Direction.DESC, "seq");
        if (before == null) {
            Pageable pageable = PageRequest.of(
                    com.winllc.certalert.web.PageLimits.readable(page, bounded), bounded, newestFirst);
            return repository.findBy(query.toSpecification(), found -> found.slice(pageable));
        }
        Specification<AuditEvent> below = query.toSpecification()
                .and((root, q, cb) -> cb.lessThan(root.get("seq"), before));
        // One more than the page, to say whether there is another after it.
        List<AuditEvent> rows = repository.findBy(below, found -> found.sortBy(newestFirst).limit(bounded + 1).all());
        boolean more = rows.size() > bounded;
        return new SliceImpl<>(more ? rows.subList(0, bounded) : rows, PageRequest.of(0, bounded, newestFirst), more);
    }

    /**
     * How many events match, counted at most once per {@code cert-alert.api.table-total-kept-for}
     * for each filter: a count over a long trail reads all of it, and the log asked for one with
     * every page it showed. The figure can lag what has been appended since by that long.
     */
    @Transactional(readOnly = true)
    public long count(AuditQuery query) {
        Duration keptFor = api.getTableTotalKeptFor();
        boolean keeping = keptFor != null && keptFor.isPositive();
        long now = System.nanoTime();
        if (keeping) {
            synchronized (keptCounts) {
                Kept kept = keptCounts.get(query);
                if (kept != null && now - kept.at() < keptFor.toNanos()) {
                    return kept.count();
                }
            }
        }
        long counted = repository.count(query.toSpecification());
        if (keeping) {
            synchronized (keptCounts) {
                keptCounts.put(query, new Kept(counted, now));
            }
        }
        return counted;
    }

    /**
     * Every match at or below {@code upToSeq}, newest first, up to {@code limit}, a batch at a
     * time so an export does not hold the whole trail at once. Batches follow on by seq (each
     * below the last one handed over), so events appended meanwhile shift nothing, and no batch
     * counts the matches.
     *
     * <p>Each batch is read in a short transaction of its own, and handed over outside it: the
     * consumer is an export writing to a client that may be slow or stalled, and a transaction
     * held open for the whole download would hold a pooled connection, and PostgreSQL's cleanup
     * of dead rows, for as long as that took.
     *
     * @return how many were handed over
     */
    public int forEach(AuditQuery query, long upToSeq, int limit, Consumer<AuditEvent> consumer) {
        int handed = 0;
        long below = upToSeq + 1;
        while (handed < limit) {
            long bound = below;
            Specification<AuditEvent> page = query.toSpecification()
                    .and((root, q, cb) -> cb.lessThan(root.get("seq"), bound));
            int size = Math.min(1000, limit - handed);
            List<AuditEvent> batch = repository.findBy(page,
                    q -> q.sortBy(Sort.by(Sort.Direction.DESC, "seq")).limit(size).all());
            for (AuditEvent event : batch) {
                consumer.accept(event);
                handed++;
            }
            if (batch.size() < size) {
                break;
            }
            below = batch.getLast().getSeq();
        }
        return handed;
    }

    /**
     * Distinct action ids, for the audit page's filter: read at most hourly, since a distinct over
     * the whole trail reads every row.
     */
    @Transactional(readOnly = true)
    public List<String> actions() {
        List<String> cached = actions;
        if (cached == null || System.nanoTime() - actionsReadAt > ACTIONS_FOR.toNanos()) {
            cached = List.copyOf(entityManager
                    .createQuery("select distinct e.eventAction from AuditEvent e where e.eventAction is not null "
                            + "order by e.eventAction", String.class)
                    .getResultList());
            actions = cached;
            actionsReadAt = System.nanoTime();
        }
        return cached;
    }

    /** Lowest retained seq, or null when the store is empty. */
    @Transactional(readOnly = true)
    public Long firstSeq() {
        return entityManager.createQuery("select min(e.seq) from AuditEvent e", Long.class).getSingleResult();
    }

    @Transactional(readOnly = true)
    public Instant oldest() {
        return entityManager.createQuery("select min(e.occurredAt) from AuditEvent e where e.seq is not null",
                Instant.class).getSingleResult();
    }
}
