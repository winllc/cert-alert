package com.winllc.certalert.inventory;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.service.ResourceNotFoundException;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Order;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Selection;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import org.springframework.beans.DirectFieldAccessor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The certificate inventory: every certificate the directory publishes, with who holds it,
 * narrowed by a {@link CertificateFilter}. Paged for the API and the page, streamed for an
 * export, counted for the expiry summary.
 */
@Service
public class CertificateInventory {

    /** Columns a list may be ordered by; anything else is refused rather than passed to the query. */
    public static final Set<String> SORTABLE =
            Set.of("notAfter", "notBefore", "subjectDn", "issuerDn", "keySize", "keyAlgorithm", "hashAlgorithm", "status", "id",
                    "pqcReadiness", "pqcKey", "pqcMigrateBy");

    private final CachedCertificateRepository certificates;
    private final EntityManager entityManager;
    private final Licensing licensing;
    private final Clock clock;
    private final TransactionTemplate readOnly;

    public CertificateInventory(
            CachedCertificateRepository certificates, EntityManager entityManager, Licensing licensing, Clock clock,
            PlatformTransactionManager transactions) {
        this.certificates = certificates;
        this.entityManager = entityManager;
        this.licensing = licensing;
        this.clock = clock;
        this.readOnly = new TransactionTemplate(transactions);
        this.readOnly.setReadOnly(true);
    }

    /** Expiry first, by default: what an inventory is mostly read for. */
    public static Sort sort(String sort) {
        if (sort == null || sort.isBlank()) {
            return Sort.by(Sort.Order.asc("notAfter"), Sort.Order.asc("id"));
        }
        String[] parts = sort.split(",");
        String property = parts[0].trim();
        if (!SORTABLE.contains(property)) {
            throw new IllegalArgumentException("Certificates can be sorted by " + String.join(", ", SORTABLE.stream().sorted().toList()));
        }
        boolean descending = parts.length > 1 && parts[1].trim().toLowerCase(Locale.ROOT).startsWith("desc");
        Sort.Order order = descending ? Sort.Order.desc(property) : Sort.Order.asc(property);
        return Sort.by(order, Sort.Order.asc("id"));
    }

    @Transactional(readOnly = true)
    public Page<CertificateInventoryRow> page(CertificateFilter filter, int page, int size, Sort sort) {
        Instant now = Instant.now(clock);
        boolean risks = risksShown();
        return certificates.findAll(specification(filter, now, true), PageRequest.of(page, size, sort))
                .map(certificate -> CertificateInventoryRow.of(certificate, now, risks));
    }

    @Transactional(readOnly = true)
    public long count(CertificateFilter filter) {
        return certificates.count(specification(filter, Instant.now(clock), false));
    }

    @Transactional(readOnly = true)
    public CertificateInventoryRow find(Long id) {
        CachedCertificate certificate = certificates.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("No certificate " + id));
        return CertificateInventoryRow.of(certificate, Instant.now(clock), risksShown());
    }

    /**
     * Every matching certificate, in order, one at a time, at most {@code limit} of them. A
     * negative limit is none. See {@link #forEachCertificate} for how they are read.
     */
    public long forEach(CertificateFilter filter, Sort sort, long limit, Consumer<CertificateInventoryRow> row) {
        Instant now = Instant.now(clock);
        boolean risks = risksShown();
        return forEachCertificate(filter, sort, limit, certificate -> CertificateInventoryRow.of(certificate, now, risks), row);
    }

    /**
     * The same walk for an export that needs more of each certificate than an inventory row
     * carries (the post-quantum one): {@code read} turns each cached certificate, owners
     * attached, into what {@code row} is handed.
     *
     * <p>Read {@value #CHUNK} at a time, each in a short read-only transaction of its own that
     * ends before the rows are handed on, and each following on from the last row of the one
     * before by the sort's own columns (so no chunk counts or skips the rows before it). An
     * export writes each row to whoever asked for it as fast as they read it: one held open
     * through a cursor kept a pooled connection, and an open transaction, for as long as the
     * slowest download took. {@code read} runs inside the transaction, so it may follow lazy
     * associations; {@code row} runs outside it. Rows changed while an export runs are in it as
     * they were when their chunk was read.
     */
    public <T> long forEachCertificate(
            CertificateFilter filter, Sort sort, long limit, Function<CachedCertificate, T> read, Consumer<T> row) {
        if (limit == 0) {
            return 0;
        }
        Instant now = Instant.now(clock);
        boolean risks = risksShown();
        boolean projects = licensing.shows("projects");
        List<Sort.Order> orders = keyed(sort);
        long written = 0;
        Object[] after = null;
        while (limit < 0 || written < limit) {
            int size = (int) (limit < 0 ? CHUNK : Math.min(CHUNK, limit - written));
            Object[] from = after;
            Chunk<T> chunk = readOnly.execute(status -> chunk(filter, now, risks, projects, orders, from, size, read));
            for (T item : chunk.rows()) {
                row.accept(item);
            }
            written += chunk.rows().size();
            if (chunk.rows().size() < size) {
                break;
            }
            after = chunk.last();
        }
        return written;
    }

    /** Rows read before they are handed on: one short transaction's worth. */
    static final int CHUNK = 500;

    private record Chunk<T>(List<T> rows, Object[] last) {}

    /** The sort, ending in the id so that every row has a place of its own to follow on from. */
    private static List<Sort.Order> keyed(Sort sort) {
        List<Sort.Order> orders = new ArrayList<>();
        for (Sort.Order order : sort) {
            orders.add(order);
            if (order.getProperty().equals("id")) {
                return orders; // anything after a unique column changes nothing
            }
        }
        orders.add(Sort.Order.asc("id"));
        return orders;
    }

    private <T> Chunk<T> chunk(CertificateFilter filter, Instant now, boolean risks, boolean projects,
                               List<Sort.Order> orders, Object[] after, int size, Function<CachedCertificate, T> read) {
        List<CachedCertificate> certificates;
        if (after == null) {
            certificates = select(filter, now, risks, projects, orders, null, size);
        } else {
            // The rows after the last one in two runs, each a single range of an index on the
            // sort's columns that is read in order and stopped at the chunk's size: the rest of
            // the values, then the rows with none, which come last whichever way the column is
            // sorted. One predicate for both - "later, or null" - is a range of nothing: for
            // every chunk PostgreSQL read the index from its start and threw away the rows
            // before the last (or read and sorted all those after it), so the 400 chunks of a
            // 200,000-row export each read up to the whole table.
            Sort.Order lead = orders.getFirst();
            List<Sort.Order> tail = orders.subList(1, orders.size());
            Object[] tailAfter = Arrays.copyOfRange(after, 1, after.length);
            Object value = after[0];
            if (value != null) {
                certificates = new ArrayList<>(select(filter, now, risks, projects, orders,
                        (builder, root) -> laterValues(builder, root, lead, value, tail, tailAfter), size));
                if (certificates.size() < size && !neverNull(lead)) {
                    certificates.addAll(select(filter, now, risks, projects, orders,
                            (builder, root) -> builder.isNull(root.get(lead.getProperty())), size - certificates.size()));
                }
            } else {
                certificates = select(filter, now, risks, projects, orders, (builder, root) -> {
                    Predicate none = builder.isNull(root.get(lead.getProperty()));
                    return tail.isEmpty() ? none : builder.and(none, following(builder, root, tail, tailAfter));
                }, size);
            }
        }
        List<T> rows = new ArrayList<>(certificates.size());
        for (CachedCertificate certificate : certificates) {
            rows.add(read.apply(certificate));
        }
        Object[] last = null;
        if (!certificates.isEmpty()) {
            DirectFieldAccessor fields = new DirectFieldAccessor(certificates.getLast());
            last = orders.stream().map(order -> fields.getPropertyValue(order.getProperty())).toArray();
        }
        entityManager.clear(); // so a long export's memory stays flat
        return new Chunk<>(rows, last);
    }

    /** Where a chunk starts: a condition on the certificate, or none for the first chunk. */
    @FunctionalInterface
    private interface Bound {
        Predicate on(CriteriaBuilder builder, Root<CachedCertificate> root);
    }

    /** Up to {@code size} matching certificates past {@code bound}, in the order given. */
    private List<CachedCertificate> select(CertificateFilter filter, Instant now, boolean risks, boolean projects,
                                           List<Sort.Order> orders, Bound bound, int size) {
        CriteriaBuilder builder = entityManager.getCriteriaBuilder();
        CriteriaQuery<CachedCertificate> query = builder.createQuery(CachedCertificate.class);
        Root<CachedCertificate> root = query.from(CachedCertificate.class);
        Specification<CachedCertificate> specification = CertificateSpecifications.of(
                filter == null ? CertificateFilter.NONE : filter, now, risks, projects, true);
        List<Predicate> where = new ArrayList<>();
        Predicate predicate = specification.toPredicate(root, query, builder);
        if (predicate != null) {
            where.add(predicate);
        }
        if (bound != null) {
            where.add(bound.on(builder, root));
        }
        List<Order> orderBy = new ArrayList<>();
        for (Sort.Order order : orders) {
            orderBy.add(order.isAscending() ? builder.asc(root.get(order.getProperty())) : builder.desc(root.get(order.getProperty())));
        }
        query.select(root).where(where.toArray(Predicate[]::new)).orderBy(orderBy);
        return entityManager.createQuery(query)
                .setHint("org.hibernate.readOnly", true)
                .setMaxResults(size)
                .getResultList();
    }

    /**
     * The rows whose leading column holds a value after {@code value} - or that value, and
     * the rest of the columns after {@code tailAfter} - but no null. Led by a bound on the
     * leading column alone ({@code >=} ascending, {@code <=} descending), which an index on
     * it, such as V49's on (not_after, id) for the default order, reads as one range.
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Predicate laterValues(CriteriaBuilder builder, Root<CachedCertificate> root, Sort.Order lead,
                                         Object value, List<Sort.Order> tail, Object[] tailAfter) {
        Expression path = root.get(lead.getProperty());
        Comparable v = (Comparable) value;
        Predicate beyond = lead.isAscending() ? builder.greaterThan(path, v) : builder.lessThan(path, v);
        if (tail.isEmpty()) {
            return beyond;
        }
        Predicate from = lead.isAscending() ? builder.greaterThanOrEqualTo(path, v) : builder.lessThanOrEqualTo(path, v);
        return builder.and(from, builder.or(beyond, builder.and(builder.equal(path, v), following(builder, root, tail, tailAfter))));
    }

    /** The id is never null: no run of nulls to read after its values, nor any to allow for. */
    private static boolean neverNull(Sort.Order order) {
        return order.getProperty().equals("id");
    }

    /**
     * The rows after {@code last} in the order given: equal on every column before one, and
     * after it on that one. The configured null ordering puts nulls last whichever way a
     * column is sorted (spring.jpa.properties.hibernate.order_by.default_null_ordering), so
     * after a value come the larger (or smaller) ones and then the nulls, and after a null only
     * the nulls.
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Predicate following(CriteriaBuilder builder, Root<CachedCertificate> root,
                                       List<Sort.Order> orders, Object[] last) {
        List<Predicate> any = new ArrayList<>();
        List<Predicate> equalSoFar = new ArrayList<>();
        for (int i = 0; i < orders.size(); i++) {
            Sort.Order order = orders.get(i);
            Expression path = root.get(order.getProperty());
            Comparable value = (Comparable) last[i];
            if (value != null) {
                Predicate beyond = order.isAscending() ? builder.greaterThan(path, value) : builder.lessThan(path, value);
                List<Predicate> here = new ArrayList<>(equalSoFar);
                here.add(neverNull(order) ? beyond : builder.or(beyond, builder.isNull(path)));
                any.add(builder.and(here.toArray(Predicate[]::new)));
                equalSoFar.add(builder.equal(path, value));
            } else {
                equalSoFar.add(builder.isNull(path));
            }
        }
        return builder.or(any.toArray(Predicate[]::new));
    }

    /** How the inventory stands: by state, by how soon, by owner. */
    public record ExpirySummary(
            Instant asOf,
            long total,
            Map<String, Long> byStatus,
            Map<String, Long> expiringWithinDays,
            long revoked,
            Map<String, Long> byOwnerType) {}

    /**
     * One query, every bucket a conditional count over the same filtered rows. It was eleven
     * counts, each repeating the whole filter - with a text search, eleven scans of the
     * certificates joined to both kinds of owner for one call.
     */
    @Transactional(readOnly = true)
    public ExpirySummary summary(CertificateFilter filter) {
        Instant now = Instant.now(clock);
        CriteriaBuilder builder = entityManager.getCriteriaBuilder();
        CriteriaQuery<Tuple> query = builder.createTupleQuery();
        Root<CachedCertificate> root = query.from(CachedCertificate.class);
        Predicate predicate = specification(filter, now, false).toPredicate(root, query, builder);
        if (predicate != null) {
            query.where(predicate);
        }
        List<CertificateStatus> statuses = List.of(CertificateStatus.VALID, CertificateStatus.EXPIRING_SOON, CertificateStatus.EXPIRED);
        int[] windows = {7, 30, 60, 90};
        List<Selection<?>> selections = new ArrayList<>();
        selections.add(builder.count(root));
        for (CertificateStatus status : statuses) {
            selections.add(countIf(builder, builder.equal(root.get("status"), status)));
        }
        for (int days : windows) {
            selections.add(countIf(builder, builder.between(root.get("notAfter"), now, now.plus(days, ChronoUnit.DAYS))));
        }
        selections.add(countIf(builder, builder.equal(root.get("revocationStatus"), RevocationStatus.REVOKED)));
        selections.add(countIf(builder, builder.isNotNull(root.get("user"))));
        selections.add(countIf(builder, builder.isNotNull(root.get("server"))));
        Tuple counts = entityManager.createQuery(query.multiselect(selections)).getSingleResult();

        int column = 0;
        long total = number(counts.get(column++));
        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (CertificateStatus status : statuses) {
            byStatus.put(status.name(), number(counts.get(column++)));
        }
        Map<String, Long> within = new LinkedHashMap<>();
        for (int days : windows) {
            within.put(String.valueOf(days), number(counts.get(column++)));
        }
        long revoked = number(counts.get(column++));
        Map<String, Long> byOwner = new LinkedHashMap<>();
        byOwner.put(OwnerType.USER.name(), number(counts.get(column++)));
        byOwner.put(OwnerType.SERVER.name(), number(counts.get(column)));
        return new ExpirySummary(now, total, byStatus, within, revoked, byOwner);
    }

    private static Expression<Long> countIf(CriteriaBuilder builder, Predicate condition) {
        return builder.sum(builder.<Long>selectCase().when(condition, 1L).otherwise(0L));
    }

    /** A sum over no rows is null. */
    private static long number(Object value) {
        return value == null ? 0 : ((Number) value).longValue();
    }

    /**
     * The filter as a query, for a table that pages it itself (the Post-quantum page's
     * DataTables table): owners fetched with the rows, not one query per row.
     */
    public Specification<CachedCertificate> specificationFor(CertificateFilter filter) {
        return specification(filter, Instant.now(clock), true);
    }

    private Specification<CachedCertificate> specification(CertificateFilter filter, Instant now, boolean fetchOwners) {
        return CertificateSpecifications.of(
                filter == null ? CertificateFilter.NONE : filter, now, risksShown(), licensing.shows("projects"), fetchOwners);
    }

    private boolean risksShown() {
        return licensing.shows("risky-names");
    }
}
