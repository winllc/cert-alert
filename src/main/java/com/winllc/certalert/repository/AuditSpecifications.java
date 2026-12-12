package com.winllc.certalert.repository;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.OwnerType;
import java.time.Instant;
import java.util.Collection;
import org.springframework.data.jpa.domain.Specification;

/**
 * The filters the audit tables apply on top of DataTables' own search - the one on a
 * details page, which is always narrowed to that entry, and the one on the administration
 * page, which is narrowed to nothing until somebody narrows it.
 */
public final class AuditSpecifications {

    private AuditSpecifications() {}

    /**
     * One entry's records and nobody else's. Always applied: the table is on a details page,
     * and a page about one server has no business showing what happened to another.
     */
    public static Specification<AuditEvent> subject(OwnerType subjectType, Long subjectId) {
        return (root, query, builder) -> builder.and(
                builder.equal(root.get("subjectType"), subjectType), builder.equal(root.get("subjectId"), subjectId));
    }

    /** Changes to a directory entry, rather than the trail's other events. */
    public static Specification<AuditEvent> aboutAnEntry() {
        return (root, query, builder) -> builder.isNotNull(root.get("subjectType"));
    }

    /** People or servers, without naming one of them. */
    public static Specification<AuditEvent> subjectTypeIs(OwnerType subjectType) {
        if (subjectType == null) {
            return (root, query, builder) -> null;
        }
        return (root, query, builder) -> builder.equal(root.get("subjectType"), subjectType);
    }

    /**
     * What it was about, by name or by distinguished name - the two the record carries,
     * copied in when it was written so they survive the entry being pruned. The term is
     * matched as typed ({@link LikePatterns}): a DN as LDAP writes it, escaped comma and all,
     * finds that DN, and an {@code _} is an underscore rather than any character.
     */
    public static Specification<AuditEvent> subjectLike(String term) {
        if (term == null || term.isBlank()) {
            return (root, query, builder) -> null;
        }
        String pattern = LikePatterns.contains(term);
        return (root, query, builder) -> builder.or(
                builder.like(builder.lower(root.get("subjectName")), pattern, LikePatterns.ESCAPE),
                builder.like(builder.lower(root.get("subjectDn")), pattern, LikePatterns.ESCAPE));
    }

    /**
     * Who did it, matched on part of the name: a person as the directory names them, or one
     * of the jobs - "sync", "changelog", "expiry refresh", "prune".
     */
    public static Specification<AuditEvent> actorLike(String term) {
        if (term == null || term.isBlank()) {
            return (root, query, builder) -> null;
        }
        String pattern = LikePatterns.contains(term);
        return (root, query, builder) -> builder.like(builder.lower(root.get("actor")), pattern, LikePatterns.ESCAPE);
    }

    /**
     * What happened inside a stretch of time. Either end may be left open, and the upper
     * one is exclusive - the caller passes the start of the day after the one it means.
     */
    public static Specification<AuditEvent> occurredBetween(Instant from, Instant to) {
        if (from == null && to == null) {
            return (root, query, builder) -> null;
        }
        return (root, query, builder) -> {
            if (from == null) {
                return builder.lessThan(root.get("occurredAt"), to);
            }
            if (to == null) {
                return builder.greaterThanOrEqualTo(root.get("occurredAt"), from);
            }
            return builder.and(
                    builder.greaterThanOrEqualTo(root.get("occurredAt"), from),
                    builder.lessThan(root.get("occurredAt"), to));
        };
    }

    /** Narrowed to particular kinds of event: what was sent, what was edited. */
    public static Specification<AuditEvent> actionIn(Collection<AuditAction> actions) {
        if (actions == null || actions.isEmpty()) {
            return (root, query, builder) -> null;
        }
        return (root, query, builder) -> root.get("action").in(actions);
    }
}
