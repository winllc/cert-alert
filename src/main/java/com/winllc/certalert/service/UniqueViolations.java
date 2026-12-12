package com.winllc.certalert.service;

import java.sql.SQLException;
import org.springframework.dao.DuplicateKeyException;

/**
 * Whether a refused write was refused by a unique constraint: something already there,
 * rather than a fault (WEB-7). Checking first and then inserting leaves a gap that two
 * requests at once both pass; the constraint closes it, and this tells its refusal apart
 * from a missing value or a broken reference, which really are faults.
 */
public final class UniqueViolations {

    /** The SQL state for a unique constraint, the same on PostgreSQL and H2. */
    private static final String UNIQUE = "23505";

    private UniqueViolations() {
    }

    /**
     * Spring's translation, or Hibernate's own exception: a write flushed before the commit by
     * the audit trail's before-commit step goes through the entity manager directly, and
     * reaches the caller untranslated.
     */
    public static boolean is(Throwable e) {
        if (e instanceof DuplicateKeyException) {
            return true;
        }
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof SQLException sql && UNIQUE.equals(sql.getSQLState())) {
                return true;
            }
            if (cause.getCause() == cause) {
                break;
            }
        }
        return false;
    }
}
