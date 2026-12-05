package com.winllc.certalert.session;

import com.winllc.certalert.audit.SessionAudit;
import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.security.SessionPolicy;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanClassLoaderAware;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Clears expired sessions out of the database, and records the signed-in ones among them as
 * {@code auth.session-expired} ({@code idle}) - what the container's own expiry does for
 * the in-memory store, and what Spring Session's own clean-up would not.
 *
 * <p>Once a minute, on one replica at a time (see {@link JobLocks}). A stored session's
 * expiry is a few minutes beyond its idle limit (see {@link SessionPolicy}), so one that
 * comes back is refused and recorded on that request instead; these are the ones that never
 * came back. A session that a sign-out or the policy ended is not recorded again.
 *
 * <p>A signed-in session with an idle limit is cleared {@link #AHEAD} before its stored
 * expiry - by then it is minutes past its idle limit. Spring Session deletes a session it
 * finds expired when a request asks for it, without a word: one that came back after its
 * stored expiry but before this got to it went unrecorded. Clearing it ahead means this gets
 * there first unless it has fallen behind.
 *
 * <p>A session nobody signed in to - one a visit to the sign-in page made for its CSRF token,
 * or a saved request - has nothing to record, and those are cleared in bulk, a few thousand
 * rows to a statement. The signed-in ones are read a batch at a time. Either way a pass keeps
 * going while there is more, for up to {@link #BUDGET}, so arrivals cannot outpace it.
 */
@Component
@EnableScheduling
@ConditionalOnProperty(prefix = "cert-alert.session", name = "store", havingValue = "jdbc")
public class SessionSweeper implements BeanClassLoaderAware {

    private static final Logger log = LoggerFactory.getLogger(SessionSweeper.class);

    /** Signed-in sessions looked at per batch. */
    private static final int BATCH = 500;

    /** Sessions nobody signed in to, deleted per statement. */
    private static final int BULK = 5_000;

    /** How long one pass may keep going while there is more to clear; the next takes the rest. */
    static final java.time.Duration BUDGET = java.time.Duration.ofSeconds(30);

    /**
     * How long before its stored expiry a signed-in session with an idle limit is cleared:
     * more than a sweep's interval and budget, well inside {@link SessionPolicy#STORED_SLACK}.
     */
    static final java.time.Duration AHEAD = java.time.Duration.ofMinutes(2);

    private final JdbcTemplate jdbc;
    private final JobLocks locks;
    private final SessionAudit audit;
    private final Clock clock;
    private ClassLoader classLoader = SessionSweeper.class.getClassLoader();

    public SessionSweeper(javax.sql.DataSource dataSource, JobLocks locks, SessionAudit audit, Clock clock) {
        // Its own, for its row limit: the shared one is everybody's.
        this.jdbc = new JdbcTemplate(dataSource);
        this.locks = locks;
        this.audit = audit;
        this.clock = clock;
        this.jdbc.setMaxRows(BATCH);
    }

    @Override
    public void setBeanClassLoader(ClassLoader classLoader) {
        this.classLoader = classLoader;
    }

    @Scheduled(fixedDelayString = "PT1M", initialDelayString = "PT1M")
    public void sweep() {
        try {
            locks.runExclusively("session-sweep", (Runnable) this::sweepOnce);
        } catch (RuntimeException e) {
            log.warn("Clearing expired sessions failed; it is tried again shortly", e);
        }
    }

    /** @return how many expired sessions were cleared */
    public int sweepOnce() {
        long now = clock.millis();
        long deadline = System.nanoTime() + BUDGET.toNanos();
        int cleared = 0;
        int deleted;
        do {
            deleted = jdbc.update(
                    "DELETE FROM SPRING_SESSION WHERE PRIMARY_ID IN (SELECT s.PRIMARY_ID FROM SPRING_SESSION s "
                            + "WHERE s.EXPIRY_TIME < ? AND NOT EXISTS (SELECT 1 FROM SPRING_SESSION_ATTRIBUTES a "
                            + "WHERE a.SESSION_PRIMARY_ID = s.PRIMARY_ID AND a.ATTRIBUTE_NAME = ?) LIMIT " + BULK + ")",
                    now, SessionPolicy.SIGNED_IN_AT);
            cleared += deleted;
        } while (deleted == BULK && System.nanoTime() < deadline);
        long ahead = now + AHEAD.toMillis();
        int looked;
        do {
            List<Map<String, Object>> expired = jdbc.queryForList(
                    "SELECT s.PRIMARY_ID, s.SESSION_ID FROM SPRING_SESSION s WHERE s.EXPIRY_TIME < ? "
                            + "OR (s.EXPIRY_TIME < ? AND EXISTS (SELECT 1 FROM SPRING_SESSION_ATTRIBUTES a "
                            + "WHERE a.SESSION_PRIMARY_ID = s.PRIMARY_ID AND a.ATTRIBUTE_NAME = ?)) "
                            + "ORDER BY s.EXPIRY_TIME",
                    now, ahead, SessionPolicy.IDLE_LIMIT);
            looked = expired.size();
            cleared += clear(expired, now, ahead);
        } while (looked == BATCH && System.nanoTime() < deadline);
        return cleared;
    }

    /** Clears these expired sessions one by one, recording the signed-in ones. */
    private int clear(List<Map<String, Object>> expired, long now, long ahead) {
        int cleared = 0;
        for (Map<String, Object> row : expired) {
            String primaryId = String.valueOf(row.get("PRIMARY_ID")).trim();
            String sessionId = String.valueOf(row.get("SESSION_ID")).trim();
            Map<String, Object> attributes = attributesOf(primaryId);
            long by = attributes.get(SessionPolicy.IDLE_LIMIT) != null ? ahead : now;
            // Deleted first, and only if it is still expired: a session used in the meantime
            // has moved its expiry on and is not this sweep's to clear or to record.
            if (jdbc.update("DELETE FROM SPRING_SESSION WHERE PRIMARY_ID = ? AND EXPIRY_TIME < ?", primaryId, by) == 0) {
                continue;
            }
            cleared++;
            if (attributes.get(SessionPolicy.SIGNED_IN_AT) != null
                    && attributes.get(SessionPolicy.ENDED) == null
                    && attributes.get(SessionPolicy.SIGNED_IN_AS) instanceof Authentication who) {
                audit.expired(who, sessionId, "idle", null);
            }
        }
        return cleared;
    }

    private Map<String, Object> attributesOf(String primaryId) {
        Map<String, Object> attributes = new HashMap<>();
        jdbc.query(
                "SELECT ATTRIBUTE_NAME, ATTRIBUTE_BYTES FROM SPRING_SESSION_ATTRIBUTES "
                        + "WHERE SESSION_PRIMARY_ID = ? AND ATTRIBUTE_NAME IN (?, ?, ?, ?)",
                rs -> {
                    String name = rs.getString(1);
                    try {
                        // Through the same allow-list as any stored attribute.
                        attributes.put(name, SessionAttributeSerialization.read(rs.getBytes(2), classLoader));
                    } catch (RuntimeException e) {
                        // A class that has changed since: the session is cleared regardless.
                        log.debug("Could not read {} of an expired session: {}", name, e.toString());
                    }
                },
                primaryId,
                SessionPolicy.SIGNED_IN_AT,
                SessionPolicy.SIGNED_IN_AS,
                SessionPolicy.ENDED,
                SessionPolicy.IDLE_LIMIT);
        return attributes;
    }
}
