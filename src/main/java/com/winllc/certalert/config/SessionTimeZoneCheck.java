package com.winllc.certalert.config;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.DateTimeException;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Locale;
import javax.sql.DataSource;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.stereotype.Component;

/**
 * Refuses to start on a PostgreSQL whose sessions are not in UTC (DB-8).
 *
 * <p>Four columns are TIMESTAMP without a time zone (revocation_checked_at, revoked_at,
 * revocation_found_at, cleanup_attempted_at). An instant written to one is stored as the
 * session's local time and read back as though that were UTC, so in any other zone they drift
 * by its offset, and the cleanup's revoked-after cutoff and the staleness figures with them.
 * The postgres profile sets every session to UTC; a datasource pointed at PostgreSQL without
 * it gets the JVM's zone from the driver, which is UTC in the image but not necessarily on a
 * host of its own. (A URL's {@code options=-c TimeZone=UTC} does not help: the driver sends
 * the JVM's zone as a startup parameter of its own, and PostgreSQL applies that one last.)
 *
 * <p>Checked while the application starts rather than once it is ready, so that nothing has
 * been written in the wrong zone, and no scheduled job has run, by the time it stops. Other
 * databases are not checked: H2 keeps no session zone of its own.
 */
@Component
public class SessionTimeZoneCheck implements InitializingBean {

    private final DataSource dataSource;

    public SessionTimeZoneCheck(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void afterPropertiesSet() throws SQLException {
        check(dataSource);
    }

    /**
     * Throws if the data source is PostgreSQL and its sessions are not in UTC.
     *
     * @throws IllegalStateException saying what zone they are in and how to put them in UTC
     */
    public static void check(DataSource dataSource) throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            if (!connection.getMetaData().getDatabaseProductName().toLowerCase(Locale.ROOT).contains("postgres")) {
                return;
            }
            String zone;
            try (Statement statement = connection.createStatement();
                    ResultSet result = statement.executeQuery("SHOW TimeZone")) {
                result.next();
                zone = result.getString(1);
            }
            if (!isUtc(zone)) {
                // Not "options=-c TimeZone=UTC" on the URL: the driver sends the JVM's zone as a
                // startup parameter of its own, which PostgreSQL applies after the options.
                throw new IllegalStateException(("The PostgreSQL session time zone is %s, not UTC: dates in the"
                                + " revocation columns would be stored shifted by its offset. Start with the postgres"
                                + " profile (SPRING_PROFILES_ACTIVE=postgres), which puts every session in UTC; or set"
                                + " SPRING_DATASOURCE_HIKARI_CONNECTION_INIT_SQL=\"SET TIME ZONE 'UTC'\"; or run the"
                                + " JVM in UTC (-Duser.timezone=UTC).")
                        .formatted(zone));
            }
        }
    }

    /** UTC under any of its names (UTC, Etc/UTC, GMT, Zulu, ...), and no other zone. */
    static boolean isUtc(String zone) {
        if (zone == null || zone.isBlank()) {
            return false;
        }
        try {
            return ZoneId.of(zone).normalized().equals(ZoneOffset.UTC);
        } catch (DateTimeException e) {
            return false;
        }
    }
}
