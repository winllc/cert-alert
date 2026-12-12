package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.support.RecordedStatements;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The walks that read the certificates a page at a time, and the plans PostgreSQL makes for
 * them over an estate whose expired certificates far outnumber the rest, as they come to:
 * an entry goes on publishing the certificate it renewed away from.
 *
 * <p>The plans are checked where the tests run on PostgreSQL (the CI job that runs the suite
 * there), with the SQL Hibernate prepares for the walk itself, and both as PostgreSQL plans
 * it with the values (a custom plan) and as it plans it once for any values (a generic plan,
 * which a statement the driver keeps prepared comes to use).
 */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class CertificateWalkPlansTest {

    private static final long BASE_ID = 900_000_000L;
    private static final int EXPIRED = 200_000;

    @Autowired
    private CertificateRefreshPageProcessor refreshPages;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    @AfterEach
    void clearWhatWasSeeded() {
        jdbc.update("delete from cached_certificate where id >= ?", BASE_ID);
        jdbc.update("delete from directory_server where id >= ?", BASE_ID);
    }

    /**
     * The refresh names every status but EXPIRED, as literals in the SQL: a bound parameter
     * says nothing about which rows a generic plan may leave out.
     */
    @Test
    void theRefreshNamesTheStatusesItReadsInTheSql() {
        String sql = refreshSql(Instant.now(), 0);

        String expected = EnumSet.complementOf(EnumSet.of(CertificateStatus.EXPIRED)).stream()
                .map(status -> "'" + status.name() + "'")
                .sorted()
                .collect(Collectors.joining(","));
        Matcher in = Pattern.compile("status\\s+in\\s*\\(([^)?]*)\\)").matcher(sql);
        assertThat(in.find()).as(sql).isTrue();
        assertThat(Arrays.stream(in.group(1).replaceAll("\\s", "").split(",")).sorted().collect(Collectors.joining(",")))
                .as(sql)
                .isEqualTo(expected);
    }

    /** SYNC-13: the hourly refresh walks the certificates that are not expired, and no others. */
    @Test
    void onPostgresTheRefreshReadsNoExpiredCertificate() throws Exception {
        assumeTrue(postgres(), "PostgreSQL plans; the suite is on H2");
        Instant now = Instant.now();
        seed(now);
        Instant horizon = now.plus(Duration.ofDays(30));
        long afterId = BASE_ID + 120_000;
        String sql = refreshSql(horizon, afterId);

        for (String mode : new String[] {"force_custom_plan", "force_generic_plan"}) {
            String plan = plan(sql, mode, "'" + horizon + "'", String.valueOf(afterId), "500");
            assertThat(plan).as(mode + "\n" + plan)
                    .contains("idx_cached_certificate_open_id")
                    .doesNotContain("cached_certificate_pkey");
        }
    }

    /**
     * One server holding, by id, {@value #EXPIRED} expired certificates, 3,000 inside the
     * warning window and 50,000 well outside it, mixed together as renewals mix them.
     */
    private void seed(Instant now) {
        jdbc.update("insert into directory_server (id, dn, common_name, first_seen_at, last_synced_at) "
                        + "values (?, 'cn=walk.example.gov,ou=servers', 'walk.example.gov', ?, ?)",
                BASE_ID, Timestamp.from(now), Timestamp.from(now));
        int total = EXPIRED + 53_000;
        jdbc.update("""
                insert into cached_certificate (id, server_id, sha256_fingerprint, subject_dn, not_after, status, cached_at)
                select ? + g, ?, lpad(to_hex(g), 64, '0'), 'CN=walk-' || (g % 500),
                       case when g % 84 = 0 then ?::timestamptz + (1 + g % 25) * interval '1 day'
                            when g % 5 = 1 then ?::timestamptz + (60 + g % 700) * interval '1 day'
                            else ?::timestamptz - (1 + g % 3000) * interval '1 day' end,
                       case when g % 84 = 0 then 'EXPIRING_SOON' when g % 5 = 1 then 'VALID' else 'EXPIRED' end,
                       ?::timestamptz
                from generate_series(1, ?) g""",
                BASE_ID, BASE_ID, Timestamp.from(now), Timestamp.from(now), Timestamp.from(now), Timestamp.from(now),
                total);
        jdbc.execute("analyze cached_certificate");
        assertThat(jdbc.queryForObject("select count(*) from cached_certificate where id > ? and status = 'EXPIRED'",
                Long.class, BASE_ID)).isGreaterThan(190_000L);
    }

    /** The statement the refresh prepares to read a page, read in a transaction that is rolled back. */
    private String refreshSql(Instant horizon, long afterId) {
        RecordedStatements.clear();
        TransactionTemplate rolledBack = new TransactionTemplate(transactions);
        rolledBack.executeWithoutResult(status -> {
            status.setRollbackOnly();
            refreshPages.refreshPage(horizon, afterId, horizon.minus(Duration.ofDays(30)), 500);
        });
        return RecordedStatements.preparedSince().stream()
                .filter(sql -> sql.toLowerCase().contains("from cached_certificate"))
                .findFirst()
                .orElseThrow();
    }

    /**
     * The plan PostgreSQL makes for the statement, and what running it with these values did:
     * planned for the values ({@code force_custom_plan}) or once for any ({@code
     * force_generic_plan}).
     */
    private String plan(String sql, String mode, String... values) {
        // One connection for the session's PREPARE, the setting and the EXPLAIN.
        return new TransactionTemplate(transactions).execute(status -> {
            jdbc.execute("SET LOCAL plan_cache_mode = " + mode);
            jdbc.execute("PREPARE walk AS " + numbered(sql));
            try {
                return String.join("\n", jdbc.queryForList(
                        "EXPLAIN (ANALYZE, COSTS OFF) EXECUTE walk(" + String.join(", ", values) + ")", String.class));
            } finally {
                jdbc.execute("DEALLOCATE walk");
            }
        });
    }

    /** JDBC's placeholders as PostgreSQL's numbered ones. */
    private static String numbered(String sql) {
        StringBuilder out = new StringBuilder();
        int n = 0;
        for (char c : sql.toCharArray()) {
            out.append(c == '?' ? "$" + ++n : String.valueOf(c));
        }
        return out.toString();
    }

    private boolean postgres() {
        return jdbc.execute((java.sql.Connection connection) ->
                connection.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres"));
    }
}
