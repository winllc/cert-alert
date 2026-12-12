package com.winllc.certalert.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The trigram indexes on PostgreSQL (DB-6): built where they are turned on, used by the
 * search the people table sends, and dropped where they are turned off. Runs where
 * {@code CERT_ALERT_TEST_POSTGRES_URL} names a PostgreSQL, as PostgresMigrationTest does.
 */
@EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
class TrigramIndexesTest {

    @Test
    void theyAreBuiltUsedAndDroppedAsConfigured() {
        String url = System.getenv("CERT_ALERT_TEST_POSTGRES_URL");
        String schema = "trigram_" + UUID.randomUUID().toString().replace("-", "");
        JdbcTemplate admin = new JdbcTemplate(new DriverManagerDataSource(url));
        try {
            admin.execute("CREATE SCHEMA " + schema);
            DriverManagerDataSource database =
                    new DriverManagerDataSource(url + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema);
            Flyway.configure()
                    .dataSource(database)
                    .schemas(schema)
                    .configuration(java.util.Map.of("flyway.postgresql.transactional.lock", "false"))
                    .load()
                    .migrate();
            JdbcTemplate jdbc = new JdbcTemplate(database);
            jdbc.update("INSERT INTO directory_user (id, dn, uid, display_name, email, certificate_count, "
                    + "certificate_status, first_seen_at, last_synced_at) "
                    + "SELECT g, 'uid=u' || g || ',ou=people', 'u' || g, 'Person ' || g, 'u' || g || '@example.gov', "
                    + "0, 'NONE', now(), now() FROM generate_series(1, 20000) g");
            jdbc.execute("ANALYZE directory_user");

            SearchIndexProperties on = new SearchIndexProperties();
            on.setTrigramIndexes(true);
            List<String> built = new TrigramIndexes(database, on).reconcile();

            assertThat(built).hasSize(TrigramIndexes.INDEXES.size());
            assertThat(validIndexes(jdbc, schema)).containsAll(built);
            // Nothing left to do the second time.
            assertThat(new TrigramIndexes(database, on).reconcile()).isEmpty();

            // The people table's global search, as the library writes it: every column OR'd.
            String plan = jdbc.queryForList("EXPLAIN SELECT count(*) FROM directory_user WHERE "
                            + "lower(display_name) LIKE '%zqx%' OR lower(uid) LIKE '%zqx%' OR lower(email) LIKE '%zqx%' "
                            + "OR lower(title) LIKE '%zqx%' OR lower(employee_type) LIKE '%zqx%' "
                            + "OR lower(duty_organization) LIKE '%zqx%' OR lower(country_of_affiliation) LIKE '%zqx%' "
                            + "OR lower(dn) LIKE '%zqx%'", String.class)
                    .stream().collect(Collectors.joining("\n"));
            assertThat(plan).contains("BitmapOr").contains("idx_directory_user_trgm_display_name");

            SearchIndexProperties off = new SearchIndexProperties();
            List<String> dropped = new TrigramIndexes(database, off).reconcile();
            assertThat(dropped).containsExactlyInAnyOrderElementsOf(built);
            assertThat(validIndexes(jdbc, schema)).noneMatch(name -> name.contains("_trgm_"));
        } finally {
            admin.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
        }
    }

    private static List<String> validIndexes(JdbcTemplate jdbc, String schema) {
        return jdbc.queryForList(
                "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                        + "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? AND i.indisvalid",
                String.class, schema);
    }
}
