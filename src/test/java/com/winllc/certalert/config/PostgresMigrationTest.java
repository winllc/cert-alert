package com.winllc.certalert.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The migrations on PostgreSQL, configured as application-postgres.yml configures Flyway: in a
 * schema of their own, twice over (the second run finds nothing to do), with the indexes V42
 * builds CONCURRENTLY there and valid.
 *
 * <p>Runs only where a PostgreSQL to try them on is named, for example
 * {@code CERT_ALERT_TEST_POSTGRES_URL=jdbc:postgresql://localhost:5432/certalert?user=certalert}.
 * The default suite runs on H2, where V42 builds its indexes the ordinary way.
 */
@EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
class PostgresMigrationTest {

    @Test
    void theMigrationsRunAndTheConcurrentIndexesAreValid() {
        DriverManagerDataSource database = new DriverManagerDataSource(System.getenv("CERT_ALERT_TEST_POSTGRES_URL"));
        JdbcTemplate jdbc = new JdbcTemplate(database);
        String schema = "migration_" + UUID.randomUUID().toString().replace("-", "");
        try {
            for (int run = 0; run < 2; run++) {
                Flyway.configure()
                        .dataSource(database)
                        .schemas(schema)
                        .configuration(java.util.Map.of("flyway.postgresql.transactional.lock", "false"))
                        .load()
                        .migrate();
            }
            List<String> valid = jdbc.queryForList(
                    "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                            + "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? AND i.indisvalid",
                    String.class, schema);
            assertThat(valid).contains("idx_user_identifier_user", "idx_server_poc_server",
                    "idx_notification_address", "idx_notification_kind",
                    "idx_directory_user_lower_dn", "idx_directory_server_lower_dn",
                    "idx_cached_certificate_lower_key_algorithm", "idx_cached_certificate_lower_hash_algorithm",
                    "idx_cached_certificate_lower_pqc_key",
                    // V49: the refresh's walk over the certificates that are not expired (SYNC-13).
                    "idx_cached_certificate_open_id",
                    // V49: an export's chunks in the default order, expiry then id (DB-7).
                    "idx_cached_certificate_not_after_id");
            // V48: an endpoint test's checks have room to be kept whole (OUT-10).
            assertThat(jdbc.queryForObject(
                    "SELECT data_type || '(' || character_maximum_length || ')' FROM information_schema.columns "
                            + "WHERE table_schema = ? AND table_name = 'pqc_endpoint_test' AND column_name = 'checks'",
                    String.class, schema)).isEqualTo("character varying(100000)");
        } finally {
            jdbc.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
        }
    }
}
