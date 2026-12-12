package com.winllc.certalert.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/**
 * V47 (WEB-7, DB-9): names that differ only in case are refused by the database, and an
 * installation that already has some upgrades without renaming them.
 */
class CaseInsensitiveNamesMigrationTest {

    @Test
    void onH2() {
        SingleConnectionDataSource database = new SingleConnectionDataSource(
                "jdbc:h2:mem:v47-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", "", true);
        try {
            upgradesAndRefuses(database, Flyway.configure().dataSource(database), "");
        } finally {
            database.destroy();
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
    void onPostgres() {
        DriverManagerDataSource database = new DriverManagerDataSource(System.getenv("CERT_ALERT_TEST_POSTGRES_URL"));
        String schema = "v47_" + UUID.randomUUID().toString().replace("-", "");
        try {
            upgradesAndRefuses(database, Flyway.configure().dataSource(database).schemas(schema)
                    .configuration(Map.of("flyway.postgresql.transactional.lock", "false")), schema + ".");
        } finally {
            new JdbcTemplate(database).execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
        }
    }

    private static void upgradesAndRefuses(DataSource database, FluentConfiguration flyway, String in) {
        JdbcTemplate jdbc = new JdbcTemplate(database);
        flyway.target("46").load().migrate();
        // What two requests at once could leave behind before V47.
        jdbc.update("INSERT INTO " + in + "project (id, name, created_at) VALUES (1, 'Ops', CURRENT_TIMESTAMP)");
        jdbc.update("INSERT INTO " + in + "project (id, name, created_at) VALUES (2, 'OPS', CURRENT_TIMESTAMP)");
        jdbc.update("INSERT INTO " + in + "project (id, name, created_at) VALUES (3, 'Payroll', CURRENT_TIMESTAMP)");
        attribute(jdbc, in, 1, "Owner", "owner");
        attribute(jdbc, in, 2, "OWNER", "businessOwner");
        attribute(jdbc, in, 3, "Business owner", "BUSINESSOWNER");

        flyway.target("latest").load().migrate();

        assertThat(jdbc.queryForList("SELECT name || '=' || name_key FROM " + in + "project ORDER BY id", String.class))
                .as("nothing renamed; the later duplicate keyed apart")
                .containsExactly("Ops=ops", "OPS=ops #2", "Payroll=payroll");
        assertThat(jdbc.queryForList("SELECT name_key || '/' || ldap_attribute_key FROM " + in
                        + "server_attribute_definition ORDER BY id", String.class))
                .containsExactly("owner/owner", "owner #2/businessowner", "business owner/businessowner #3");

        assertThatThrownBy(() -> jdbc.update("INSERT INTO " + in
                        + "project (id, name, name_key, created_at) VALUES (4, 'payroll', 'payroll', CURRENT_TIMESTAMP)"))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO " + in + "server_attribute_definition (id, name, name_key,"
                        + " ldap_attribute, ldap_attribute_key, type, created_at, updated_at)"
                        + " VALUES (4, 'Other', 'other', 'Owner', 'owner', 'TEXT', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private static void attribute(JdbcTemplate jdbc, String in, long id, String name, String ldap) {
        jdbc.update("INSERT INTO " + in + "server_attribute_definition (id, name, ldap_attribute, type, created_at,"
                + " updated_at) VALUES (?, ?, ?, 'TEXT', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", id, name, ldap);
    }
}
