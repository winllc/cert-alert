package com.winllc.certalert.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.TimeZone;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The check that PostgreSQL's sessions are in UTC (DB-8). The PostgreSQL cases run only where
 * one is named, as in {@link PostgresMigrationTest}. The driver gives a session the JVM's zone
 * when it connects, so they set the JVM's for the length of the connection.
 */
class SessionTimeZoneCheckTest {

    @Test
    void utcIsRecognisedUnderItsNamesAndNothingElseIs() {
        assertThat(SessionTimeZoneCheck.isUtc("UTC")).isTrue();
        assertThat(SessionTimeZoneCheck.isUtc("Etc/UTC")).isTrue();
        assertThat(SessionTimeZoneCheck.isUtc("GMT")).isTrue();
        assertThat(SessionTimeZoneCheck.isUtc("Etc/Zulu")).isTrue();
        // Zero in winter only.
        assertThat(SessionTimeZoneCheck.isUtc("Europe/London")).isFalse();
        assertThat(SessionTimeZoneCheck.isUtc("America/New_York")).isFalse();
        assertThat(SessionTimeZoneCheck.isUtc("<+00>-00")).isFalse();
        assertThat(SessionTimeZoneCheck.isUtc("")).isFalse();
    }

    @Test
    void anotherDatabaseIsNotChecked() {
        DriverManagerDataSource h2 = new DriverManagerDataSource("jdbc:h2:mem:zonecheck");
        assertThatCode(() -> SessionTimeZoneCheck.check(h2)).doesNotThrowAnyException();
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
    void aPostgresSessionInAnotherZoneStopsTheStart() {
        DriverManagerDataSource database = new DriverManagerDataSource(System.getenv("CERT_ALERT_TEST_POSTGRES_URL"));
        inJvmZone("America/New_York", () -> assertThatThrownBy(() -> SessionTimeZoneCheck.check(database))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("America/New_York")
                .hasMessageContaining("postgres profile"));
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
    void theProfilesInitialStatementPutsASessionInAnotherZoneInUtc() {
        com.zaxxer.hikari.HikariDataSource database = new com.zaxxer.hikari.HikariDataSource();
        database.setJdbcUrl(System.getenv("CERT_ALERT_TEST_POSTGRES_URL"));
        database.setConnectionInitSql("SET TIME ZONE 'UTC'");
        try (database) {
            inJvmZone("America/New_York",
                    () -> assertThatCode(() -> SessionTimeZoneCheck.check(database)).doesNotThrowAnyException());
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_POSTGRES_URL", matches = ".+")
    void aPostgresSessionInUtcStarts() {
        DriverManagerDataSource database = new DriverManagerDataSource(System.getenv("CERT_ALERT_TEST_POSTGRES_URL"));
        inJvmZone("UTC", () -> assertThatCode(() -> SessionTimeZoneCheck.check(database)).doesNotThrowAnyException());
    }

    private static void inJvmZone(String zone, Runnable check) {
        TimeZone before = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        try {
            check.run();
        } finally {
            TimeZone.setDefault(before);
        }
    }
}
