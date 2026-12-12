package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.NotificationProperties;
import jakarta.persistence.EntityManagerFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.context.ActiveProfiles;

/**
 * How long the round-up takes over an estate the size of a real one, and how many queries
 * it asks: {@value #PEOPLE} people holding a pair each, {@value #SERVERS} servers holding two
 * certificates each - {@value #CERTIFICATES} certificates in all - with a few thousand inside
 * the lead window, servers naming their contacts by address, contacts added here, and
 * projects with administrators.
 *
 * <p>Tagged {@code benchmark}, so {@code ./gradlew test} leaves it out; {@code ./gradlew
 * benchmark} runs it (add {@code -Pprofile} for a flight recording). Each measurement is
 * printed and appended to {@code build/benchmark/digest.txt}. The database is in memory and
 * goes with the JVM.
 *
 * <p>The message sender does nothing, so a real run measures what this application does
 * - building, queueing and handing over the messages - rather than a mail server.
 */
@Tag("benchmark")
@SpringBootTest(
        properties = {
            "spring.datasource.url=jdbc:h2:mem:cert-alert-benchmark;DB_CLOSE_DELAY=-1",
            "spring.jpa.properties.hibernate.generate_statistics=true",
            "logging.level.com.winllc.certalert=INFO",
            "logging.level.org.hibernate.engine.internal.StatisticalLoggingSessionEventListener=WARN",
            "cert-alert.notifications.email.enabled=true",
            "cert-alert.notifications.email.from=cert-alert@example.gov"
        })
@ActiveProfiles("test")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DigestBenchmarkTest {

    static final int PEOPLE = 20_000;
    static final int SERVERS = 5_000;
    static final int CERTIFICATES = 2 * PEOPLE + 2 * SERVERS;
    static final int PROJECTS = 50;

    private static final long BASE_ID = 800_000_000L;
    private static final Path REPORT = Path.of("build", "benchmark", "digest.txt");

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private NotificationProperties properties;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    private Statistics statistics;
    private int capBefore;

    @BeforeAll
    void seed() {
        statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
        capBefore = properties.getEmail().getMaxPerRun();
        new Estate(Instant.now()).seed();
        assertThat(jdbc.queryForObject("select count(*) from cached_certificate where id >= ?", Long.class, BASE_ID))
                .isEqualTo(CERTIFICATES);
    }

    @AfterAll
    void tearDown() {
        properties.getEmail().setMaxPerRun(capBefore);
        jdbc.update("delete from outbound_email");
        jdbc.update("delete from notification");
        jdbc.update("delete from project where id >= ?", BASE_ID);
        jdbc.update("delete from directory_server where id >= ?", BASE_ID);
        jdbc.update("delete from directory_user where id >= ?", BASE_ID);
    }

    @Test
    void dryRunAndRealRun() throws IOException {
        line("");
        line("Estate: %d people, %d servers, %d certificates, %d projects".formatted(
                PEOPLE, SERVERS, CERTIFICATES, PROJECTS));

        // Warm: the first run pays for class loading, template parsing and the JIT.
        notificationService.digest(true);

        for (int cap : new int[] {500, 100_000}) {
            properties.getEmail().setMaxPerRun(cap);
            NotificationService.DigestResult dry = null;
            List<Measurement> runs = new ArrayList<>();
            for (int i = 0; i < 3; i++) {
                Measurement m = measure(() -> notificationService.digest(true));
                runs.add(m);
                dry = m.result();
            }
            assertThat(dry.dryRun()).isTrue();
            assertThat(jdbc.queryForObject("select count(*) from notification", Long.class)).isZero();
            assertThat(jdbc.queryForObject("select count(*) from outbound_email", Long.class)).isZero();
            report("dry run, max-per-run " + cap, runs, dry);
        }

        properties.getEmail().setMaxPerRun(500);
        Measurement first = measure(() -> notificationService.digest(false));
        report("real run, first (writes every round-up), max-per-run 500", List.of(first), first.result());
        Measurement second = measure(() -> notificationService.digest(false));
        report("real run, again (round-ups unchanged), max-per-run 500", List.of(second), second.result());
    }

    private Measurement measure(Supplier<NotificationService.DigestResult> run) {
        statistics.clear();
        long started = System.nanoTime();
        NotificationService.DigestResult result = run.get();
        long millis = Duration.ofNanos(System.nanoTime() - started).toMillis();
        return new Measurement(millis, statistics.getPrepareStatementCount(), statistics.getEntityLoadCount(), result);
    }

    private void report(String what, List<Measurement> runs, NotificationService.DigestResult result)
            throws IOException {
        long best = runs.stream().mapToLong(Measurement::millis).min().orElseThrow();
        long median = runs.stream().mapToLong(Measurement::millis).sorted().skip(runs.size() / 2).findFirst().orElseThrow();
        Measurement any = runs.getLast();
        line("%-58s | best %6d ms | median %6d ms | %6d statements | %7d entities loaded | certificates %d, people %d, emails %d, not mailed %d, previews %d, failures %d"
                .formatted(what, best, median, any.statements(), any.entities(), result.certificates(),
                        result.peopleTold(), result.emailsSent(), result.notMailed(), result.messages().size(),
                        result.failures().size()));
        line("    note: " + result.note());
    }

    private static void line(String text) throws IOException {
        System.out.println("[benchmark] " + text);
        Files.createDirectories(REPORT.getParent());
        Files.writeString(REPORT, text + System.lineSeparator(), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private record Measurement(long millis, long statements, long entities, NotificationService.DigestResult result) {}

    /**
     * The rows, in JDBC batches.
     *
     * <ul>
     *   <li>every person holds a signing and an encryption certificate issued together; one
     *       in seven of those pairs expires inside the next 29 days, one in fifty lapsed in
     *       the last two months, the rest are good for a year or two;
     *   <li>every server holds its current certificate and one that expired long ago; one in
     *       three of the current ones expires inside the window;
     *   <li>each server names a person as its point of contact by address, every tenth a
     *       role mailbox nobody has claimed as well, and every fifth has a contact added
     *       here; each project holds a hundred servers and two administrators.
     * </ul>
     */
    private final class Estate {

        private final Instant now;
        private long nextCertificate = BASE_ID;
        private final List<Object[]> certificates = new ArrayList<>();

        Estate(Instant now) {
            this.now = now;
        }

        void seed() {
            List<Object[]> people = new ArrayList<>();
            List<Object[]> identifiers = new ArrayList<>();
            for (int i = 0; i < PEOPLE; i++) {
                long id = BASE_ID + i;
                String mail = "p" + i + "@example.gov";
                people.add(new Object[] {id, "uid=p" + i + ",ou=people", "p" + i, "Person " + i, mail, mail,
                        Timestamp.from(now), Timestamp.from(now)});
                identifiers.add(new Object[] {id, mail});
                identifiers.add(new Object[] {id, "p" + i});
                Instant notAfter;
                String status;
                if (i % 7 == 0) {
                    notAfter = now.plus(Duration.ofDays(1 + i % 28)).plus(Duration.ofMinutes(i % 1440));
                    status = "EXPIRING_SOON";
                } else if (i % 50 == 1) {
                    notAfter = now.minus(Duration.ofDays(1 + i % 60));
                    status = "EXPIRED";
                } else {
                    notAfter = now.plus(Duration.ofDays(200 + i % 500));
                    status = "VALID";
                }
                Instant notBefore = notAfter.minus(Duration.ofDays(730));
                String subject = "CN=Person " + i + ",OU=People,O=Example";
                certificate(id, null, subject, notBefore, notAfter, status, "DIGITAL_SIGNATURE,NON_REPUDIATION");
                certificate(id, null, subject, notBefore.plusSeconds(5), notAfter.plusSeconds(5), status,
                        "KEY_ENCIPHERMENT");
            }
            batch("""
                    insert into directory_user (id, dn, uid, display_name, email, ic_email, first_seen_at, last_synced_at)
                    values (?, ?, ?, ?, ?, ?, ?, ?)""", people);
            batch("insert into directory_user_identifier (user_id, identifier) values (?, ?)", identifiers);

            List<Object[]> servers = new ArrayList<>();
            List<Object[]> pocs = new ArrayList<>();
            List<Object[]> contacts = new ArrayList<>();
            for (int j = 0; j < SERVERS; j++) {
                long id = BASE_ID + j;
                String cn = "s" + j + ".example.gov";
                servers.add(new Object[] {id, "cn=" + cn + ",ou=servers", cn, Timestamp.from(now), Timestamp.from(now)});
                pocs.add(new Object[] {id, "p" + (j * 3 % PEOPLE) + "@example.gov"});
                if (j % 10 == 0) {
                    pocs.add(new Object[] {id, "ops" + (j % 20) + "@example.gov"});
                }
                if (j % 5 == 0) {
                    contacts.add(new Object[] {id, id, BASE_ID + (j * 7 + 1) % PEOPLE, Timestamp.from(now)});
                }
                boolean expiring = j % 3 == 0;
                Instant notAfter = expiring
                        ? now.plus(Duration.ofDays(1 + j % 28)).plus(Duration.ofMinutes(j % 1440))
                        : now.plus(Duration.ofDays(100 + j % 300));
                String subject = "CN=" + cn;
                certificate(null, id, subject, notAfter.minus(Duration.ofDays(397)), notAfter,
                        expiring ? "EXPIRING_SOON" : "VALID", "DIGITAL_SIGNATURE,KEY_ENCIPHERMENT");
                Instant old = now.minus(Duration.ofDays(400 + j % 300));
                certificate(null, id, subject, old.minus(Duration.ofDays(397)), old, "EXPIRED",
                        "DIGITAL_SIGNATURE,KEY_ENCIPHERMENT");
            }
            batch("""
                    insert into directory_server (id, dn, common_name, first_seen_at, last_synced_at)
                    values (?, ?, ?, ?, ?)""", servers);
            batch("insert into directory_server_poc (server_id, poc_value) values (?, ?)", pocs);
            batch("insert into server_contact (id, server_id, user_id, added_at) values (?, ?, ?, ?)", contacts);
            flushCertificates();

            List<Object[]> projects = new ArrayList<>();
            List<Object[]> admins = new ArrayList<>();
            List<Object[]> members = new ArrayList<>();
            for (int k = 0; k < PROJECTS; k++) {
                long id = BASE_ID + k;
                projects.add(new Object[] {id, "Benchmark project " + k, "benchmark project " + k, Timestamp.from(now)});
                admins.add(new Object[] {id, BASE_ID + (k * 11 + 2) % PEOPLE});
                admins.add(new Object[] {id, BASE_ID + (k * 13 + 5) % PEOPLE});
                for (int s = 0; s < SERVERS / PROJECTS; s++) {
                    members.add(new Object[] {id, BASE_ID + k * (SERVERS / PROJECTS) + s});
                }
            }
            batch("insert into project (id, name, name_key, created_at) values (?, ?, ?, ?)", projects);
            batch("insert into project_admin (project_id, user_id) values (?, ?)", admins);
            batch("insert into project_server (project_id, server_id) values (?, ?)", members);
        }

        private void certificate(
                Long user, Long server, String subject, Instant notBefore, Instant notAfter, String status,
                String keyUsage) {
            nextCertificate++;
            certificates.add(new Object[] {nextCertificate, user, server, "%064x".formatted(nextCertificate),
                    Long.toHexString(nextCertificate), subject, "CN=Benchmark CA", Timestamp.from(notBefore),
                    Timestamp.from(notAfter), status, Timestamp.from(now), keyUsage, "RSA", 2048, "SHA-256"});
        }

        private void flushCertificates() {
            batch("""
                    insert into cached_certificate (id, user_id, server_id, sha256_fingerprint, serial_number,
                                                    subject_dn, issuer_dn, not_before, not_after, status,
                                                    cached_at, key_usage, key_algorithm, key_size, hash_algorithm)
                    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", certificates);
            certificates.clear();
        }

        private void batch(String sql, List<Object[]> rows) {
            for (int from = 0; from < rows.size(); from += 5_000) {
                jdbc.batchUpdate(sql, rows.subList(from, Math.min(rows.size(), from + 5_000)));
            }
        }
    }

    /** Takes the message and does nothing with it, so a real run measures this application. */
    @TestConfiguration
    static class NoMailServer {

        @Bean
        JavaMailSender mailSender() {
            return new JavaMailSenderImpl() {
                @Override
                protected void doSend(jakarta.mail.internet.MimeMessage[] messages, Object[] originalMessages) {}
            };
        }
    }
}
