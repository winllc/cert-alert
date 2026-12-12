package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.support.JobRunsAwait;
import jakarta.persistence.EntityManagerFactory;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * A rehearsal of the round-up over more than it shows: it answers what a real run would do,
 * in as many queries however many servers there are, keeps only the first messages, and
 * leaves nothing behind - not a notification, not a queued message, not a webhook.
 *
 * <p>The estate: people with a certificate each about to expire, and servers about to expire
 * whose points of contact are named by address, added here, and running their project.
 */
@SpringBootTest(
        properties = {
            "spring.jpa.properties.hibernate.generate_statistics=true",
            "cert-alert.notifications.email.enabled=true",
            "cert-alert.notifications.email.from=cert-alert@example.gov"
        })
@ActiveProfiles("test")
class DigestRehearsalTest {

    private static final long BASE_ID = 700_000_000L;

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private NotificationProperties properties;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    @Autowired
    private WebApplicationContext context;

    private int capBefore;

    @BeforeEach
    void setUp() {
        capBefore = properties.getEmail().getMaxPerRun();
        clear();
    }

    @AfterEach
    void tearDown() {
        properties.getEmail().setMaxPerRun(capBefore);
        clear();
    }

    private void clear() {
        jdbc.update("delete from outbound_email");
        jdbc.update("delete from notification");
        jdbc.update("delete from job_run");
        jdbc.update("delete from project where id >= ?", BASE_ID);
        jdbc.update("delete from directory_server where id >= ?", BASE_ID);
        jdbc.update("delete from directory_user where id >= ?", BASE_ID);
    }

    /** Counts, note and cap as a real run gives them, the first 25 messages, and nothing written. */
    @Test
    void aRehearsalAnswersAsTheRealRunDoesAndWritesNothing() {
        seed(60, 20);
        properties.getEmail().setMaxPerRun(50);

        NotificationService.DigestResult rehearsal = notificationService.digest(true);

        assertThat(rehearsal.dryRun()).isTrue();
        assertThat(rehearsal.messages()).hasSize(NotificationService.DRY_RUN_PREVIEW_LIMIT);
        assertThat(rehearsal.emailsSent()).isEqualTo(50);
        assertThat(rehearsal.notMailed()).isPositive();
        assertThat(rehearsal.note()).contains("Stopped at the 50 message cap");
        assertThat(count("notification")).isZero();
        assertThat(count("outbound_email")).isZero();

        NotificationService.DigestResult real = notificationService.digest(false);

        assertThat(real.dryRun()).isFalse();
        assertThat(real.certificates()).isEqualTo(rehearsal.certificates());
        assertThat(real.peopleTold()).isEqualTo(rehearsal.peopleTold());
        assertThat(real.emailsSent()).isEqualTo(rehearsal.emailsSent());
        assertThat(real.notMailed()).isEqualTo(rehearsal.notMailed());
        assertThat(real.note()).isEqualTo(rehearsal.note());
        assertThat(count("notification")).isEqualTo(real.peopleTold());
        assertThat(count("outbound_email")).isEqualTo(50);
    }

    /** The previews are the messages a real run sends first, in the order it sends them. */
    @Test
    void thePreviewsAreTheFirstMessagesARealRunWouldSend() {
        seed(30, 5);
        properties.getEmail().setMaxPerRun(500);

        List<String> previewed = notificationService.digest(true).messages().stream()
                .map(message -> message.to() + "|" + message.subject())
                .toList();
        notificationService.digest(false);
        List<String> queued = jdbc.queryForList("select recipients, subject from outbound_email order by id")
                .stream()
                .limit(NotificationService.DRY_RUN_PREVIEW_LIMIT)
                .map(row -> row.get("RECIPIENTS") + "|" + row.get("SUBJECT"))
                .toList();

        assertThat(previewed).hasSize(NotificationService.DRY_RUN_PREVIEW_LIMIT).isEqualTo(queued);
    }

    /**
     * The points of contact of every server are resolved in a handful of queries, not
     * several per server: forty times the servers, the same number of statements.
     */
    @Test
    void aRehearsalAsksAsManyQueriesForManyServersAsForFew() {
        Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();

        seed(5, 5);
        notificationService.digest(true);
        statistics.clear();
        NotificationService.DigestResult few = notificationService.digest(true);
        long fewStatements = statistics.getPrepareStatementCount();

        clear();
        seed(5, 200);
        notificationService.digest(true);
        statistics.clear();
        NotificationService.DigestResult many = notificationService.digest(true);
        long manyStatements = statistics.getPrepareStatementCount();

        assertThat(many.peopleTold()).isGreaterThan(few.peopleTold());
        assertThat(manyStatements).as("statements for 200 servers against %d for 5", fewStatements)
                .isLessThanOrEqualTo(fewStatements + 2);
        assertThat(manyStatements).isLessThan(40);
    }

    /**
     * Asked for in the background, as the page asks, it answers through a run like any job
     * started by hand - and is not recorded as a run of the round-up, so no webhook hears
     * that it finished, and no notification or message is left behind.
     */
    @Test
    void inTheBackgroundItAnswersThroughARunAndStillWritesNothing() throws Exception {
        seed(30, 5);
        MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        var admin = user("admin").roles("ADMIN");

        JobRunsAwait.finished(mockMvc,
                        mockMvc.perform(post("/api/v1/notifications/digest?dryRun=true&background=true")
                                .with(admin)
                                .with(csrf())),
                        admin)
                .andExpect(jsonPath("$.state").value("SUCCEEDED"))
                .andExpect(jsonPath("$.job").value("expiry digest dry run"))
                .andExpect(jsonPath("$.result.dryRun").value(true))
                .andExpect(jsonPath("$.result.messages.length()").value(NotificationService.DRY_RUN_PREVIEW_LIMIT));

        assertThat(count("notification")).isZero();
        assertThat(count("outbound_email")).isZero();
        assertThat(jdbc.queryForObject(
                        "select count(*) from webhook_delivery", Long.class))
                .isZero();
        assertThat(jdbc.queryForObject(
                        "select count(*) from audit_event where event_action = 'job.completed' and line like ?",
                        Long.class, "%dry run%"))
                .isZero();
    }

    /** A rehearsal's answer kept on a run carries no more message text than it has room for. */
    @Test
    void aBackgroundAnswerKeepsOnlyTheMessagesThatFit() {
        seed(30, 0);
        NotificationService.DigestResult whole = notificationService.digest(true);
        int one = whole.messages().getFirst().text().length() + whole.messages().getFirst().html().length()
                + whole.messages().getFirst().subject().length();

        NotificationService.DigestResult trimmed = whole.withPreviewsWithin(one * 3 + one / 2);

        assertThat(trimmed.messages()).hasSize(3);
        assertThat(trimmed.emailsSent()).isEqualTo(whole.emailsSent());
        assertThat(trimmed.note()).isEqualTo(whole.note());
    }

    private long count(String table) {
        return jdbc.queryForObject("select count(*) from " + table, Long.class);
    }

    /**
     * People each holding a certificate that expires in the next fortnight, and servers each
     * holding one, named after a person by address in serverPOC, every other one with a
     * contact added here, all of them in one project with an administrator.
     */
    private void seed(int people, int servers) {
        Instant now = Instant.now();
        List<Object[]> users = new ArrayList<>();
        List<Object[]> identifiers = new ArrayList<>();
        List<Object[]> certificates = new ArrayList<>();
        long certificate = BASE_ID;
        for (int i = 0; i < people; i++) {
            long id = BASE_ID + i;
            String mail = "rehearsal" + i + "@example.gov";
            users.add(new Object[] {id, "uid=rehearsal" + i + ",ou=people", "rehearsal" + i, "Person " + i, mail,
                    Timestamp.from(now), Timestamp.from(now)});
            identifiers.add(new Object[] {id, mail});
            Instant notAfter = now.plus(Duration.ofDays(1 + i % 14)).plus(Duration.ofMinutes(i));
            certificates.add(certificate(++certificate, id, null, "CN=Person " + i, notAfter, now));
        }
        // Somebody to run the project, who holds nothing expiring of their own.
        long projectAdmin = BASE_ID + people;
        users.add(new Object[] {projectAdmin, "uid=rehearsal-admin,ou=people", "rehearsal-admin", "Project Admin",
                "rehearsal-admin@example.gov", Timestamp.from(now), Timestamp.from(now)});
        jdbc.batchUpdate("""
                insert into directory_user (id, dn, uid, display_name, email, first_seen_at, last_synced_at)
                values (?, ?, ?, ?, ?, ?, ?)""", users);
        jdbc.batchUpdate("insert into directory_user_identifier (user_id, identifier) values (?, ?)", identifiers);

        List<Object[]> rows = new ArrayList<>();
        List<Object[]> pocs = new ArrayList<>();
        List<Object[]> contacts = new ArrayList<>();
        List<Object[]> members = new ArrayList<>();
        for (int j = 0; j < servers; j++) {
            long id = BASE_ID + j;
            rows.add(new Object[] {id, "cn=r" + j + ".example.gov,ou=servers", "r" + j + ".example.gov",
                    Timestamp.from(now), Timestamp.from(now)});
            pocs.add(new Object[] {id, "rehearsal" + (j % Math.max(people, 1)) + "@example.gov"});
            if (j % 2 == 0) {
                contacts.add(new Object[] {id, id, null, "team" + j + "@example.gov", Timestamp.from(now)});
            }
            members.add(new Object[] {BASE_ID, id});
            certificates.add(certificate(++certificate, null, id, "CN=r" + j + ".example.gov",
                    now.plus(Duration.ofDays(2 + j % 10)).plus(Duration.ofMinutes(j)), now));
        }
        jdbc.batchUpdate("""
                insert into directory_server (id, dn, common_name, first_seen_at, last_synced_at)
                values (?, ?, ?, ?, ?)""", rows);
        jdbc.batchUpdate("insert into directory_server_poc (server_id, poc_value) values (?, ?)", pocs);
        jdbc.batchUpdate("insert into server_contact (id, server_id, user_id, email, added_at) values (?, ?, ?, ?, ?)",
                contacts);
        jdbc.update("insert into project (id, name, name_key, created_at) values (?, ?, ?, ?)", BASE_ID, "Rehearsal",
                "rehearsal", Timestamp.from(now));
        jdbc.update("insert into project_admin (project_id, user_id) values (?, ?)", BASE_ID, projectAdmin);
        jdbc.batchUpdate("insert into project_server (project_id, server_id) values (?, ?)", members);
        jdbc.batchUpdate("""
                insert into cached_certificate (id, user_id, server_id, sha256_fingerprint, serial_number, subject_dn,
                                                issuer_dn, not_before, not_after, status, cached_at, key_usage,
                                                key_algorithm, key_size)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", certificates);
    }

    private static Object[] certificate(long id, Long user, Long server, String subject, Instant notAfter, Instant now) {
        return new Object[] {id, user, server, "%064x".formatted(id), Long.toHexString(id), subject, "CN=Rehearsal CA",
                Timestamp.from(notAfter.minus(Duration.ofDays(365))), Timestamp.from(notAfter), "EXPIRING_SOON",
                Timestamp.from(now), "DIGITAL_SIGNATURE,KEY_ENCIPHERMENT", "RSA", 2048};
    }

    /** Takes a message and does nothing with it: a real run here measures what it builds. */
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
