package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.alert.CertificateAlert;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Notification;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.NotificationRepository;
import com.winllc.certalert.repository.OutboundEmailRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.support.AllowedBaseDns;
import jakarta.mail.Address;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.context.ActiveProfiles;

/**
 * The allowed base DNs, end to end: what the round-up and an alert actually send, by email
 * and on the page, with only the mail transport stubbed.
 *
 * <p>Two servers with the same contacts and two people, one of each inside the list and one
 * outside. Everybody associated with the allowed ones hears; nobody hears about the others;
 * and with nothing on the list nobody hears anything, and the run says why.
 */
@SpringBootTest(properties = {
    "cert-alert.notifications.email.enabled=true",
    "cert-alert.notifications.email.from=cert-alert@example.gov"
})
@ActiveProfiles("test")
@ExtendWith(OutputCaptureExtension.class)
class AllowedBaseDnNotificationTest {

    @TestConfiguration
    static class MailConfiguration {

        @Bean
        CapturingMailSender mailSender() {
            return new CapturingMailSender();
        }
    }

    /** Everything a real sender does up to opening a socket. */
    static class CapturingMailSender extends JavaMailSenderImpl {

        private final List<MimeMessage> sent = new CopyOnWriteArrayList<>();

        @Override
        protected void doSend(MimeMessage[] messages, Object[] originalMessages) {
            for (MimeMessage message : messages) {
                try {
                    message.saveChanges();
                } catch (MessagingException e) {
                    throw new IllegalStateException(e);
                }
                sent.add(message);
            }
        }
    }

    @Autowired
    private ApplicationContext context;

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private ServerContactService contactService;

    @Autowired
    private ProjectService projectService;

    @Autowired
    private MailOutbox outbox;

    @Autowired
    private DigestPreviews previews;

    @Autowired
    private CapturingMailSender mailSender;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private OutboundEmailRepository outboundEmails;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private DirectoryUserRepository users;

    private Long insideServer;
    private Long outsideServer;
    private Long insidePerson;
    private Long outsidePerson;

    @BeforeEach
    void setUp() {
        notifications.deleteAll();
        outboundEmails.deleteAll();
        projects.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        mailSender.sent.clear();

        Instant now = Instant.now();
        // The people who look after the servers, under no allowed base themselves.
        Long contact = person("uid=carla,ou=staff,dc=elsewhere,dc=org", "carla@elsewhere.org", null, now);
        Long admin = person("uid=adam,ou=staff,dc=elsewhere,dc=org", "adam@elsewhere.org", null, now);
        // Two people with a certificate of their own about to expire.
        insidePerson = person("uid=ines,ou=people,dc=example,dc=com", "ines@example.com", "CN=ines", now);
        outsidePerson = person("uid=otto,ou=contractors,dc=example,dc=com", "otto@example.com", "CN=otto", now);

        insideServer = server("cn=web01,ou=servers,dc=example,dc=com", "web01.example.com", now);
        outsideServer = server("cn=web02,ou=lab,dc=example,dc=com", "web02.example.com", now);
        for (Long server : List.of(insideServer, outsideServer)) {
            contactService.addUser(server, contact, "test");
            var project = projectService.create("Project " + server, null, "test");
            projectService.addAdmin(project.getId(), admin);
            projectService.addServer(project.getId(), server);
        }

        AllowedBaseDns.in(context).only("ou=servers,dc=example,dc=com", "ou=people,dc=example,dc=com");
    }

    @AfterEach
    void restore() {
        AllowedBaseDns.in(context).restore();
    }

    @Test
    void theRoundUpWritesToEverybodyAboutAnAllowedEntryAndNobodyAboutTheRest(CapturedOutput output) {
        NotificationService.DigestResult result = notificationService.digest();
        outbox.deliverDue();

        // The allowed server's contact, its list and its project's administrator; the allowed
        // person about their own. One message each.
        assertThat(recipientsOfSentMail()).containsExactlyInAnyOrder(
                "carla@elsewhere.org", "team-list@example.com", "adam@elsewhere.org", "ines@example.com");
        assertThat(sentMailMentioning("web02.example.com")).as("the server outside the list").isEmpty();
        assertThat(sentMailMentioning("CN=otto")).as("the person outside the list").isEmpty();
        assertThat(sentMailMentioning("web01.example.com")).hasSize(3);

        assertThat(result.outsideAllowedDns()).isEqualTo(2);
        assertThat(result.note()).contains("2 directory entr(ies)").contains("outside the allowed base DNs");
        assertThat(output).contains("2 directory entr(ies) with something expiring are outside the allowed base DNs");

        // Nobody has a round-up on the page about them either.
        assertThat(notifications.findAll()).extracting(Notification::getSubjectId)
                .doesNotContain(outsideServer, outsidePerson);
    }

    @Test
    void anAlertIsRaisedForAnAllowedEntrysContactsAndNotForTheRest() {
        int toldInside = notificationService.notifyAbout(alert(OwnerType.SERVER, insideServer, "web01"));
        int toldOutside = notificationService.notifyAbout(alert(OwnerType.SERVER, outsideServer, "web02"));
        int toldPerson = notificationService.notifyAbout(alert(OwnerType.USER, insidePerson, "ines"));
        int toldOtherPerson = notificationService.notifyAbout(alert(OwnerType.USER, outsidePerson, "otto"));

        assertThat(toldInside).isEqualTo(3);
        assertThat(toldOutside).isZero();
        assertThat(toldPerson).isEqualTo(1);
        assertThat(toldOtherPerson).isZero();
        assertThat(notifications.findAll()).extracting(Notification::getRecipientAddress).containsExactlyInAnyOrder(
                "carla@elsewhere.org", "team-list@example.com", "adam@elsewhere.org", "ines@example.com");
    }

    @Test
    void anEmptyListSendsNothingAndSaysWhy(CapturedOutput output) {
        AllowedBaseDns.in(context).only();

        NotificationService.DigestResult result = notificationService.digest();
        outbox.deliverDue();
        NotificationService.DigestResult rehearsal = notificationService.digest(true);
        int alerted = notificationService.notifyAbout(alert(OwnerType.SERVER, insideServer, "web01"))
                + notificationService.notifyAbout(alert(OwnerType.USER, insidePerson, "ines"));

        assertThat(mailSender.sent).isEmpty();
        assertThat(outboundEmails.count()).isZero();
        assertThat(notifications.count()).isZero();
        assertThat(alerted).isZero();
        assertThat(result.peopleTold()).isZero();
        assertThat(result.emailsSent()).isZero();
        assertThat(result.note()).isEqualTo(AllowedBaseDnService.EMPTY_WARNING);
        assertThat(rehearsal.dryRun()).isTrue();
        assertThat(rehearsal.note()).isEqualTo(AllowedBaseDnService.EMPTY_WARNING);
        assertThat(output).contains("WARN").contains("Expiry digest: " + AllowedBaseDnService.EMPTY_WARNING);
    }

    /** A preview of an entry outside the list says that is why nobody would hear. */
    @Test
    void aPreviewSaysWhenTheListIsWhyNobodyWouldBeTold() {
        assertThat(previews.forEntry(OwnerType.SERVER, outsideServer)).get().satisfies(preview -> {
            assertThat(preview.address()).isNull();
            assertThat(preview.note()).contains("web02.example.com is not under any of the allowed base DNs");
        });
        assertThat(previews.forEntry(OwnerType.SERVER, insideServer)).get().satisfies(preview -> {
            assertThat(preview.address()).isNotNull();
            assertThat(preview.note()).isNull();
        });

        AllowedBaseDns.in(context).only();

        assertThat(previews.forEntry(OwnerType.USER, insidePerson)).get()
                .satisfies(preview -> assertThat(preview.note()).contains("No allowed base DNs are set"));
    }

    private CertificateAlert alert(OwnerType type, Long id, String name) {
        Instant now = Instant.now();
        String dn = type == OwnerType.USER
                ? users.findById(id).orElseThrow().getDn()
                : servers.findById(id).orElseThrow().getDn();
        return new CertificateAlert(type, id, name, dn, null, CertificateStatus.EXPIRED, Severity.CRITICAL,
                "CN=" + name + "-alert", "alert-" + type + "-" + id, "0A", now.minusSeconds(60), -1L, now);
    }

    private List<String> recipientsOfSentMail() {
        List<String> to = new ArrayList<>();
        for (MimeMessage message : mailSender.sent) {
            try {
                for (Address address : message.getAllRecipients()) {
                    to.add(address.toString());
                }
            } catch (MessagingException e) {
                throw new IllegalStateException(e);
            }
        }
        return to;
    }

    private List<MimeMessage> sentMailMentioning(String text) {
        return mailSender.sent.stream().filter(message -> textOf(message).contains(text)).toList();
    }

    /** The subject and every text part, decoded. */
    private static String textOf(MimeMessage message) {
        try {
            return message.getSubject() + "\n" + textOf((jakarta.mail.Part) message);
        } catch (MessagingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String textOf(jakarta.mail.Part part) {
        try {
            Object content = part.getContent();
            if (content instanceof String text) {
                return text;
            }
            if (content instanceof jakarta.mail.Multipart multipart) {
                StringBuilder all = new StringBuilder();
                for (int i = 0; i < multipart.getCount(); i++) {
                    all.append(textOf(multipart.getBodyPart(i))).append('\n');
                }
                return all.toString();
            }
            return "";
        } catch (java.io.IOException | MessagingException e) {
            throw new IllegalStateException(e);
        }
    }

    private Long person(String dn, String email, String certificateSubject, Instant now) {
        DirectoryUser user = new DirectoryUser(dn);
        String uid = dn.substring(4, dn.indexOf(','));
        user.setUid(uid);
        user.setDisplayName(uid);
        user.refreshIdentifiers(email);
        if (certificateSubject != null) {
            user.addCertificate(certificate(certificateSubject, now));
        }
        user.markSynced(now);
        user.refreshCertificateSummary();
        return users.save(user).getId();
    }

    private Long server(String dn, String name, Instant now) {
        DirectoryServer server = new DirectoryServer(dn);
        server.setCommonName(name);
        server.setServerPocs(List.of("team-list@example.com"));
        server.addCertificate(certificate("CN=" + name, now));
        server.markSynced(now);
        server.refreshCertificateSummary();
        return servers.save(server).getId();
    }

    private static CachedCertificate certificate(String subjectDn, Instant now) {
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", Math.abs((long) subjectDn.hashCode())), "01", subjectDn, "CN=Example CA",
                now.minus(Duration.ofDays(365)), now.plus(Duration.ofDays(5)), "SHA256withRSA", "SHA-256", "RSA",
                2048, null, now);
        certificate.updateStatus(CertificateStatus.EXPIRING_SOON, now);
        return certificate;
    }
}
