package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.NotificationRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * A preview of a real entry's round-up shows what the round-up would send about them, and
 * nothing it would not: checked against a rehearsal of the round-up over the same entry.
 *
 * <p>It used to show everything the entry held up to the horizon - renewed certificates,
 * ones that expired years ago, a server's leftovers beside the one it stands on - so the
 * preview put in front of somebody a message nobody would ever be sent.
 */
@SpringBootTest
@ActiveProfiles("test")
class DigestPreviewsTest {

    private static final String DUE = "CN=Paula Due";
    private static final String LAPSED = "CN=Paula Lapsed";
    private static final String RENEWED = "CN=Paula Renewed";
    private static final String ANCIENT = "CN=Paula Ancient";
    private static final List<String> EVERY_SUBJECT = List.of(DUE, LAPSED, RENEWED, ANCIENT);

    @Autowired
    private DigestPreviews previews;

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private NotificationProperties properties;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    private Instant now;
    private boolean includeExpiredBefore;

    @BeforeEach
    void setUp() {
        includeExpiredBefore = properties.getDigest().isIncludeExpired();
        clear();
        now = Instant.now();
    }

    @AfterEach
    void tearDown() {
        properties.getDigest().setIncludeExpired(includeExpiredBefore);
        clear();
    }

    private void clear() {
        notifications.deleteAll();
        servers.deleteAll();
        users.deleteAll();
    }

    /**
     * Somebody with one certificate due, one that lapsed last month and was never replaced,
     * one due but already renewed, and one that expired 200 days ago - before the 90-day
     * look-back. The round-up writes about the first two, and so does the preview.
     */
    @Test
    void aPersonsPreviewHoldsWhatTheirRoundUpWouldAndNothingElse() {
        Long paula = paula();

        DigestPreviews.ForEntry preview = previews.forEntry(OwnerType.USER, paula).orElseThrow();

        assertThat(subjectsOf(preview)).containsExactly(LAPSED, DUE);
        assertThat(preview.note()).isNull();
        assertThat(subjectsIn(rehearsalFor("paula@example.gov"))).isEqualTo(subjectsOf(preview));
    }

    /** With expired certificates left out of the round-up, they are left out of the preview too. */
    @Test
    void withExpiredCertificatesLeftOutThePreviewLeavesThemOut() {
        Long paula = paula();
        properties.getDigest().setIncludeExpired(false);

        DigestPreviews.ForEntry preview = previews.forEntry(OwnerType.USER, paula).orElseThrow();

        assertThat(subjectsOf(preview)).containsExactly(DUE);
        assertThat(subjectsIn(rehearsalFor("paula@example.gov"))).isEqualTo(subjectsOf(preview));
    }

    /**
     * A server that publishes a certificate good for most of a year stands on it, and the
     * round-up says nothing about the old one beside it that runs out next week. The
     * preview says that nothing of the server's is due, rather than presenting the old one
     * as what would be sent. A server holding only that old certificate is written to about
     * it, in the rehearsal and the preview alike.
     */
    @Test
    void aServerStandingOnAGoodCertificateHasNothingDue() {
        Long www = server("www", "web-team@example.gov",
                certificate("CN=www.example.gov", 60, -300, CertificateStatus.VALID),
                certificate("CN=old.example.gov", 360, -5, CertificateStatus.EXPIRING_SOON));
        Long mail = server("mail", "mail-team@example.gov",
                certificate("CN=old.example.gov", 360, -5, CertificateStatus.EXPIRING_SOON));

        DigestPreviews.ForEntry standing = previews.forEntry(OwnerType.SERVER, www).orElseThrow();
        DigestPreviews.ForEntry due = previews.forEntry(OwnerType.SERVER, mail).orElseThrow();

        assertThat(standing.note()).startsWith("Today's round-up would not write about them");
        assertThat(rehearsalFor("web-team@example.gov")).isEmpty();
        assertThat(due.note()).isNull();
        assertThat(subjectsOf(due)).containsExactly("CN=old.example.gov");
        assertThat(rehearsalFor("mail-team@example.gov")).contains("CN=old.example.gov");
    }

    private Long server(String name, String contact, CachedCertificate... held) {
        DirectoryServer server = new DirectoryServer("cn=" + name + ",ou=servers");
        server.setCommonName(name + ".example.gov");
        server.setServerPocs(List.of(contact));
        for (CachedCertificate certificate : held) {
            server.addCertificate(certificate);
        }
        server.markSynced(now);
        server.refreshCertificateSummary();
        return servers.save(server).getId();
    }

    private Long paula() {
        DirectoryUser user = new DirectoryUser("uid=paula,ou=people");
        user.setUid("paula");
        user.setDisplayName("Paula");
        user.refreshIdentifiers("paula@example.gov");
        user.addCertificate(certificate(DUE, 360, -5, CertificateStatus.EXPIRING_SOON));
        user.addCertificate(certificate(LAPSED, 395, 30, CertificateStatus.EXPIRED));
        user.addCertificate(certificate(RENEWED, 360, -3, CertificateStatus.EXPIRING_SOON));
        user.addCertificate(certificate(RENEWED, 5, -360, CertificateStatus.VALID));
        user.addCertificate(certificate(ANCIENT, 565, 200, CertificateStatus.EXPIRED));
        user.markSynced(now);
        user.refreshCertificateSummary();
        return users.save(user).getId();
    }

    private static List<String> subjectsOf(DigestPreviews.ForEntry preview) {
        return preview.digest().getEntries().stream().map(ExpiryDigest.Entry::getSubjectDn).toList();
    }

    /** Which of the subjects this test uses the rehearsed message names, in the order it names them. */
    private static List<String> subjectsIn(String message) {
        return EVERY_SUBJECT.stream()
                .filter(message::contains)
                .sorted(java.util.Comparator.comparingInt(message::indexOf))
                .toList();
    }

    /** The text of what a rehearsal of the round-up would send to this address, if anything. */
    private String rehearsalFor(String address) {
        return notificationService.digest(true).messages().stream()
                .filter(message -> address.equals(message.to()))
                .map(NotificationMailer.Rendered::text)
                .collect(Collectors.joining("\n"));
    }

    /**
     * A certificate issued this many days ago, expiring this many days ago (negative: from
     * now). Its own serial and fingerprint, so two with one subject are two certificates.
     */
    private CachedCertificate certificate(String subjectDn, int issuedDaysAgo, int expiredDaysAgo,
            CertificateStatus status) {
        Instant notBefore = now.minus(Duration.ofDays(issuedDaysAgo));
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", Math.abs((long) (subjectDn + issuedDaysAgo).hashCode())),
                Integer.toHexString((subjectDn + issuedDaysAgo).hashCode()),
                subjectDn,
                "CN=Example CA",
                notBefore,
                now.minus(Duration.ofDays(expiredDaysAgo)),
                "SHA256withRSA",
                "SHA-256",
                "RSA",
                2048,
                null,
                now);
        certificate.updateStatus(status, now);
        return certificate;
    }
}
