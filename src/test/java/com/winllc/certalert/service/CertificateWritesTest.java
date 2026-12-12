package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.winllc.certalert.alert.AlertDispatcher;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.OutboundEmail;
import com.winllc.certalert.domain.RevocationMethod;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.OutboundEmailRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import com.winllc.certalert.support.RecordedStatements;
import com.winllc.certalert.support.TestCertificates;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Who writes a certificate's row, and what they write (DB-1, DB-2, DB-10).
 *
 * <p>The sweeps, the hourly refresh, the revocation run and the post-quantum walk all write
 * {@code cached_certificate}, under different locks. Each must write only what it changed:
 * nothing at all for a certificate that did not change, and never the columns another writer
 * owns, as they stood when it read them.
 */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class CertificateWritesTest {

    private static EmbeddedDirectory directory;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private CertificateRefreshPageProcessor refreshPages;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private CachedCertificateRepository certificates;

    @Autowired
    private OutboundEmailRepository outbox;

    @Autowired
    private PlatformTransactionManager transactions;

    @MockitoBean
    private AlertDispatcher alertDispatcher;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory();
    }

    @AfterAll
    static void stopDirectory() {
        if (directory != null) {
            directory.close();
        }
    }

    @DynamicPropertySource
    static void directoryProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.ldap.urls", () -> directory.url());
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
    }

    @BeforeEach
    void resetDatabase() {
        servers.deleteAll();
        users.deleteAll();
        outbox.deleteAll();
    }

    /** Re-syncing an unchanged directory writes no certificate (DB-2). */
    @Test
    void aSweepOfAnUnchangedDirectoryWritesNoCertificate() {
        directory.addUser("steady", "Steady State", "steady@example.gov",
                TestCertificates.expiringIn("steady", Duration.ofDays(300)));
        directory.addUser("nearly", "Nearly Due", "nearly@example.gov",
                TestCertificates.expiringIn("nearly", Duration.ofDays(10)));
        syncService.syncUsers();
        syncService.syncServers();
        assertThat(certificates.count()).isPositive();

        RecordedStatements.clear();
        syncService.syncUsers();
        syncService.syncServers();

        assertThat(RecordedStatements.since())
                .noneMatch(sql -> sql.startsWith("update cached_certificate"));
    }

    /**
     * A revocation committed while a sweep held the certificate is not put back by the sweep's
     * write (DB-2). Written whole, the sweep's UPDATE carried the revocation columns as it had
     * read them.
     */
    @Test
    void aRevocationRecordedUnderASweepIsNotPutBack() {
        directory.addUser("revoked-later", "Revoked Later", "revoked-later@example.gov",
                TestCertificates.expiringIn("revoked-later", Duration.ofDays(200)));
        syncService.syncUsers();
        Long id = certificateOf("uid=revoked-later," + EmbeddedDirectory.PEOPLE_DN).getId();
        Instant now = Instant.now();

        new TransactionTemplate(transactions).executeWithoutResult(sweep -> {
            CachedCertificate asTheSweepReadIt = certificates.findById(id).orElseThrow();
            assertThat(asTheSweepReadIt.getRevocationStatus()).isNotEqualTo(RevocationStatus.REVOKED);

            TransactionTemplate revocationRun = new TransactionTemplate(transactions);
            revocationRun.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            revocationRun.executeWithoutResult(run -> certificates.findById(id).orElseThrow()
                    .recordRevocation(RevocationStatus.REVOKED, RevocationMethod.CRL, now, null, "Listed", now));

            // The sweep's own change, to a column it owns.
            asTheSweepReadIt.alerted(Severity.WARNING);
        });

        CachedCertificate stored = certificates.findById(id).orElseThrow();
        assertThat(stored.getRevocationStatus()).isEqualTo(RevocationStatus.REVOKED);
        assertThat(stored.getLastAlertSeverity()).isEqualTo(Severity.WARNING);
    }

    /**
     * The hourly refresh moved a certificate on; a sweep whose clock reading is older does not
     * move it back, nor alert about it again (DB-1).
     */
    @Test
    void aSweepDoesNotMoveAStatusBackPastTheRefresh() {
        directory.addUser("crossing", "Crossing Over", "crossing@example.gov",
                TestCertificates.expiringIn("crossing", Duration.ofHours(2)));
        syncService.syncUsers();
        CachedCertificate certificate = certificateOf("uid=crossing," + EmbeddedDirectory.PEOPLE_DN);
        assertThat(certificate.getStatus()).isEqualTo(CertificateStatus.EXPIRING_SOON);
        clearInvocations(alertDispatcher);

        // The refresh, as it runs once the certificate has expired.
        Instant later = certificate.getNotAfter().plus(Duration.ofMinutes(5));
        refreshPages.refreshPage(later.plus(400, ChronoUnit.DAYS), 0, later, 500);
        assertThat(certificates.findById(certificate.getId()).orElseThrow().getStatus())
                .isEqualTo(CertificateStatus.EXPIRED);
        verify(alertDispatcher, times(1)).dispatch(any());

        // And a sweep still reading the time before it.
        syncService.syncUsers();

        assertThat(certificates.findById(certificate.getId()).orElseThrow().getStatus())
                .isEqualTo(CertificateStatus.EXPIRED);
        verify(alertDispatcher, times(1)).dispatch(any());
    }

    /** Sending a message writes its state, not its bodies and attachment again (DB-10). */
    @Test
    void sendingAMessageDoesNotWriteItsBodiesAgain() {
        Instant now = Instant.now();
        Long id = outbox.save(new OutboundEmail(OutboundEmail.Kind.DIGEST, "cert-alert@example.gov",
                List.of("someone@example.gov"), "Expiring", "x".repeat(10_000), "<p>x</p>", null, null, now)).getId();

        RecordedStatements.clear();
        new TransactionTemplate(transactions).executeWithoutResult(status -> outbox.findById(id).orElseThrow().sent(now));

        List<String> updates = RecordedStatements.since().stream()
                .filter(sql -> sql.startsWith("update outbound_email"))
                .toList();
        assertThat(updates).hasSize(1);
        assertThat(updates.getFirst()).doesNotContain("text_body", "html_body", "attachment");
    }

    private CachedCertificate certificateOf(String dn) {
        DirectoryUser user = users.findByDn(dn).orElseThrow();
        return certificates.findForUsers(List.of(user.getId())).getFirst();
    }
}
