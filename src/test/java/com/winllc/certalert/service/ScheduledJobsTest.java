package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.winllc.certalert.alert.AlertDispatcher;
import com.winllc.certalert.alert.CertificateAlert;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.domain.SyncJob;
import com.winllc.certalert.domain.SyncRun;
import com.winllc.certalert.ldap.LdapProperties;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.SyncRunRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * The two jobs that do not read the directory: re-evaluating cached expiry, and removing
 * entries the directory has stopped publishing.
 */
@SpringBootTest
@ActiveProfiles("test")
// A handful of entries, so any one of them is a large share; the share check has a test of
// its own below.
@TestPropertySource(properties = {"cert-alert.ldap.prune.after=7d", "cert-alert.ldap.prune.max-share=1.0"})
class ScheduledJobsTest {

    @Autowired
    private CertificateRefreshService refreshService;

    @Autowired
    private DirectoryPruneService pruneService;

    @Autowired
    private DirectoryUserRepository userRepository;

    @Autowired
    private DirectoryServerRepository serverRepository;

    @Autowired
    private CachedCertificateRepository certificateRepository;

    @MockitoBean
    private AlertDispatcher alertDispatcher;

    @Autowired
    private SyncRunRepository syncRuns;

    @Autowired
    private LdapProperties ldapProperties;

    @BeforeEach
    void reset() {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        syncRuns.deleteAll();
    }

    @Test
    void refreshMovesACertificateThatExpiredSinceTheLastSync() {
        Instant now = Instant.now();
        // Cached while it was still valid; its notAfter has since passed. Nothing in the
        // directory changed, so only this job can notice.
        DirectoryUser user = userRepository.save(userWith(
                "uid=lapsed,ou=people", "Lapsed Holder", "lapsed@example.gov",
                certificate("CN=lapsed", now.minus(Duration.ofHours(6)), CertificateStatus.EXPIRING_SOON, now)));

        DirectorySyncResult result = refreshService.refresh();

        assertThat(result.entriesSeen()).isPositive();
        assertThat(result.alertsRaised()).isEqualTo(1);

        CachedCertificate refreshed = certificateRepository.findAll().getFirst();
        assertThat(refreshed.getStatus()).isEqualTo(CertificateStatus.EXPIRED);

        // The roll-up the search tables filter on moves with it.
        DirectoryUser reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertThat(reloaded.getCertificateStatus()).isEqualTo(CertificateStatus.EXPIRED);

        ArgumentCaptor<CertificateAlert> alert = ArgumentCaptor.forClass(CertificateAlert.class);
        verify(alertDispatcher).dispatch(alert.capture());
        assertThat(alert.getValue().status()).isEqualTo(CertificateStatus.EXPIRED);
        assertThat(alert.getValue().severity()).isEqualTo(Severity.CRITICAL);
        assertThat(alert.getValue().contact()).isEqualTo("lapsed@example.gov");
    }

    /**
     * The directory keeps the old certificate after a renewal. Its lapsing is recorded, but
     * nobody is alerted about a certificate that has already been replaced.
     */
    @Test
    void refreshDoesNotAlertAboutACertificateAlreadyRenewed() {
        Instant now = Instant.now();
        CachedCertificate old = certificate("CN=renewer", now.minus(Duration.ofHours(6)),
                CertificateStatus.EXPIRING_SOON, now);
        CachedCertificate renewal = new CachedCertificate("f".repeat(64), "02", "CN=renewer", "CN=Example CA",
                now.minus(Duration.ofDays(10)), now.plus(Duration.ofDays(355)), "SHA256withRSA", "SHA-256", "RSA",
                2048, null, now);
        renewal.updateStatus(CertificateStatus.VALID, now);
        userRepository.save(userWith("uid=renewer,ou=people", "Re Newer", "renewer@example.gov", old, renewal));

        DirectorySyncResult result = refreshService.refresh();

        assertThat(certificateRepository.findAll())
                .filteredOn(certificate -> "01".equals(certificate.getSerialNumber()))
                .singleElement()
                .satisfies(certificate -> assertThat(certificate.getStatus()).isEqualTo(CertificateStatus.EXPIRED));
        assertThat(result.alertsRaised()).isZero();
        verify(alertDispatcher, never()).dispatch(any());
    }

    @Test
    void refreshMovesACertificateIntoTheWarningWindow() {
        Instant now = Instant.now();
        userRepository.save(userWith(
                "uid=nearing,ou=people", "Nearing Holder", "nearing@example.gov",
                certificate("CN=nearing", now.plus(Duration.ofDays(10)), CertificateStatus.VALID, now)));

        refreshService.refresh();

        assertThat(certificateRepository.findAll().getFirst().getStatus())
                .isEqualTo(CertificateStatus.EXPIRING_SOON);
        verify(alertDispatcher).dispatch(any());
    }

    /**
     * Alerted as a WARNING when it came into the window, it is escalated to CRITICAL once,
     * when it comes inside the critical threshold - with no status change to hang it on.
     */
    @Test
    void refreshEscalatesOnceInsideTheCriticalThreshold() {
        Instant now = Instant.now();
        CachedCertificate warned = certificate("CN=closing", now.plus(Duration.ofDays(5)),
                CertificateStatus.EXPIRING_SOON, now);
        warned.alerted(Severity.WARNING);
        userRepository.save(userWith("uid=closing,ou=people", "Clo Sing", "closing@example.gov", warned));
        // Found already this close: never alerted, so nothing to escalate.
        userRepository.save(userWith("uid=found,ou=people", "Fo Und", "found@example.gov",
                certificate("CN=found", now.plus(Duration.ofDays(4)), CertificateStatus.EXPIRING_SOON, now)));

        DirectorySyncResult first = refreshService.refresh();
        DirectorySyncResult second = refreshService.refresh();

        ArgumentCaptor<CertificateAlert> alert = ArgumentCaptor.forClass(CertificateAlert.class);
        verify(alertDispatcher).dispatch(alert.capture());
        assertThat(alert.getValue().status()).isEqualTo(CertificateStatus.EXPIRING_SOON);
        assertThat(alert.getValue().severity()).isEqualTo(Severity.CRITICAL);
        assertThat(alert.getValue().contact()).isEqualTo("closing@example.gov");
        assertThat(first.alertsRaised()).isEqualTo(1);
        assertThat(second.alertsRaised()).isZero();
    }

    /**
     * Already renewed when it comes inside the critical threshold: nobody is alerted, and it
     * is not looked at again every hour - loading its owner's certificates each time - until
     * it expires.
     */
    @Test
    void aRenewedCertificateIsNotEscalatedAndIsDoneWith() {
        Instant now = Instant.now();
        CachedCertificate warned = certificate("CN=renewing", now.plus(Duration.ofDays(5)),
                CertificateStatus.EXPIRING_SOON, now);
        warned.alerted(Severity.WARNING);
        CachedCertificate renewal = new CachedCertificate("e".repeat(64), "02", "CN=renewing", "CN=Example CA",
                now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(400)), "SHA256withRSA", "SHA-256", "RSA", 2048,
                null, now);
        renewal.updateStatus(CertificateStatus.VALID, now);
        userRepository.save(userWith("uid=renewing,ou=people", "Re Newing", "renewing@example.gov", warned, renewal));

        refreshService.refresh();

        verify(alertDispatcher, never()).dispatch(any());
        assertThat(certificateRepository.findAll()).filteredOn(c -> c.getSerialNumber().equals("01"))
                .singleElement()
                .satisfies(c -> assertThat(c.getLastAlertSeverity()).isEqualTo(Severity.CRITICAL));
    }

    @Test
    void refreshLeavesCertificatesThatHaveNotMoved() {
        Instant now = Instant.now();
        userRepository.save(userWith(
                "uid=steady,ou=people", "Steady Holder", "steady@example.gov",
                certificate("CN=steady", now.plus(Duration.ofDays(500)), CertificateStatus.VALID, now)));

        DirectorySyncResult result = refreshService.refresh();

        // Well outside the warning window, so the job does not even look at it.
        assertThat(result.entriesSeen()).isZero();
        assertThat(certificateRepository.findAll().getFirst().getStatus()).isEqualTo(CertificateStatus.VALID);
        verify(alertDispatcher, never()).dispatch(any());
    }

    @Test
    void pruneRemovesOnlyEntriesUnseenForLongerThanTheWindow() {
        Instant now = Instant.now();
        DirectoryUser stale = userWith("uid=gone,ou=people", "Gone Holder", "gone@example.gov");
        stale.markSynced(now.minus(Duration.ofDays(30)));
        userRepository.save(stale);

        DirectoryUser fresh = userWith("uid=here,ou=people", "Here Holder", "here@example.gov");
        fresh.markSynced(now);
        userRepository.save(fresh);

        DirectoryServer staleServer = new DirectoryServer("cn=goneserver,ou=servers");
        staleServer.setCommonName("goneserver");
        staleServer.setServerPocs(List.of("gone@example.gov"));
        staleServer.markSynced(now.minus(Duration.ofDays(30)));
        staleServer.refreshCertificateSummary();
        serverRepository.save(staleServer);

        assertThat(pruneService.countPrunable()).isEqualTo(2);
        sweptCleanly(SyncJob.USERS, now.minus(Duration.ofHours(1)), 0);
        sweptCleanly(SyncJob.SERVERS, now.minus(Duration.ofHours(1)), 0);

        DirectorySyncResult result = pruneService.prune();

        assertThat(result.entriesPruned()).isEqualTo(2);
        assertThat(userRepository.findByDn("uid=gone,ou=people")).isEmpty();
        assertThat(userRepository.findByDn("uid=here,ou=people")).isPresent();
        assertThat(serverRepository.count()).isZero();
    }

    @Test
    void pruneTakesTheCachedCertificatesWithIt() {
        Instant now = Instant.now();
        DirectoryUser stale = userWith("uid=goneWithCerts,ou=people", "Gone Holder", "gone2@example.gov",
                certificate("CN=gone2", now.plus(Duration.ofDays(100)), CertificateStatus.VALID, now));
        stale.markSynced(now.minus(Duration.ofDays(30)));
        userRepository.save(stale);
        assertThat(certificateRepository.count()).isEqualTo(1);
        sweptCleanly(SyncJob.USERS, now.minus(Duration.ofHours(1)), 0);

        pruneService.prune();

        assertThat(certificateRepository.count()).isZero();
    }

    /**
     * Unseen for longer than the window, but no sweep has completed cleanly since: a month of
     * failed sweeps - an expired bind password, a lapsed license - must not delete anything.
     */
    @Test
    void pruneDeletesNothingWithoutACleanSweepSinceTheEntriesWereSeen() {
        Instant now = Instant.now();
        DirectoryUser stale = userWith("uid=missed,ou=people", "Mis Sed", "missed@example.gov");
        stale.markSynced(now.minus(Duration.ofDays(30)));
        userRepository.save(stale);
        // The last clean one saw it; the ones since failed, or wrote with errors.
        sweptCleanly(SyncJob.USERS, now.minus(Duration.ofDays(30)), 0);
        sweptCleanly(SyncJob.USERS, now.minus(Duration.ofDays(1)), 3);

        DirectorySyncResult result = pruneService.prune();

        assertThat(result.entriesPruned()).isZero();
        assertThat(result.errors()).isEqualTo(1);
        assertThat(userRepository.findByDn("uid=missed,ou=people")).isPresent();
    }

    /** A sweep that comes back short looks like a directory that lost people. Too many is refused. */
    @Test
    void pruneDeletesNothingWhenItWouldTakeMoreThanTheShare() {
        Instant now = Instant.now();
        for (int i = 0; i < 3; i++) {
            DirectoryUser stale = userWith("uid=short" + i + ",ou=people", "Short " + i, "short" + i + "@example.gov");
            stale.markSynced(now.minus(Duration.ofDays(30)));
            userRepository.save(stale);
        }
        DirectoryUser seen = userWith("uid=seen,ou=people", "Se En", "seen@example.gov");
        seen.markSynced(now);
        userRepository.save(seen);
        sweptCleanly(SyncJob.USERS, now.minus(Duration.ofHours(1)), 0);
        double share = ldapProperties.getPrune().getMaxShare();
        ldapProperties.getPrune().setMaxShare(0.10);
        try {
            DirectorySyncResult result = pruneService.prune();

            assertThat(result.entriesPruned()).isZero();
            assertThat(userRepository.count()).isEqualTo(4);
        } finally {
            ldapProperties.getPrune().setMaxShare(share);
        }
    }

    /** A sweep of this kind, finished, as the run log records one. */
    private void sweptCleanly(SyncJob job, Instant startedAt, int errors) {
        SyncRun run = SyncRun.started(job, startedAt);
        run.record(10, 0, 0, 0, 0, errors);
        run.succeeded(startedAt.plus(Duration.ofMinutes(5)));
        syncRuns.save(run);
    }

    private DirectoryUser userWith(String dn, String displayName, String email, CachedCertificate... certificates) {
        DirectoryUser user = new DirectoryUser(dn);
        user.setDisplayName(displayName);
        user.setCommonName(displayName);
        user.setIcEmail(email);
        for (CachedCertificate certificate : certificates) {
            user.addCertificate(certificate);
        }
        user.refreshIdentifiers(email);
        user.markSynced(Instant.now());
        user.refreshCertificateSummary();
        return user;
    }

    /** A certificate carrying a status that may no longer match its notAfter. */
    private CachedCertificate certificate(
            String subject, Instant notAfter, CertificateStatus cachedStatus, Instant cachedAt) {
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", Math.abs((long) subject.hashCode())),
                "01",
                subject,
                "CN=Example CA",
                cachedAt.minus(Duration.ofDays(365)),
                notAfter,
                "SHA256withRSA",
                "SHA-256",
                "RSA",
                2048,
                null,
                cachedAt);
        certificate.updateStatus(cachedStatus, cachedAt);
        return certificate;
    }
}
