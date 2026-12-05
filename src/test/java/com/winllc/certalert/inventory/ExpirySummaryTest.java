package com.winllc.certalert.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import com.winllc.certalert.support.RecordedStatements;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/** The expiry summary: every bucket counted, in one query over the filtered certificates. */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class ExpirySummaryTest {

    @Autowired
    private CertificateInventory inventory;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private ServerContactRepository contacts;

    @BeforeEach
    void seed() {
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        Instant now = Instant.now();
        DirectoryServer web = new DirectoryServer("cn=web,ou=servers");
        web.setCommonName("web");
        web.addCertificate(certificate(1, "CN=web", now.plus(Duration.ofDays(5)), CertificateStatus.EXPIRING_SOON, now));
        web.addCertificate(certificate(2, "CN=web", now.plus(Duration.ofDays(45)), CertificateStatus.VALID, now));
        web.addCertificate(certificate(3, "CN=web", now.minus(Duration.ofDays(1)), CertificateStatus.EXPIRED, now));
        web.markSynced(now);
        web.refreshCertificateSummary();
        servers.save(web);
        DirectoryUser alice = new DirectoryUser("uid=alice,ou=people");
        alice.setUid("alice");
        alice.addCertificate(certificate(4, "CN=alice", now.plus(Duration.ofDays(80)), CertificateStatus.VALID, now));
        alice.addCertificate(certificate(5, "CN=alice", now.plus(Duration.ofDays(400)), CertificateStatus.VALID, now));
        alice.markSynced(now);
        alice.refreshCertificateSummary();
        users.save(alice);
    }

    private static CachedCertificate certificate(int n, String subject, Instant notAfter, CertificateStatus status, Instant now) {
        CachedCertificate certificate = new CachedCertificate(String.format("%064x", 9000 + n), Integer.toHexString(n),
                subject, "CN=Summary CA", now.minus(Duration.ofDays(500)), notAfter, "SHA256withRSA", "SHA256", "RSA",
                2048, null, now);
        certificate.updateStatus(status, now);
        return certificate;
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
    }

    @Test
    void everyBucketInOneQuery() {
        RecordedStatements.clear();

        CertificateInventory.ExpirySummary summary = inventory.summary(CertificateFilter.NONE);

        assertThat(summary.total()).isEqualTo(5);
        assertThat(summary.byStatus()).isEqualTo(Map.of("VALID", 3L, "EXPIRING_SOON", 1L, "EXPIRED", 1L));
        assertThat(summary.expiringWithinDays()).isEqualTo(Map.of("7", 1L, "30", 1L, "60", 2L, "90", 3L));
        assertThat(summary.revoked()).isZero();
        assertThat(summary.byOwnerType()).isEqualTo(Map.of("USER", 2L, "SERVER", 3L));
        assertThat(RecordedStatements.since()).filteredOn(sql -> sql.contains("cached_certificate")).hasSize(1);
    }

    @Test
    void theFilterNarrowsEveryBucket() {
        CertificateFilter alice = new CertificateFilter(
                "alice", null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);

        CertificateInventory.ExpirySummary summary = inventory.summary(alice);

        assertThat(summary.total()).isEqualTo(2);
        assertThat(summary.byStatus()).isEqualTo(Map.of("VALID", 2L, "EXPIRING_SOON", 0L, "EXPIRED", 0L));
        assertThat(summary.expiringWithinDays()).isEqualTo(Map.of("7", 0L, "30", 0L, "60", 0L, "90", 1L));
        assertThat(summary.byOwnerType()).isEqualTo(Map.of("USER", 2L, "SERVER", 0L));
        assertThat(inventory.summary(new CertificateFilter("nobody-matches", null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null)).total()).isZero();
    }
}
