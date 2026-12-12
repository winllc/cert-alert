package com.winllc.certalert.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * The walk an export makes over the inventory: every matching row once, in the order asked
 * for - nulls and ties included - across the chunks it is read in, and none of them handed on
 * while a database transaction is open.
 */
@SpringBootTest
@ActiveProfiles("test")
class InventoryWalkTest {

    private static final int ROWS = CertificateInventory.CHUNK * 2 + 137;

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
        for (int s = 0; s < 3; s++) {
            DirectoryServer server = new DirectoryServer("cn=walk" + s + ",ou=servers");
            server.setCommonName("walk" + s);
            server.setServerPocs(List.of("owner" + s + "@example.gov"));
            for (int i = s; i < ROWS; i += 3) {
                // Few distinct expiries and key sizes, a fifth with no key size at all and one in
                // thirteen with no expiry, so the chunks break inside runs of equal values and of
                // nulls. The post-quantum columns are null throughout.
                Instant notAfter = i % 13 == 0 ? null : now.plus(Duration.ofDays(10 + i % 7));
                CachedCertificate certificate = new CachedCertificate(
                        String.format("%064x", i), Integer.toHexString(i), "CN=walk-" + (i % 11), "CN=Walk CA",
                        now.minus(Duration.ofDays(30)), notAfter, "SHA256withRSA", "SHA256", "RSA",
                        i % 5 == 0 ? null : 1024 * (1 + i % 3), null, now);
                certificate.updateStatus(CertificateStatus.EXPIRING_SOON, now);
                server.addCertificate(certificate);
            }
            server.markSynced(now);
            server.refreshCertificateSummary();
            servers.save(server);
        }
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
    }

    /**
     * Every column a list may be sorted by, both ways, against the one-query page: the chunks
     * follow on from the last row by the sort's own values, then its nulls (DB-7).
     */
    @Test
    void everyRowOnceInTheOrderAskedFor() {
        List<String> sorts = new ArrayList<>();
        sorts.add(null);
        for (String column : new java.util.TreeSet<>(CertificateInventory.SORTABLE)) {
            sorts.add(column);
            sorts.add(column + ",desc");
        }
        for (String sort : sorts) {
            List<String> expected = inventory.page(CertificateFilter.NONE, 0, ROWS + 10, CertificateInventory.sort(sort))
                    .map(CertificateInventoryRow::sha256Fingerprint).getContent();
            assertThat(expected).hasSize(ROWS);

            List<String> walked = new ArrayList<>();
            List<Boolean> inTransaction = new ArrayList<>();
            long written = inventory.forEach(CertificateFilter.NONE, CertificateInventory.sort(sort), -1, row -> {
                walked.add(row.sha256Fingerprint());
                inTransaction.add(TransactionSynchronizationManager.isActualTransactionActive());
            });

            assertThat(written).as(sort).isEqualTo(ROWS);
            assertThat(walked).as(sort).isEqualTo(expected);
            assertThat(inTransaction).as(sort).containsOnly(false);
            // The points of contact are read inside the chunk's transaction, not left lazy.
            assertThat(inventory.forEach(CertificateFilter.NONE, CertificateInventory.sort(sort), 1,
                    row -> assertThat(row.pointsOfContact()).startsWith("owner"))).isEqualTo(1);
        }
    }

    @Test
    void stopsAtTheLimit() {
        List<String> expected = inventory.page(CertificateFilter.NONE, 0, ROWS + 10, CertificateInventory.sort("keySize"))
                .map(CertificateInventoryRow::sha256Fingerprint).getContent();
        List<String> walked = new ArrayList<>();

        long written = inventory.forEach(CertificateFilter.NONE, CertificateInventory.sort("keySize"),
                CertificateInventory.CHUNK + 1, row -> walked.add(row.sha256Fingerprint()));

        assertThat(written).isEqualTo(CertificateInventory.CHUNK + 1);
        assertThat(walked).isEqualTo(expected.subList(0, CertificateInventory.CHUNK + 1));
    }
}
