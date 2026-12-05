package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.RevocationMethod;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import com.winllc.certalert.revocation.RevocationChecker;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionExecution;
import org.springframework.transaction.TransactionExecutionListener;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;

/**
 * A page of the revocation check holds no database transaction while its workers ask the
 * authorities - which can each take up to a fetch's timeout - and still records what they said.
 */
@SpringBootTest
@ActiveProfiles("test")
class RevocationPageTransactionTest {

    @MockitoSpyBean
    private RevocationChecker checker;

    @Autowired
    private RevocationPageProcessor pages;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private ServerContactRepository contacts;

    @Autowired
    private CachedCertificateRepository certificates;

    /** Transactions open, per thread, as the transaction manager begins and ends them. */
    private final Map<Thread, AtomicInteger> open = new ConcurrentHashMap<>();

    private final TransactionExecutionListener counting = new TransactionExecutionListener() {
        @Override
        public void afterBegin(TransactionExecution transaction, Throwable beginFailure) {
            if (beginFailure == null && transaction.isNewTransaction()) {
                open.computeIfAbsent(Thread.currentThread(), t -> new AtomicInteger()).incrementAndGet();
            }
        }

        @Override
        public void afterCommit(TransactionExecution transaction, Throwable commitFailure) {
            ended(transaction);
        }

        @Override
        public void afterRollback(TransactionExecution transaction, Throwable rollbackFailure) {
            ended(transaction);
        }

        private void ended(TransactionExecution transaction) {
            if (transaction.isNewTransaction()) {
                open.computeIfAbsent(Thread.currentThread(), t -> new AtomicInteger()).decrementAndGet();
            }
        }
    };

    @BeforeEach
    void seed() {
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        Instant now = Instant.now();
        DirectoryUser user = new DirectoryUser("uid=asked,ou=people");
        user.setUid("asked");
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", 77), "4D", "CN=asked", "CN=Some CA", now.minus(Duration.ofDays(30)),
                now.plus(Duration.ofDays(300)), "SHA256withRSA", "SHA256", "RSA", 2048, null, now);
        certificate.updateStatus(CertificateStatus.VALID, now);
        user.addCertificate(certificate);
        user.markSynced(now);
        user.refreshCertificateSummary();
        users.save(user);
        ((AbstractPlatformTransactionManager) transactions).addListener(counting);
    }

    @AfterEach
    void stopCounting() {
        ((AbstractPlatformTransactionManager) transactions).getTransactionExecutionListeners().remove(counting);
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        contacts.deleteAll();
        servers.deleteAll();
        users.deleteAll();
    }

    @Test
    void theAuthoritiesAreAskedWithNoTransactionOpenOnThePage() {
        Thread page = Thread.currentThread();
        List<Integer> openOnThePageWhileAsking = new CopyOnWriteArrayList<>();
        doAnswer(call -> {
            AtomicInteger count = open.get(page);
            openOnThePageWhileAsking.add(count == null ? 0 : count.get());
            return new RevocationChecker.Outcome(RevocationStatus.GOOD, RevocationMethod.CRL, null, null, "asked");
        }).when(checker).check(any(CachedCertificate.class), any(), any(Instant.class));

        RevocationPageProcessor.Page result = pages.check(OwnerType.USER, 0, 200, Instant.now());

        assertThat(result.checked()).isEqualTo(1);
        assertThat(openOnThePageWhileAsking).containsExactly(0);
        assertThat(certificates.findAll()).singleElement()
                .satisfies(c -> assertThat(c.getRevocationStatus()).isEqualTo(RevocationStatus.GOOD));
    }
}
