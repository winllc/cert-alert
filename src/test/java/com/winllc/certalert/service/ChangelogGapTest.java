package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.domain.ChangelogCursor;
import com.winllc.certalert.domain.SyncJob;
import com.winllc.certalert.ldap.LdapChangelogClient;
import com.winllc.certalert.repository.ChangelogCursorRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.ldap.UncategorizedLdapException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

/**
 * What happens when the directory discards changes the connector never reached.
 *
 * <p>The in-memory server trims its changelog to a fixed size, exactly as a real one does
 * with age - so this produces a genuine gap rather than a simulated one.
 */
@SpringBootTest
@ActiveProfiles("test")
class ChangelogGapTest {

    /** Small enough that a handful of writes push history past the connector. */
    private static final int RETAINED_CHANGES = 3;

    private static EmbeddedDirectory directory;

    @Autowired
    private ChangelogConnector connector;

    @Autowired
    private ChangelogCursorStore cursorStore;

    @Autowired
    private ChangelogCursorRepository cursorRepository;

    @Autowired
    private DirectoryUserRepository userRepository;

    @Autowired
    private DirectoryServerRepository serverRepository;

    @Autowired
    private JobLocks locks;

    @Autowired
    private LdapChangelogClient client;

    /** Real for every case but one, which needs a recovery sweep that fails. */
    @MockitoSpyBean
    private DirectorySyncService syncService;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory(RETAINED_CHANGES);
    }

    @AfterAll
    static void stopDirectory() {
        if (directory != null) {
            directory.close();
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.ldap.urls", () -> directory.url());
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
        registry.add("cert-alert.ldap.changelog.enabled", () -> "true");
        registry.add("cert-alert.ldap.changelog.auto-start", () -> "false");
        // These cases prime the connector with a poll of their own; the first-run import is
        // ChangelogFirstRunTest's subject, and a sweep here would populate the cache the
        // changes are supposed to be what fills.
        registry.add("cert-alert.ldap.changelog.full-sync-on-first-run", () -> "false");
        registry.add("cert-alert.ldap.changelog.filter", () -> "(objectClass=changeLogEntry)");
        // How often a recovery waiting on a sweep already running asks for the lock again.
        registry.add("cert-alert.ldap.changelog.poll-interval", () -> "100ms");
    }

    @Test
    void aTrimmedChangelogIsNoticedAndRecoveredWithASweep() {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        cursorRepository.deleteAll();

        // Start following, then fall behind far enough that the directory drops what we
        // have not read.
        connector.pollOnce();
        long startedAt = cursorStore.find().orElseThrow().getLastChangeNumber();

        for (int i = 0; i < RETAINED_CHANGES + 3; i++) {
            directory.addUser("gap%d".formatted(i), "Gap Person %d".formatted(i), "gap%d@example.gov".formatted(i));
        }

        connector.pollOnce();

        ChangelogCursor cursor = cursorStore.find().orElseThrow();
        assertThat(cursor.getGapsDetected()).isEqualTo(1);
        // It jumped to where the directory's history now begins rather than sitting behind it.
        assertThat(cursor.getLastChangeNumber()).isGreaterThan(startedAt);
        assertThat(cursor.getFirstAvailableNumber()).isNotNull();

        // The sweep it ran is what makes the cache right again: every person the directory
        // holds is cached, including the ones whose changes were lost. (The directory is
        // shared with the other cases here, which add people of their own.)
        assertThat(userRepository.findAll().stream().filter(user -> user.getUid().startsWith("gap")).count())
                .isEqualTo(RETAINED_CHANGES + 3);
    }

    @Test
    void theRecoverySweepWaitsForASweepAlreadyRunning() throws Exception {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        cursorRepository.deleteAll();
        connector.pollOnce();
        for (int i = 0; i < RETAINED_CHANGES + 3; i++) {
            directory.addUser("busy%d".formatted(i), "Busy Person %d".formatted(i), "busy%d@example.gov".formatted(i));
        }

        // Another replica's 02:00 sweep, say, holding the users lock.
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread other = new Thread(() -> locks.runExclusively(SyncJob.USERS.lockName(), () -> {
            held.countDown();
            try {
                release.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }));
        other.start();
        assertThat(held.await(10, TimeUnit.SECONDS)).isTrue();

        Thread recovery = new Thread(connector::pollOnce);
        recovery.start();
        recovery.join(1500);
        // Before, it swept alongside: the cache was filled while the other sweep held the lock.
        assertThat(recovery.isAlive()).isTrue();
        assertThat(userRepository.count()).isZero();

        release.countDown();
        other.join(10_000);
        recovery.join(30_000);
        assertThat(recovery.isAlive()).isFalse();
        assertThat(userRepository.findAll().stream().filter(user -> user.getUid().startsWith("busy")).count())
                .isEqualTo(RETAINED_CHANGES + 3);
    }

    /**
     * A recovery sweep that fails leaves the cursor where it was. Moved first, it would look
     * contiguous with the changelog, and nothing would run the recovery again.
     */
    @Test
    void aRecoverySweepThatFailsLeavesTheGapToBeRecoveredAgain() {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        cursorRepository.deleteAll();
        connector.pollOnce();
        long startedAt = cursorStore.find().orElseThrow().getLastChangeNumber();
        for (int i = 0; i < RETAINED_CHANGES + 3; i++) {
            directory.addUser("retry%d".formatted(i), "Retry Person %d".formatted(i), "retry%d@example.gov".formatted(i));
        }
        doThrow(new UncategorizedLdapException("the directory went away"))
                .doCallRealMethod()
                .when(syncService)
                .syncServers();

        assertThatThrownBy(() -> connector.pollOnce()).isInstanceOf(UncategorizedLdapException.class);

        ChangelogCursor untouched = cursorStore.find().orElseThrow();
        assertThat(untouched.getLastChangeNumber()).isEqualTo(startedAt);
        assertThat(untouched.getGapsDetected()).isZero();

        // The next poll finds the same gap and recovers it.
        connector.pollOnce();

        ChangelogCursor recovered = cursorStore.find().orElseThrow();
        assertThat(recovered.getGapsDetected()).isEqualTo(1);
        assertThat(recovered.getLastChangeNumber()).isEqualTo(client.readBounds().last());
        verify(syncService, times(2)).syncServers();
    }

    /**
     * A cursor past the directory's newest change: a changelog re-initialised or restored,
     * or another server with its own numbering. Before, the connector read nothing until the
     * numbers caught up, and said it was live meanwhile.
     */
    @Test
    void aCursorAheadOfTheDirectoryIsTreatedAsAReset() {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        cursorRepository.deleteAll();
        String before = directory.addUser("reset0", "Reset Person", "reset0@example.gov");
        long last = client.readBounds().last();
        ChangelogCursor ahead = cursorStore.loadOrCreate(last + 1_000_000, Instant.now());
        cursorStore.recordPoll(ahead.getId(), Instant.now(), client.readBounds());
        assertThat(cursorStore.find().orElseThrow().lag()).isNegative();

        connector.pollOnce();

        ChangelogCursor cursor = cursorStore.find().orElseThrow();
        assertThat(cursor.getGapsDetected()).isEqualTo(1);
        assertThat(cursor.getLastChangeNumber()).isEqualTo(last);
        // The sweep put back what the cache could not have learnt from the changelog.
        assertThat(userRepository.findByDn(before)).isPresent();

        // And it follows the directory's numbering from there.
        String after = directory.addUser("reset1", "Reset Person One", "reset1@example.gov");
        connector.pollOnce();
        assertThat(userRepository.findByDn(after)).isPresent();
        assertThat(cursorStore.find().orElseThrow().lag()).isZero();
    }
}
