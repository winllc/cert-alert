package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.SyncJob;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.PrunableEntry;
import com.winllc.certalert.repository.SyncRunRepository;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

/**
 * The prune names what it deletes before deleting it. An entry seen again between the two -
 * the changelog connector marks one synced when the directory changes it - is not deleted,
 * and so must not be named as deleted either.
 */
@SpringBootTest(properties = "cert-alert.ldap.prune.max-share=1.0")
@ActiveProfiles("test")
class PruneAgreesWithAuditTest {

    @MockitoSpyBean
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private DirectoryPruneService prune;

    @Autowired
    private SyncRunRecorder runs;

    @Autowired
    private SyncRunRepository runRepository;

    @Autowired
    private AuditEventRepository audit;

    @Autowired
    private JdbcTemplate jdbc;

    @BeforeEach
    void seed() {
        audit.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        runRepository.deleteAll();
        Instant longAgo = Instant.now().minus(Duration.ofDays(120));
        for (String uid : new String[] {"gone", "touched", "fresh"}) {
            DirectoryUser user = new DirectoryUser("uid=" + uid + ",ou=people");
            user.setUid(uid);
            user.markSynced(uid.equals("fresh") ? Instant.now() : longAgo);
            users.save(user);
        }
        // A clean sweep of people since either was last seen.
        Long run = runs.started(SyncJob.USERS, Instant.now().minus(Duration.ofDays(1)));
        runs.finished(run, Instant.now(), new DirectorySyncResult(SyncJob.USERS, 1, 0, 0, 0, 0, 0, 0, Duration.ZERO));
    }

    private static PrunableEntry entry(Long id, String dn, String name) {
        return new PrunableEntry() {
            @Override
            public Long getId() {
                return id;
            }

            @Override
            public String getDn() {
                return dn;
            }

            @Override
            public String getName() {
                return name;
            }
        };
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        audit.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        runRepository.deleteAll();
    }

    @Test
    void anEntrySeenAgainMeanwhileIsNeitherDeletedNorNamed() {
        // A repository is an interface, so the spy cannot call through: read the same rows here.
        doAnswer(call -> {
            List<PrunableEntry> named = jdbc.query(
                    "select id, dn, uid from directory_user where last_synced_at < ?",
                    (row, n) -> entry(row.getLong(1), row.getString(2), row.getString(3)),
                    Timestamp.from(call.getArgument(0)));
            jdbc.update("update directory_user set last_synced_at = ? where dn = 'uid=touched,ou=people'",
                    Timestamp.from(Instant.now()));
            return named;
        }).when(users).findPrunableBefore(any());

        DirectorySyncResult result = prune.prune();

        assertThat(result.entriesPruned()).isEqualTo(1);
        assertThat(users.findByDn("uid=touched,ou=people")).isPresent();
        assertThat(users.findByDn("uid=gone,ou=people")).isEmpty();
        assertThat(audit.findAll()).filteredOn(e -> e.getAction() == AuditAction.ENTRY_PRUNED)
                .extracting(AuditEvent::getSubjectDn).containsExactly("uid=gone,ou=people");
    }
}
