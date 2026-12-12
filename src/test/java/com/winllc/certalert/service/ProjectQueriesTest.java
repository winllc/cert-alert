package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.support.RecordedStatements;
import jakarta.persistence.EntityManagerFactory;
import java.sql.Timestamp;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

/**
 * A project's page, and adding somebody to it, read each side of the project on its own: never
 * the people, the administrators and the servers in one statement, whose rows are the product
 * of the three.
 */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class ProjectQueriesTest {

    @Autowired
    private ProjectService projectService;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private AuditEventRepository auditRepository;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    private Long projectId;
    private Long carolId;

    @BeforeEach
    void seed() {
        projects.deleteAll();
        auditRepository.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        projectId = projectService.create("Payroll", null, "alice").getId();
        for (int i = 0; i < 4; i++) {
            DirectoryUser user = new DirectoryUser("uid=user" + i + ",ou=people");
            user.setUid("user" + i);
            user.setDisplayName("User " + (char) ('D' - i));
            user.markSynced(Instant.now());
            projectService.addMember(projectId, users.save(user).getId());
            DirectoryServer server = new DirectoryServer("cn=host" + i + ",ou=servers");
            server.setCommonName("host" + (3 - i));
            server.markSynced(Instant.now());
            projectService.addServer(projectId, servers.save(server).getId());
        }
        projectService.addAdmin(projectId, users.findByDn("uid=user1,ou=people").orElseThrow().getId());
        DirectoryUser carol = new DirectoryUser("uid=carol,ou=people");
        carol.setUid("carol");
        carol.markSynced(Instant.now());
        carolId = users.save(carol).getId();
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        projects.deleteAll();
        auditRepository.deleteAll();
        servers.deleteAll();
        users.deleteAll();
    }

    @Test
    void thePageReadsEachSideOnItsOwn() {
        RecordedStatements.clear();

        ProjectService.Detail detail = projectService.detail(projectId);

        assertThat(detail.project().getName()).isEqualTo("Payroll");
        assertThat(detail.members()).extracting(DirectoryUser::getDisplayName)
                .containsExactly("User A", "User B", "User C", "User D");
        assertThat(detail.servers()).extracting(DirectoryServer::getCommonName)
                .containsExactly("host0", "host1", "host2", "host3");
        assertThat(detail.adminIds()).containsExactly(users.findByDn("uid=user1,ou=people").orElseThrow().getId());
        assertNoStatementJoinsEverySide();
    }

    @Test
    void addingSomebodyReadsEachSideOnItsOwn() {
        RecordedStatements.clear();

        projectService.addAdmin(projectId, carolId);
        projectService.removeMember(projectId, carolId);
        projectService.addMember(projectId, carolId);

        assertNoStatementJoinsEverySide();
        List<Long> members = projects.findMembersOf(projectId).stream().map(DirectoryUser::getId).toList();
        assertThat(members).contains(carolId).hasSize(5);
        assertThat(projects.findAdminIdsOf(projectId)).doesNotContain(carolId);
    }

    /**
     * WEB-13: joining or leaving writes the one row. Through the project's sets, adding one
     * person loaded every member first - and every server, to add a server - so the work grew
     * with the project. The same changes to a project of {@value #LARGE} people,
     * administrators and servers now take the same statements, and read the same entities, as
     * to the small one: the project, and the entry.
     */
    @Test
    void joiningALargeProjectReadsNoneOfIt() {
        long large = seedLargeProject();
        DirectoryServer extra = new DirectoryServer("cn=extra,ou=servers");
        extra.setCommonName("extra");
        extra.markSynced(Instant.now());
        Long extraId = servers.save(extra).getId();
        Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
        boolean wasEnabled = statistics.isStatisticsEnabled();
        statistics.setStatisticsEnabled(true);
        try {
            Work small = joinAndLeave(statistics, projectId, extraId);
            Work big = joinAndLeave(statistics, large, extraId);

            assertThat(big).isEqualTo(small);
            assertThat(big.collectionsLoaded()).isZero();
            // A few for each of the seven changes (the project and the entry among them), never
            // one per member or server.
            assertThat(big.entitiesLoaded()).isLessThanOrEqualTo(7 * 4);
            assertThat(jdbc.queryForObject("select count(*) from project_user where project_id = ?", Long.class, large))
                    .isEqualTo(LARGE);
            assertThat(jdbc.queryForObject("select count(*) from project_server where project_id = ?", Long.class,
                    large)).isEqualTo(LARGE);
        } finally {
            statistics.setStatisticsEnabled(wasEnabled);
            jdbc.update("delete from project where id = ?", large);
            jdbc.update("delete from directory_user where id >= ?", LARGE_BASE);
            jdbc.update("delete from directory_server where id >= ?", LARGE_BASE);
        }
    }

    private static final int LARGE = 2_000;
    private static final long LARGE_BASE = 700_000_000L;

    /** What a run of changes asked of the database. */
    private record Work(int statements, long entitiesLoaded, long collectionsLoaded) {}

    /** Carol joins, runs, steps down and leaves; a server joins and leaves. */
    private Work joinAndLeave(Statistics statistics, long project, long serverId) {
        statistics.clear();
        RecordedStatements.clear();
        projectService.addMember(project, carolId);
        projectService.addAdmin(project, carolId);
        projectService.removeAdmin(project, carolId);
        projectService.addAdmin(project, carolId);
        projectService.removeMember(project, carolId);
        projectService.addServer(project, serverId);
        projectService.removeServer(project, serverId);
        return new Work(RecordedStatements.since().size(), statistics.getEntityLoadCount(),
                statistics.getCollectionLoadCount());
    }

    /** A project of {@value #LARGE} people, as many administrators among them, and as many servers. */
    private long seedLargeProject() {
        Timestamp now = Timestamp.from(Instant.now());
        long project = LARGE_BASE;
        jdbc.update("insert into project (id, name, name_key, created_at) values (?, 'Large', 'large', ?)", project, now);
        List<Object[]> people = new ArrayList<>();
        List<Object[]> hosts = new ArrayList<>();
        List<Object[]> pairs = new ArrayList<>();
        for (int i = 0; i < LARGE; i++) {
            long id = LARGE_BASE + i;
            people.add(new Object[] {id, "uid=large" + i + ",ou=people", "large" + i, "Large " + i,
                    "large" + i + "@example.gov", now, now});
            hosts.add(new Object[] {id, "cn=large" + i + ",ou=servers", "large" + i, now, now});
            pairs.add(new Object[] {project, id});
        }
        jdbc.batchUpdate("insert into directory_user (id, dn, uid, display_name, email, first_seen_at, last_synced_at) "
                + "values (?, ?, ?, ?, ?, ?, ?)", people);
        jdbc.batchUpdate("insert into directory_server (id, dn, common_name, first_seen_at, last_synced_at) "
                + "values (?, ?, ?, ?, ?)", hosts);
        jdbc.batchUpdate("insert into project_user (project_id, user_id) values (?, ?)", pairs);
        jdbc.batchUpdate("insert into project_admin (project_id, user_id) values (?, ?)", pairs);
        jdbc.batchUpdate("insert into project_server (project_id, server_id) values (?, ?)", pairs);
        return project;
    }

    private static void assertNoStatementJoinsEverySide() {
        assertThat(RecordedStatements.since())
                .isNotEmpty()
                .noneMatch(sql -> sql.contains("project_user") && sql.contains("project_admin")
                        && sql.contains("project_server"))
                .noneMatch(sql -> sql.contains("project_user") && sql.contains("project_server"));
    }
}
