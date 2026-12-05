package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.support.RecordedStatements;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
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

    private static void assertNoStatementJoinsEverySide() {
        assertThat(RecordedStatements.since())
                .isNotEmpty()
                .noneMatch(sql -> sql.contains("project_user") && sql.contains("project_admin")
                        && sql.contains("project_server"))
                .noneMatch(sql -> sql.contains("project_user") && sql.contains("project_server"));
    }
}
