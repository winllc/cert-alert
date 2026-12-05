package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.NotificationRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.support.AllowedBaseDns;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ActiveProfiles;

/**
 * Who is told about an entry, once the allowed base DNs have a say.
 *
 * <p>The list is asked about the entry the certificate belongs to and nothing else. An
 * allowed server's contacts are every one of them, wherever their own entries are and whether
 * they have one: a distribution list, a person outside the list, a project administrator. A
 * server outside it has nobody, however good its contacts are.
 */
@SpringBootTest
@ActiveProfiles("test")
class NotificationRecipientsScopeTest {

    private static final String SERVERS = "ou=servers, dc=example,dc=com";
    private static final String PEOPLE = "ou=people,dc=example,dc=com";

    @Autowired
    private ApplicationContext context;

    @Autowired
    private NotificationRecipients recipients;

    @Autowired
    private ServerContactService contactService;

    @Autowired
    private ProjectService projectService;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private DirectoryUserRepository users;

    private Long pat;
    private Long olga;
    private Long ada;
    private Long allowedServer;
    private Long otherServer;

    @BeforeEach
    void setUp() {
        notifications.deleteAll();
        projects.deleteAll();
        servers.deleteAll();
        users.deleteAll();

        // A person under the allowed base, one outside it, and a project administrator.
        pat = person("uid=pat,ou=People,dc=example,dc=com", "pat", "pat@example.com");
        olga = person("uid=olga,ou=people,dc=elsewhere,dc=org", "olga", "olga@elsewhere.org");
        ada = person("uid=ada,ou=people,dc=example,dc=com", "ada", "ada@example.com");

        // Both publish the same contacts: Pat, and a list nobody has claimed. Only the first
        // is under ou=servers; the second's name merely ends in the same text.
        allowedServer = server("cn=web01,ou=Servers,dc=example,dc=com");
        otherServer = server("cn=web02,ou=OtherServers,dc=example,dc=com");
        for (Long server : List.of(allowedServer, otherServer)) {
            contactService.addUser(server, olga, "test");
            var project = projectService.create("Project " + server, null, "test");
            projectService.addAdmin(project.getId(), ada);
            projectService.addServer(project.getId(), server);
        }

        AllowedBaseDns.in(context).only(SERVERS, PEOPLE);
    }

    @AfterEach
    void restore() {
        AllowedBaseDns.in(context).restore();
    }

    @Test
    void everyoneAssociatedWithAnAllowedServerIsTold() {
        List<NotificationRecipients.Recipient> told = recipients.forServer(allowedServer);

        assertThat(told).extracting(NotificationRecipients.Recipient::address).containsExactlyInAnyOrder(
                // added here, and outside the list themselves: it is the server that is asked about
                "olga@elsewhere.org",
                // published by the directory, resolved to a person
                "pat@example.com",
                // published by the directory, and nobody's: still written to
                "team-list@example.com",
                // runs a project the server is in
                "ada@example.com");
        assertThat(told).filteredOn(recipient -> recipient.userId() == null)
                .extracting(NotificationRecipients.Recipient::address)
                .containsExactly("team-list@example.com");
    }

    @Test
    void nobodyIsToldAboutAServerOutsideTheList() {
        assertThat(recipients.forServer(otherServer)).isEmpty();
        assertThat(recipients.forServers(List.of(allowedServer, otherServer)))
                .containsOnlyKeys(allowedServer);
    }

    @Test
    void aPersonIsToldAboutTheirOwnCertificateOnlyInsideTheList() {
        assertThat(recipients.forUser(pat)).singleElement().satisfies(recipient -> {
            assertThat(recipient.userId()).isEqualTo(pat);
            assertThat(recipient.address()).isEqualTo("pat@example.com");
        });
        assertThat(recipients.forUser(olga)).as("outside every allowed base").isEmpty();
    }

    @Test
    void anEmptyListTellsNobodyAboutAnything() {
        AllowedBaseDns.in(context).only();

        assertThat(recipients.forServer(allowedServer)).isEmpty();
        assertThat(recipients.forServers(List.of(allowedServer, otherServer))).isEmpty();
        assertThat(recipients.forUser(pat)).isEmpty();
        assertThat(recipients.forUser(ada)).isEmpty();
    }

    @Test
    void aChangeToTheListAppliesToTheNextQuestion() {
        assertThat(recipients.forServer(otherServer)).isEmpty();

        AllowedBaseDns.in(context).only("dc=example,dc=com");

        assertThat(recipients.forServer(otherServer)).hasSize(4);
        assertThat(recipients.forUser(olga)).isEmpty();
    }

    /** Writing to a person who asked is not telling anybody about an entry. */
    @Test
    void aPersonCanStillBeAddressedThemselvesWhateverTheList() {
        AllowedBaseDns.in(context).only();

        assertThat(recipients.person(olga)).get()
                .extracting(NotificationRecipients.Recipient::address)
                .isEqualTo("olga@elsewhere.org");
        assertThat(recipients.person(null)).isEmpty();
    }

    private Long person(String dn, String uid, String email) {
        DirectoryUser user = new DirectoryUser(dn);
        user.setUid(uid);
        user.setDisplayName(uid);
        user.refreshIdentifiers(email);
        user.markSynced(Instant.now());
        return users.save(user).getId();
    }

    private Long server(String dn) {
        DirectoryServer server = new DirectoryServer(dn);
        server.setServerPocs(List.of("pat@example.com", "team-list@example.com"));
        server.markSynced(Instant.now());
        return servers.save(server).getId();
    }
}
