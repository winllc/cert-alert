package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.audit.StoredEvent;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.AllowedBaseDn;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.AllowedBaseDnRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.NotificationRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.support.AllowedBaseDns;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.test.context.ActiveProfiles;

/**
 * Keeping the list of allowed base DNs: what may go on it, that each change is audited, and
 * how the configuration starts it.
 */
@SpringBootTest
@ActiveProfiles("test")
class AllowedBaseDnServiceTest {

    @Autowired
    private ApplicationContext context;

    @Autowired
    private AllowedBaseDnService service;

    @Autowired
    private AllowedBaseDnRepository repository;

    @Autowired
    private AuditStore audit;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private DirectoryUserRepository users;

    private long head;

    @BeforeEach
    void setUp() {
        AllowedBaseDns.in(context).only();
        head = audit.headSeq();
    }

    @AfterEach
    void restore() {
        AllowedBaseDns.in(context).restore();
    }

    @Test
    void aBaseIsKeptAsTypedAndRecordedWithWhoAddedIt() {
        AllowedBaseDn added = service.add("  OU=Servers, DC=Example,DC=com ", "alice");

        assertThat(added.getDn()).isEqualTo("OU=Servers, DC=Example,DC=com");
        assertThat(added.getNormalisedDn()).isEqualTo("ou=servers,dc=example,dc=com");
        assertThat(added.getAddedBy()).isEqualTo("alice");
        assertThat(added.getAddedAt()).isNotNull();
        assertThat(service.list()).extracting(AllowedBaseDn::getDn).containsExactly("OU=Servers, DC=Example,DC=com");
        assertThat(service.isEmpty()).isFalse();

        StoredEvent event = only("allowed-base-dn.added");
        assertThat(event.line()).contains("\"category\":\"configuration\"", "\"dn\":\"OU=Servers, DC=Example,DC=com\"",
                "\"normalisedDn\":\"ou=servers,dc=example,dc=com\"");
    }

    @Test
    void theSameBaseSpelledDifferentlyIsRefused() {
        service.add("ou=servers,dc=example,dc=com", "alice");

        assertThatThrownBy(() -> service.add("OU=Servers , dc=Example, dc=COM", "bob"))
                .isInstanceOf(AlreadyExistsException.class)
                .hasMessageContaining("already on the list");
        assertThat(repository.count()).isEqualTo(1);
    }

    @Test
    void somethingThatIsNotADnIsRefusedAndNothingIsRecorded() {
        assertThatThrownBy(() -> service.add("servers", "alice"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("is not a distinguished name");
        assertThatThrownBy(() -> service.add(" ", "alice")).isInstanceOf(IllegalArgumentException.class);

        assertThat(repository.count()).isZero();
        assertThat(audit.after(head, 100)).extracting(StoredEvent::action).doesNotContain("allowed-base-dn.added");
    }

    @Test
    void removingOneIsAuditedAndTheLastOneEmptiesTheList() {
        AllowedBaseDn first = service.add("ou=servers,dc=example,dc=com", "alice");
        AllowedBaseDn second = service.add("ou=people,dc=example,dc=com", "alice");

        service.remove(first.getId(), "bob");
        assertThat(service.list()).extracting(AllowedBaseDn::getId).containsExactly(second.getId());
        service.remove(second.getId(), "bob");

        assertThat(service.isEmpty()).isTrue();
        assertThat(service.scope().isEmpty()).isTrue();
        List<StoredEvent> removed = audit.after(head, 100).stream()
                .filter(event -> "allowed-base-dn.removed".equals(event.action()))
                .toList();
        assertThat(removed).hasSize(2);
        assertThat(removed.get(1).line()).contains("\"dn\":\"ou=people,dc=example,dc=com\"", "\"listNowEmpty\":true");
        assertThatThrownBy(() -> service.remove(second.getId(), "bob")).isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void theConfigurationStartsAnEmptyListAndNothingElse() {
        int added = service.seed(List.of("ou=servers,dc=example,dc=com", "OU=SERVERS,DC=EXAMPLE,DC=COM", "not a dn",
                "ou=people,dc=example,dc=com"));

        assertThat(added).as("the duplicate and the mistake left out").isEqualTo(2);
        assertThat(service.list()).extracting(AllowedBaseDn::getAddedBy).containsOnly(AllowedBaseDnService.CONFIGURATION);

        // A list somebody has already set is theirs: the configuration does not add to it.
        assertThat(service.seed(List.of("dc=other,dc=org"))).isZero();
        assertThat(repository.count()).isEqualTo(2);
    }

    /** The form the Helm chart and the release bundle set it in: one variable per base DN. */
    @Test
    void theEnvironmentFormBindsOneBaseDnPerVariable() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource(
                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                Map.of("CERT_ALERT_NOTIFICATIONS_ALLOWED_BASE_DNS_0", "ou=servers,dc=example,dc=com",
                        "CERT_ALERT_NOTIFICATIONS_ALLOWED_BASE_DNS_1", "ou=people,dc=example,dc=com")));
        environment.getPropertySources().addLast(new MapPropertySource("application.yml",
                Map.of("cert-alert.notifications.allowed-base-dns", "")));

        NotificationProperties bound = new Binder(ConfigurationPropertySources.get(environment))
                .bind("cert-alert.notifications", NotificationProperties.class)
                .get();

        assertThat(bound.getAllowedBaseDns())
                .containsExactly("ou=servers,dc=example,dc=com", "ou=people,dc=example,dc=com");
    }

    @Test
    void howManyServersAndPeopleAreOutsideTheList() {
        notifications.deleteAll();
        projects.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        server("cn=web01,ou=Servers,dc=example,dc=com");
        server("cn=web02, ou=servers, dc=example, dc=com");
        server("cn=x,ou=OtherServers,dc=example,dc=com");
        server("cn=y_1,ou=lab,dc=example,dc=com");
        person("uid=a,ou=people,dc=example,dc=com");
        person("uid=b,ou=contractors,dc=example,dc=com");

        assertThat(service.outside()).as("nothing on the list").isEqualTo(new AllowedBaseDnService.Outside(4, 2));

        service.add("ou=servers,dc=example,dc=com", "alice");
        service.add("ou=people,dc=example,dc=com", "alice");
        assertThat(service.outside()).isEqualTo(new AllowedBaseDnService.Outside(2, 1));

        // An underscore is a character here, not a wildcard.
        service.add("ou=l_b,dc=example,dc=com", "alice");
        assertThat(service.outside()).isEqualTo(new AllowedBaseDnService.Outside(2, 1));
    }

    /**
     * NOTIFY-11: the counts read every cached entry, and anybody opening the notifications page
     * asks for them, so they are kept for a minute - but against the list they were counted for:
     * a change to the list counts again at once.
     */
    @Test
    void theCountsAreKeptAgainstTheListTheyWereCountedFor(
            @Autowired com.winllc.certalert.audit.AuditLog auditLog,
            @Autowired jakarta.persistence.EntityManager entityManager) {
        notifications.deleteAll();
        projects.deleteAll();
        servers.deleteAll();
        users.deleteAll();
        server("cn=web01,ou=servers,dc=example,dc=com");
        server("cn=x,ou=OtherServers,dc=example,dc=com");
        person("uid=a,ou=people,dc=example,dc=com");
        com.winllc.certalert.api.ApiProperties api = new com.winllc.certalert.api.ApiProperties();
        api.setTableTotalKeptFor(java.time.Duration.ofMinutes(1));
        AllowedBaseDnService keeping = new AllowedBaseDnService(repository, auditLog, java.time.Clock.systemUTC(), api);
        org.springframework.test.util.ReflectionTestUtils.setField(keeping, "entityManager", entityManager);

        assertThat(keeping.outside()).isEqualTo(new AllowedBaseDnService.Outside(2, 1));
        server("cn=z,ou=elsewhere,dc=example,dc=com");
        assertThat(keeping.outside()).as("kept for the minute").isEqualTo(new AllowedBaseDnService.Outside(2, 1));

        // Only people now: every server is outside, z among them, and nobody is.
        service.add("ou=people,dc=example,dc=com", "alice");
        assertThat(keeping.outside()).as("the list changed, so counted again")
                .isEqualTo(new AllowedBaseDnService.Outside(3, 0));
        assertThat(service.outside()).as("not kept where the setting is zero").isEqualTo(keeping.outside());
    }

    private StoredEvent only(String action) {
        List<StoredEvent> matching = audit.after(head, 100).stream().filter(e -> action.equals(e.action())).toList();
        assertThat(matching).hasSize(1);
        return matching.getFirst();
    }

    private void server(String dn) {
        DirectoryServer server = new DirectoryServer(dn);
        server.markSynced(Instant.now());
        servers.save(server);
    }

    private void person(String dn) {
        DirectoryUser user = new DirectoryUser(dn);
        user.markSynced(Instant.now());
        users.save(user);
    }
}
