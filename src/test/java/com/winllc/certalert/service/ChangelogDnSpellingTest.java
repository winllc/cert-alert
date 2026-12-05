package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.ChangelogCursorRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The changelog and the sweep naming the same entry differently.
 *
 * <p>Here {@code spring.ldap.base} is configured as {@code DC=Example,DC=Test} while the
 * directory spells it {@code dc=example,dc=test}: the same name to the directory, a
 * different string to the cache, whose unique key compares exactly.
 */
@SpringBootTest
@ActiveProfiles("test")
class ChangelogDnSpellingTest {

    private static final String CONFIGURED_BASE = "DC=Example,DC=Test";

    private static EmbeddedDirectory directory;

    @Autowired
    private ChangelogConnector connector;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private DirectoryUserRepository userRepository;

    @Autowired
    private DirectoryServerRepository serverRepository;

    @Autowired
    private ChangelogCursorRepository cursorRepository;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory(1000);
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
        registry.add("spring.ldap.base", () -> CONFIGURED_BASE);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
        registry.add("cert-alert.ldap.changelog.enabled", () -> "true");
        registry.add("cert-alert.ldap.changelog.auto-start", () -> "false");
        registry.add("cert-alert.ldap.changelog.full-sync-on-first-run", () -> "false");
        registry.add("cert-alert.ldap.changelog.filter", () -> "(objectClass=changeLogEntry)");
    }

    @BeforeEach
    void reset() {
        serverRepository.deleteAll();
        userRepository.deleteAll();
        cursorRepository.deleteAll();
        connector.pollOnce();
    }

    @Test
    void aChangeUpdatesTheEntryTheSweepStoredRatherThanAddingAnother() {
        directory.addUser("casey", "Casey Original", "casey@example.gov");
        syncService.syncUsers();
        assertThat(named("uid=casey")).hasSize(1);

        directory.modify("uid=casey," + EmbeddedDirectory.PEOPLE_DN, "displayName", "Casey Corrected");
        connector.pollOnce();

        List<DirectoryUser> casey = named("uid=casey");
        assertThat(casey).hasSize(1);
        assertThat(casey.getFirst().getDisplayName()).isEqualTo("Casey Corrected");
    }

    @Test
    void aDeleteRemovesTheEntryTheSweepStored() {
        directory.addUser("dana", "Dana Leaving", "dana@example.gov");
        syncService.syncUsers();
        assertThat(named("uid=dana")).hasSize(1);

        directory.delete("uid=Dana,ou=People," + EmbeddedDirectory.BASE_DN);
        connector.pollOnce();

        assertThat(named("uid=dana")).isEmpty();
    }

    @Test
    void anEntryAddedThroughTheChangelogIsNamedAsTheSweepWillName() {
        directory.addUser("erin", "Erin New", "erin@example.gov");
        connector.pollOnce();

        syncService.syncUsers();

        assertThat(named("uid=erin")).hasSize(1);
    }

    private List<DirectoryUser> named(String rdn) {
        return userRepository.findAll().stream()
                .filter(user -> user.getDn().toLowerCase().startsWith(rdn + ","))
                .toList();
    }
}
