package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.ServerAttributeDefinition;
import com.winllc.certalert.domain.ServerAttributeType;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.ServerAttributeDefinitionRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * SYNC-8: with {@code spring.ldap.base} spelled differently from the directory's own spelling,
 * an attribute edit refreshed the cached server under the directory's spelling - a second row
 * for the same server, with alerts of its own.
 */
@SpringBootTest
@ActiveProfiles("test")
class ServerAttributeBaseSpellingTest {

    private static EmbeddedDirectory directory;

    @Autowired
    private ServerAttributeService attributes;

    @Autowired
    private ServerAttributeDefinitionRepository definitions;

    @Autowired
    private DirectorySyncService syncService;

    @Autowired
    private DirectoryServerRepository servers;

    @BeforeAll
    static void startDirectory() {
        directory = new EmbeddedDirectory();
        directory.addServer("spelled-web01", "https://spelled-web01.example.gov", new String[] {"ops@example.gov"});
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
        // The same base as the directory's, spelled another way.
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN.toUpperCase().replace(",", ", "));
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
    }

    @Test
    void anAttributeEditRefreshesTheRowItWasMadeOn() {
        definitions.deleteAll();
        servers.deleteAll();
        syncService.syncServers();
        assertThat(servers.count()).isEqualTo(1);
        Long id = servers.findAll().getFirst().getId();
        String stored = servers.findAll().getFirst().getDn();

        ServerAttributeDefinition ato = attributes.create(
                "ATOStatus", "ATO status", null, ServerAttributeType.TEXT, false, null, null, "alice");
        attributes.setValues(id, ato.getId(), List.of("Denied"), "alice");

        assertThat(servers.count()).as("still one row for the one server").isEqualTo(1);
        assertThat(servers.findById(id)).isPresent().get().satisfies(server -> {
            assertThat(server.getDn()).isEqualTo(stored);
            assertThat(server.getAtoStatus()).isEqualTo("Denied");
        });
    }
}
