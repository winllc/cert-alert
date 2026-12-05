package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.ldap.LdapChangelogClient;
import com.winllc.certalert.repository.ChangelogCursorRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import java.time.Instant;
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
 * Reading the changelog from a directory that compares change numbers as text.
 *
 * <p>The in-memory server has no schema, so {@code changeNumber>=10} is a string comparison
 * there: "2" is at least "10", and "10" is not at least "9" - which is what a real directory
 * does when the attribute is not indexed with an integer ordering rule.
 */
@SpringBootTest
@ActiveProfiles("test")
class ChangelogReadWindowTest {

    private static EmbeddedDirectory directory;

    @Autowired
    private ChangelogConnector connector;

    @Autowired
    private ChangelogCursorStore cursorStore;

    @Autowired
    private ChangelogCursorRepository cursorRepository;

    @Autowired
    private LdapChangelogClient client;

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
        registry.add("spring.ldap.base", () -> EmbeddedDirectory.BASE_DN);
        registry.add("cert-alert.ldap.user.search-base", () -> "ou=people");
        registry.add("cert-alert.ldap.server.search-base", () -> "ou=servers");
        registry.add("cert-alert.ldap.changelog.enabled", () -> "true");
        registry.add("cert-alert.ldap.changelog.auto-start", () -> "false");
        registry.add("cert-alert.ldap.changelog.full-sync-on-first-run", () -> "false");
        // The filter as it was before it had an upper bound, as a deployment may still have it.
        registry.add("cert-alert.ldap.changelog.filter", () -> "(&(objectClass=changeLogEntry)(changeNumber>={0}))");
        registry.add("cert-alert.ldap.changelog.batch-size", () -> "3");
    }

    @BeforeEach
    void enoughChanges() {
        int i = 0;
        while (lastChange() < 14) {
            assertThat(i).as("changes recorded").isLessThan(20);
            directory.addUser("window%d".formatted(i), "Window Person %d".formatted(i), "window%d@example.gov".formatted(i));
            i++;
        }
    }

    /**
     * From 9, "changeNumber>=10" selects 2 to 9 as well as 10 onwards. A directory that
     * returns three of those first fills the count limit with changes at or below the cursor;
     * the poll must still come away with 10 to 12 rather than nothing, again and again.
     */
    @Test
    void aReadFilledWithEarlierChangesDoesNotStallTheCursor() {
        startAt(9);

        connector.pollOnce();

        assertThat(position()).isEqualTo(12);
    }

    /** From 8, "changeNumber>=9" selects 9 but not 10 or 11, which come before it as text. */
    @Test
    void aWindowThatCrossesIntoTwoDigitsIsReadWhole() {
        startAt(8);

        int read = connector.pollOnce();

        assertThat(read).isEqualTo(3);
        assertThat(position()).isEqualTo(11);
    }

    private void startAt(long number) {
        cursorRepository.deleteAll();
        cursorStore.loadOrCreate(number, Instant.now());
    }

    private long position() {
        return cursorStore.find().orElseThrow().getLastChangeNumber();
    }

    private long lastChange() {
        Long last = client.readBounds().last();
        return last == null ? 0 : last;
    }
}
