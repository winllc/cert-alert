package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.ldap.LdapChangelogClient;
import com.winllc.certalert.repository.ChangelogCursorRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.support.EmbeddedDirectory;
import java.time.Instant;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Following a directory that publishes no change number bounds, or will not show them.
 *
 * <p>The bound attributes are configured under names the root DSE does not have, which is how
 * such a directory looks to the connector. Without a {@code lastChangeNumber} to check a read
 * against, a window that held nothing used to be read again on every poll for ever.
 */
@SpringBootTest
@ActiveProfiles("test")
class ChangelogWithoutBoundsTest {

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
    private LdapChangelogClient client;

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
        registry.add("cert-alert.ldap.changelog.full-sync-on-first-run", () -> "false");
        registry.add("cert-alert.ldap.changelog.batch-size", () -> "3");
        registry.add("cert-alert.ldap.changelog.first-change-number-attribute", () -> "unpublishedFirstChangeNumber");
        registry.add("cert-alert.ldap.changelog.last-change-number-attribute", () -> "unpublishedLastChangeNumber");
    }

    /**
     * The changelog trimmed past the cursor, with no bounds to show the gap: the numbers after
     * the cursor hold nothing, and the changes the directory still keeps start further on.
     * The cursor is placed among two-digit numbers because the in-memory directory compares
     * change numbers as text, as a directory without an integer ordering rule does; within
     * one digit count that agrees with the numbers.
     */
    @Test
    void anEmptyWindowIsSteppedOverOnceTheDirectoryIsPastIt() {
        assertThat(client.readBounds().last()).isNull();
        String newest = null;
        int i = 0;
        while (lastChangeNumber() < 23) {
            newest = directory.addUser("nobounds%d".formatted(i), "No Bounds %d".formatted(i),
                    "nobounds%d@example.gov".formatted(i));
            i++;
        }
        long last = lastChangeNumber();
        cursorRepository.deleteAll();
        cursorStore.loadOrCreate(10, Instant.now());

        for (int poll = 0; poll < 15 && position() < last; poll++) {
            connector.pollOnce();
        }

        assertThat(position()).isEqualTo(last);
        assertThat(userRepository.findByDn(newest)).isPresent();
    }

    private long position() {
        return cursorStore.find().orElseThrow().getLastChangeNumber();
    }

    /** The directory's own count, read past the connector, which is configured not to see it. */
    private static long lastChangeNumber() {
        return Long.parseLong(directory.valuesOf("", "lastChangeNumber").getFirst());
    }
}
