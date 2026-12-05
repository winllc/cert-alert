package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.UserEmailAlias;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.service.UserEmailAliasService;
import com.winllc.certalert.support.RecordedStatements;
import com.winllc.certalert.web.dto.UserAddresses;
import com.winllc.certalert.web.dto.UserEmailAliasRow;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * A person's addresses page says how many others answer to each address, and finds that out
 * in one query however many addresses there are.
 */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class UserAddressQueriesTest {

    @Autowired
    private UserAddressController controller;

    @Autowired
    private UserEmailAliasService aliases;

    @Autowired
    private DirectoryUserRepository users;

    private Long aliceId;

    @BeforeEach
    void seed() {
        users.deleteAll();
        aliceId = person("alice");
        Long bob = person("bob");
        Long carol = person("carol");
        for (int i = 0; i < 6; i++) {
            aliases.add(aliceId, "old" + i + "@example.gov", UserEmailAlias.Kind.PERSONAL, null, "admin");
        }
        aliases.add(aliceId, "ops@example.gov", UserEmailAlias.Kind.GROUP, null, "admin");
        aliases.add(bob, "ops@example.gov", UserEmailAlias.Kind.GROUP, null, "admin");
        aliases.add(carol, "ops@example.gov", UserEmailAlias.Kind.GROUP, null, "admin");
        aliases.add(aliceId, "pki@example.gov", UserEmailAlias.Kind.GROUP, null, "admin");
        aliases.add(bob, "pki@example.gov", UserEmailAlias.Kind.GROUP, null, "admin");
    }

    private Long person(String uid) {
        DirectoryUser user = new DirectoryUser("uid=" + uid + ",ou=people");
        user.setUid(uid);
        user.refreshIdentifiers(uid + "@example.gov");
        user.markSynced(Instant.now());
        return users.save(user).getId();
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        users.deleteAll();
    }

    @Test
    void everyAddressCountedInOneQuery() {
        RecordedStatements.clear();

        UserAddresses page = controller.addresses(aliceId, null);

        assertThat(page.added()).hasSize(8);
        assertThat(page.added()).filteredOn(row -> row.address().equals("ops@example.gov"))
                .singleElement().extracting(UserEmailAliasRow::sharedWith).isEqualTo(2);
        assertThat(page.added()).filteredOn(row -> row.address().equals("pki@example.gov"))
                .singleElement().extracting(UserEmailAliasRow::sharedWith).isEqualTo(1);
        assertThat(page.added()).filteredOn(row -> row.address().startsWith("old"))
                .extracting(UserEmailAliasRow::sharedWith).containsOnly(0);
        assertThat(RecordedStatements.since()).filteredOn(sql -> sql.contains("user_email_alias")).hasSizeLessThanOrEqualTo(2);
    }
}
