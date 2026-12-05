package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.repository.DirectoryServerRepository;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * A history is read a page at a time, from the newest. A page further in than anyone reads is
 * refused as a bad request, rather than handed to the database as an offset it has to count
 * its way to - or, past two billion rows, failing as an internal error.
 */
@SpringBootTest
@ActiveProfiles("test")
class DeepPagesTest {

    @Autowired
    private AuditController audit;

    @Autowired
    private DirectoryServerRepository servers;

    private Long serverId;

    @BeforeEach
    void seed() {
        servers.deleteAll();
        DirectoryServer server = new DirectoryServer("cn=deep,ou=servers");
        server.setCommonName("deep");
        server.markSynced(Instant.now());
        serverId = servers.save(server).getId();
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        servers.deleteAll();
    }

    @Test
    void theDeepestPageAllowedIsStillRead() {
        int last = PageLimits.DEEPEST_ROW / 100 - 1;

        assertThat(audit.serverHistory(serverId, last, 100).content()).isEmpty();
    }

    @Test
    void aPageBeyondItIsRefused() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> audit.serverHistory(serverId, PageLimits.DEEPEST_ROW / 100, 100))
                .withMessageContaining("10000");
        assertThatIllegalArgumentException()
                .isThrownBy(() -> audit.serverHistory(serverId, Integer.MAX_VALUE / 10, 100));
    }

    @Test
    void sizesAndNegativePagesAreStillBoundedAsBefore() {
        var page = audit.serverHistory(serverId, -3, 5_000);

        assertThat(page.page()).isZero();
        assertThat(page.size()).isEqualTo(100);
    }
}
