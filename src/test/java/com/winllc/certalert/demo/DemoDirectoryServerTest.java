package com.winllc.certalert.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchScope;
import java.net.ServerSocket;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * PQX-1: the directory a demo generates answers this application only, and only to read. It
 * listened on every interface and took anonymous writes, so anybody who could reach the port
 * could make themselves an administrator of a demo that promises nothing changes.
 */
class DemoDirectoryServerTest {

    private static final String BASE = "dc=example,dc=test";

    private DemoDirectoryServer server;
    private int port;

    @BeforeEach
    void start() throws Exception {
        try (ServerSocket free = new ServerSocket(0)) {
            port = free.getLocalPort();
        }
        DemoProperties demo = new DemoProperties();
        demo.setPeople(2);
        demo.setServers(2);
        server = new DemoDirectoryServer(demo, List.of("ldap://localhost:" + port), BASE);
    }

    @AfterEach
    void stop() {
        server.destroy();
    }

    @Test
    void itListensOnTheLoopbackAddressOnly() {
        assertThat(server.listenAddress().isLoopbackAddress()).isTrue();
    }

    @Test
    void itAnswersReadsAndRefusesEveryWrite() throws Exception {
        try (LDAPConnection anybody = new LDAPConnection("127.0.0.1", port)) {
            assertThat(anybody.search(BASE, SearchScope.SUB, "(uid=*)").getEntryCount()).isPositive();
            String someone = anybody.search(BASE, SearchScope.SUB, "(uid=*)").getSearchEntries().getFirst().getDN();

            com.unboundid.ldap.sdk.Entry intruder = new com.unboundid.ldap.sdk.Entry("uid=intruder,ou=people," + BASE);
            intruder.addAttribute("objectClass", "inetOrgPerson");
            intruder.addAttribute("uid", "intruder");
            assertRefused(() -> anybody.add(intruder));
            assertRefused(() -> anybody.modify(someone,
                    new Modification(ModificationType.REPLACE, "cn", "Somebody Else")));
            assertRefused(() -> anybody.delete(someone));
            assertRefused(() -> anybody.modifyDN(someone, "uid=renamed", true));
        }
    }

    private interface Write {
        void run() throws LDAPException;
    }

    private static void assertRefused(Write write) {
        assertThatThrownBy(write::run)
                .isInstanceOfSatisfying(LDAPException.class,
                        e -> assertThat(e.getResultCode()).isEqualTo(ResultCode.UNWILLING_TO_PERFORM));
    }
}
