package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.ServerAttributeType;
import com.winllc.certalert.ldap.LdapServerAttributes;
import com.winllc.certalert.repository.AuditEventRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.ServerAttributeDefinitionRepository;
import com.winllc.certalert.web.ServerAttributeController;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Reading a server's attributes from the directory, writing them, and probing its endpoint
 * each wait on the network for seconds, up to a minute. None of them holds a database
 * transaction (and so a pooled connection) while it waits.
 */
@SpringBootTest
@ActiveProfiles("test")
class NoTransactionAcrossNetworkTest {

    @MockitoSpyBean
    private LdapServerAttributes directory;

    @MockitoSpyBean
    private TlsEndpointProbe tls;

    @Autowired
    private ServerAttributeController attributesPage;

    @Autowired
    private ServerAttributeService attributes;

    @Autowired
    private ServerProbeService probes;

    @Autowired
    private ServerAttributeDefinitionRepository definitions;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private AuditEventRepository auditRepository;

    /** Whether a transaction was open, at each call that went to the network. */
    private final List<Boolean> openDuringCalls = new CopyOnWriteArrayList<>();

    private Long serverId;
    private Long definitionId;

    @BeforeEach
    void seed() {
        definitions.deleteAll();
        auditRepository.deleteAll();
        servers.deleteAll();
        DirectoryServer server = new DirectoryServer("cn=net01,ou=servers");
        server.setCommonName("net01");
        // An address, not a name: the probe resolves what it connects to, and the test has no DNS.
        server.setServerUrl("https://192.0.2.10");
        server.markSynced(Instant.now());
        serverId = servers.save(server).getId();
        definitionId = attributes.create("lifeCycleStatus", "Life cycle", null, ServerAttributeType.TEXT, false,
                List.of(), 1, "alice").getId();

        doAnswer(call -> {
            record();
            return Map.of("lifeCycleStatus", List.of("Production"));
        }).when(directory).read(anyString(), any());
        doAnswer(call -> {
            record();
            return null;
        }).when(directory).replace(anyString(), anyString(), any());
        doAnswer(call -> {
            record();
            return null;
        }).when(directory).reread(anyString());
        doAnswer(call -> {
            record();
            throw new EndpointProbeException("Connection refused");
        }).when(tls).probe(any(java.net.InetAddress.class), anyString(), anyInt());
    }

    private void record() {
        openDuringCalls.add(TransactionSynchronizationManager.isActualTransactionActive());
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        definitions.deleteAll();
        auditRepository.deleteAll();
        servers.deleteAll();
    }

    @Test
    void theServerPageReadsTheDirectoryWithNoTransactionOpen() {
        var page = attributesPage.forServer(serverId, null);

        assertThat(page.attributes()).singleElement().satisfies(row -> assertThat(row.values()).containsExactly("Production"));
        assertThat(openDuringCalls).containsExactly(false);
    }

    @Test
    void writingAnAttributeTalksToTheDirectoryWithNoTransactionOpen() {
        List<String> saved = attributes.setValues(serverId, definitionId, List.of("Retired"), "alice");

        assertThat(saved).containsExactly("Retired");
        // Read, replace, read back.
        assertThat(openDuringCalls).containsExactly(false, false, false);
        assertThat(auditRepository.count()).isPositive();
    }

    @Test
    void aProbeWaitsOnTheEndpointWithNoTransactionOpen() {
        ServerProbeService.Result result = probes.probe(serverId, 443, "alice");

        assertThat(result.reachable()).isFalse();
        assertThat(openDuringCalls).containsExactly(false);
        assertThat(auditRepository.count()).isPositive();
    }
}
