package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.repository.DirectoryServerRepository;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * OUT-4: a probe runs in the request that asked for it, holding its thread until the endpoint
 * answers or times out, and connects from inside the network to a host a directory entry
 * names, on a port the caller chooses. So only so many run at once on a replica, and the same
 * server is not probed again - on any port - within the cooldown: no flood of request threads
 * held open, and no port scan by looping over ports.
 */
@SpringBootTest(properties = {"cert-alert.probe.concurrent=2", "cert-alert.probe.cooldown=30s"})
@ActiveProfiles("test")
class ServerProbeLimitsTest {

    @Autowired
    private ServerProbeService probes;

    @Autowired
    private DirectoryServerRepository servers;

    @MockitoBean
    private TlsEndpointProbe endpoint;

    /** Holds every probe in its connection until let go. */
    private final CountDownLatch answer = new CountDownLatch(1);
    private final CountDownLatch asking = new CountDownLatch(2);
    private final List<DirectoryServer> made = new ArrayList<>();

    @BeforeEach
    void blackHole() throws Exception {
        when(endpoint.probe(any(InetAddress.class), anyString(), anyInt())).thenAnswer(invocation -> {
            asking.countDown();
            answer.await(30, TimeUnit.SECONDS);
            throw new EndpointProbeException("Timed out");
        });
    }

    @AfterEach
    void clear() {
        answer.countDown();
        servers.deleteAll(made);
    }

    private Long server(String name) {
        DirectoryServer server = new DirectoryServer("cn=" + name + ",ou=servers");
        // A documentation address: never refused, never connected to here.
        server.setServerUrl("https://192.0.2.20:8443");
        server.markSynced(java.time.Instant.now());
        made.add(servers.save(server));
        return server.getId();
    }

    @Test
    void onlySoManyProbesRunAtOnce() throws Exception {
        Long a = server("probelimit1");
        Long b = server("probelimit2");
        Long c = server("probelimit3");
        CompletableFuture<ServerProbeService.Result> first = CompletableFuture.supplyAsync(() -> probes.probe(a, null, "bob"));
        CompletableFuture<ServerProbeService.Result> second = CompletableFuture.supplyAsync(() -> probes.probe(b, null, "bob"));
        assertThat(asking.await(30, TimeUnit.SECONDS)).isTrue();

        assertThatThrownBy(() -> probes.probe(c, null, "bob")).isInstanceOf(RejectedExecutionException.class);

        answer.countDown();
        assertThat(first.get(30, TimeUnit.SECONDS).reachable()).isFalse();
        assertThat(second.get(30, TimeUnit.SECONDS).reachable()).isFalse();
        // A place is free again, and being refused as busy did not use up c's turn.
        assertThat(probes.probe(c, null, "bob").error()).isEqualTo("Timed out");
    }

    @Test
    void theSameServerIsNotProbedAgainWithinTheCooldownOnAnyPort() {
        answer.countDown();
        Long a = server("probelimit4");
        assertThat(probes.probe(a, null, "carol").reachable()).isFalse();

        for (int port : new int[] {8443, 22, 5432}) {
            assertThatThrownBy(() -> probes.probe(a, port, "carol"))
                    .isInstanceOf(ProbeUnavailableException.class)
                    .hasMessageContaining("can be probed again");
        }
        // Another server is its own turn.
        assertThat(probes.probe(server("probelimit5"), 22, "carol").reachable()).isFalse();
    }
}
