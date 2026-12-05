package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.service.EndpointProbeException;
import com.winllc.certalert.service.ProbeUnavailableException;
import com.winllc.certalert.service.TlsEndpointProbe;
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
 * A test runs in the request that asked for it, so what one person can make it do is bounded:
 * the same server once at a time and not again within the cooldown, however many clicks
 * arrive together, and only so many tests at once on a replica.
 */
@SpringBootTest(properties = {"cert-alert.pqc.endpoint-test.concurrent=2", "cert-alert.pqc.endpoint-test.cooldown=30s"})
@ActiveProfiles("test")
class PqcEndpointTestLimitsTest {

    @Autowired
    private PqcEndpointTestService endpointTests;

    @Autowired
    private PqcEndpointTestRepository results;

    @Autowired
    private DirectoryServerRepository servers;

    @MockitoBean
    private PqTlsProbe tlsProbe;

    @MockitoBean
    private TlsEndpointProbe certificateProbe;

    /** Holds every test in its connections until let go. */
    private final CountDownLatch answer = new CountDownLatch(1);
    private final CountDownLatch asking = new CountDownLatch(2);
    private final List<DirectoryServer> made = new ArrayList<>();

    @BeforeEach
    void endpoints() throws Exception {
        when(tlsProbe.run(any(InetAddress.class), any(), anyInt(), any(PqcStandards.class), anyLong()))
                .thenAnswer(invocation -> {
                    asking.countDown();
                    answer.await(30, TimeUnit.SECONDS);
                    return new PqTlsProbe.Findings(true, 29, null, List.of(), 29, false, null, 29, false, null);
                });
        when(certificateProbe.probe(any(InetAddress.class), anyString(), anyInt()))
                .thenThrow(new EndpointProbeException("No certificate in this test"));
    }

    @AfterEach
    void clear() {
        answer.countDown();
        made.forEach(server -> results.findForServer(server.getId(), org.springframework.data.domain.PageRequest.of(0, 100))
                .forEach(results::delete));
        servers.deleteAll(made);
    }

    private Long server(String name) {
        DirectoryServer server = new DirectoryServer("cn=" + name + ",ou=servers");
        // A documentation address: never refused, never connected to here.
        server.setServerUrl("https://192.0.2.10:8443");
        server.markSynced(java.time.Instant.now());
        made.add(servers.save(server));
        return server.getId();
    }

    @Test
    void clicksTogetherOnOneServerMakeOneTest() throws Exception {
        Long id = server("pqlimit1");
        CompletableFuture<PqcEndpointTest> first = CompletableFuture.supplyAsync(() -> endpointTests.test(id, null, "alice"));
        // The first is connecting; the second arrives meanwhile, before there is any result.
        waitUntil(() -> asking.getCount() == 1);

        assertThatThrownBy(() -> endpointTests.test(id, null, "alice"))
                .isInstanceOf(ProbeUnavailableException.class)
                .hasMessageContaining("being tested now");

        answer.countDown();
        assertThat(first.get(30, TimeUnit.SECONDS).getId()).isNotNull();
        // And once there is a result, the cooldown holds as before.
        assertThatThrownBy(() -> endpointTests.test(id, null, "alice"))
                .isInstanceOf(ProbeUnavailableException.class)
                .hasMessageContaining("can be tested again");
        assertThat(results.findForServer(id, org.springframework.data.domain.PageRequest.of(0, 10))).hasSize(1);
    }

    @Test
    void onlySoManyTestsRunAtOnce() throws Exception {
        Long a = server("pqlimit2");
        Long b = server("pqlimit3");
        Long c = server("pqlimit4");
        CompletableFuture<PqcEndpointTest> first = CompletableFuture.supplyAsync(() -> endpointTests.test(a, null, "bob"));
        CompletableFuture<PqcEndpointTest> second = CompletableFuture.supplyAsync(() -> endpointTests.test(b, null, "bob"));
        assertThat(asking.await(30, TimeUnit.SECONDS)).isTrue();

        assertThatThrownBy(() -> endpointTests.test(c, null, "bob"))
                .isInstanceOf(RejectedExecutionException.class);

        answer.countDown();
        first.get(30, TimeUnit.SECONDS);
        second.get(30, TimeUnit.SECONDS);
        // A place is free again.
        assertThat(endpointTests.test(c, null, "bob").getId()).isNotNull();
    }

    private static void waitUntil(java.util.function.BooleanSupplier condition) throws InterruptedException {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > until) {
                throw new AssertionError("Not within 30 seconds");
            }
            Thread.sleep(10);
        }
    }
}
