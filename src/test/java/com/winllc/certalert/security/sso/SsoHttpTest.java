package com.winllc.certalert.security.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestTemplate;

/**
 * A provider that takes the connection and never answers costs a request a few seconds, not
 * the thread: what Spring's own clients for metadata and discovery did not promise.
 */
class SsoHttpTest {

    private final CountDownLatch never = new CountDownLatch(1);
    private HttpServer provider;
    private String base;

    @BeforeEach
    void start() throws Exception {
        provider = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        provider.createContext("/hangs", exchange -> {
            try {
                never.await(60, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        provider.createContext("/.well-known/openid-configuration", exchange -> {
            byte[] body = "{\"issuer\":\"https://somebody-else.example\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        provider.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        provider.start();
        base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":" + provider.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        never.countDown();
        provider.stop(0);
    }

    @Test
    void metadataFromAProviderThatNeverAnswersFailsWithinTheReadTimeout() {
        long started = System.nanoTime();

        assertThatThrownBy(() -> SsoHttp.metadata(base + "/hangs", Duration.ofSeconds(1), Duration.ofMillis(500)))
                .hasMessageContaining("timed out");

        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void theTimeLimitsAreSetOnEveryClient() {
        assertThat(SsoHttp.CONNECT_TIMEOUT).isPositive();
        assertThat(SsoHttp.READ_TIMEOUT).isPositive();
        assertThat(SsoHttp.rest().getRequestFactory()).isInstanceOf(org.springframework.http.client.SimpleClientHttpRequestFactory.class);
    }

    @Test
    void aDiscoveryDocumentForAnotherIssuerIsRefused() {
        assertThatThrownBy(() -> SsoHttp.discovery(base, new RestTemplate(SsoHttp.requests(Duration.ofSeconds(1), Duration.ofSeconds(1)))))
                .hasMessageContaining("did not match the requested issuer");
    }
}
