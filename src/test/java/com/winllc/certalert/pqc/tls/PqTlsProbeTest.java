package com.winllc.certalert.pqc.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.winllc.certalert.pqc.PqcStandards;
import com.winllc.certalert.service.EndpointProbeException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The test's questions against canned servers: each reads the ClientHello it is sent, as a
 * server would, and answers with the bytes such a server sends.
 */
class PqTlsProbeTest {

    private static final PqcStandards STANDARDS = PqcStandards.bundled();
    private static final InetAddress ADDRESS = InetAddress.getLoopbackAddress();

    /**
     * A TLS server, as far as its first message goes.
     *
     * @param groups what it does, in its order of preference
     * @param serverPreference picks by its own order and asks (HelloRetryRequest) for a share
     *     it was not sent; otherwise it takes any share it was sent that it can use
     */
    record Fake(List<Integer> groups, boolean serverPreference, boolean tls13, boolean tls12) implements PqTlsProbe.Connector {

        @Override
        public ServerReply exchange(InetAddress address, int port, byte[] hello) throws IOException {
            Map<Integer, byte[]> extensions = TlsMessagesTest.extensions(hello);
            byte[] reply;
            if (!extensions.containsKey(43)) {
                reply = tls12 ? TlsMessagesTest.serverHello(0x0303, 0xC02F, null, null) : alert(70);
            } else if (!tls13) {
                reply = alert(70);
            } else {
                List<Integer> offered = TlsMessagesTest.u16s(extensions.get(10));
                List<Integer> shared = shareGroups(extensions.get(51));
                Integer chosen = null;
                if (!serverPreference) {
                    chosen = shared.stream().filter(groups::contains).findFirst().orElse(null);
                }
                if (chosen == null) {
                    chosen = groups.stream().filter(offered::contains).findFirst().orElse(null);
                }
                if (chosen == null) {
                    reply = alert(40);
                } else if (shared.contains(chosen)) {
                    reply = TlsMessagesTest.serverHello(0x0304, 0x1301, chosen, new byte[32]);
                } else {
                    reply = HexFormat.of().parseHex(TlsMessagesTest.HRR_X25519MLKEM768
                            .replace("0033000211ec", "00330002" + "%04x".formatted(chosen)));
                }
            }
            return ServerReply.read(new ByteArrayInputStream(reply));
        }

        private static byte[] alert(int description) {
            return new byte[] {21, 3, 3, 0, 2, 2, (byte) description};
        }

        private static List<Integer> shareGroups(byte[] keyShare) {
            ByteBuffer in = ByteBuffer.wrap(keyShare);
            in.getShort();
            List<Integer> groups = new ArrayList<>();
            while (in.hasRemaining()) {
                groups.add(in.getShort() & 0xFFFF);
                int length = in.getShort() & 0xFFFF;
                in.position(in.position() + length);
            }
            return groups;
        }
    }

    @Test
    void aServerThatPrefersTheHybridAsksForItWithAHelloRetryRequest() {
        Fake server = new Fake(List.of(0x11EC, 0x11EB, 29, 23), true, true, false);
        PqTlsProbe.Findings findings = new PqTlsProbe(server).run(ADDRESS, "web01", 443, STANDARDS);

        assertThat(findings.tls13()).isTrue();
        assertThat(findings.supported()).extracting(PqcStandards.TlsGroup::name)
                .containsExactly("X25519MLKEM768", "SecP256r1MLKEM768");
        assertThat(findings.refused()).extracting(PqcStandards.TlsGroup::name)
                .containsExactly("SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024");
        assertThat(findings.preferredGroup()).isEqualTo(0x11EC);
        assertThat(findings.preferredByRetry()).isTrue();
        assertThat(findings.browserGroup()).isEqualTo(0x11EC);
        assertThat(findings.classicalGroup()).isEqualTo(29);
        assertThat(findings.tls12Accepted()).isFalse();
    }

    @Test
    void aServerThatTakesTheShareItHasSettlesForX25519() {
        Fake server = new Fake(List.of(0x11EC, 29, 23), false, true, true);
        PqTlsProbe.Findings findings = new PqTlsProbe(server).run(ADDRESS, "web01", 443, STANDARDS);

        assertThat(findings.supported()).extracting(PqcStandards.TlsGroup::name).containsExactly("X25519MLKEM768");
        assertThat(findings.preferredGroup()).isEqualTo(29);
        assertThat(findings.preferredByRetry()).isFalse();
        // As a browser asks, it gets the hybrid.
        assertThat(findings.browserGroup()).isEqualTo(0x11EC);
        assertThat(findings.tls12Accepted()).isTrue();
    }

    @Test
    void aClassicalServerRefusesEveryPostQuantumGroup() {
        Fake server = new Fake(List.of(29, 23, 24), true, true, true);
        PqTlsProbe.Findings findings = new PqTlsProbe(server).run(ADDRESS, null, 443, STANDARDS);

        assertThat(findings.supported()).isEmpty();
        assertThat(findings.refused()).hasSize(5);
        assertThat(findings.groups()).allSatisfy(result -> assertThat(result.detail()).contains("handshake_failure"));
        assertThat(findings.preferredGroup()).isEqualTo(29);
    }

    @Test
    void aServerWithoutTls13SaysSo() {
        Fake server = new Fake(List.of(29), true, false, true);
        PqTlsProbe.Findings findings = new PqTlsProbe(server).run(ADDRESS, null, 443, STANDARDS);
        assertThat(findings.tls13()).isFalse();
        assertThat(findings.classicalAccepted()).isFalse();
        assertThat(findings.classicalDetail()).contains("protocol_version");
        assertThat(findings.tls12Accepted()).isTrue();
    }

    @Test
    void anEndpointThatCannotBeReachedIsAnError() {
        PqTlsProbe probe = new PqTlsProbe((address, port, hello) -> {
            throw new ConnectException("Connection refused");
        });
        assertThatThrownBy(() -> probe.run(ADDRESS, null, 443, STANDARDS))
                .isInstanceOf(EndpointProbeException.class)
                .hasMessageContaining("Connection refused");
    }

    /**
     * An endpoint that drips its answer a byte at a time, each just inside the read timeout,
     * is cut off when the connection's time is up - the connect and read timeouts together -
     * and once the test's own time limit has passed nothing more is asked.
     */
    @Test
    void anEndpointDrippingItsAnswerIsCutOffAndTheTestStopsAsking() throws Exception {
        com.winllc.certalert.config.ProbeProperties properties = new com.winllc.certalert.config.ProbeProperties();
        properties.setConnectTimeout(java.time.Duration.ofMillis(500));
        properties.setReadTimeout(java.time.Duration.ofMillis(500));
        try (java.net.ServerSocket listening = new java.net.ServerSocket(0, 50, ADDRESS)) {
            Thread server = Thread.ofVirtual().start(() -> {
                while (!listening.isClosed()) {
                    try {
                        java.net.Socket accepted = listening.accept();
                        Thread.ofVirtual().start(() -> drip(accepted));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            long started = System.nanoTime();

            PqTlsProbe.Findings findings = new PqTlsProbe(properties).run(ADDRESS, null, listening.getLocalPort(), STANDARDS,
                    System.nanoTime() + java.time.Duration.ofMillis(1500).toNanos());

            java.time.Duration took = java.time.Duration.ofNanos(System.nanoTime() - started);
            assertThat(findings.classicalDetail()).startsWith("No complete answer within");
            assertThat(findings.groups()).anySatisfy(group ->
                    assertThat(group.detail()).isEqualTo("Not asked: the test ran out of time"));
            assertThat(findings.tls12Detail()).isEqualTo("Not asked: the test ran out of time");
            // The time limit, and at most one connection's time past it.
            assertThat(took).isLessThan(java.time.Duration.ofSeconds(4));
            server.interrupt();
        }
    }

    /** A record header promising a long handshake message, then a byte every 300 ms. */
    private static void drip(java.net.Socket socket) {
        try (socket) {
            socket.getInputStream().read(new byte[4096]);
            java.io.OutputStream out = socket.getOutputStream();
            out.write(new byte[] {0x16, 0x03, 0x03, 0x3F, (byte) 0xF0});
            out.flush();
            for (int i = 0; i < 1000; i++) {
                Thread.sleep(300);
                out.write(0x02);
                out.flush();
            }
        } catch (IOException | InterruptedException e) {
            // the probe hung up
        }
    }
}
