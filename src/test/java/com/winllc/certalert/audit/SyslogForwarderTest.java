package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;

/** Syslog over tcp against a local listener that goes away or stops reading, as a collector does. */
class SyslogForwarderTest {

    @Test
    void theBatchAfterTheCollectorClosedTheConnectionGoesOutOnANewOne() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            listener.setSoTimeout(5000);
            SyslogForwarder forwarder = forwarder(listener.getLocalPort());
            try {
                forwarder.send(List.of(event(1, "one"), event(2, "two")));
                try (Socket first = listener.accept()) {
                    first.setSoTimeout(5000);
                    assertThat(lines(first.getInputStream(), 2)).containsExactly("one", "two");
                } // the collector restarts: it closes the connection
                Thread.sleep(100);

                forwarder.send(List.of(event(3, "three")));
                try (Socket second = listener.accept()) {
                    second.setSoTimeout(5000);
                    // the last batch on the closed connection is sent again: it may not have arrived
                    assertThat(lines(second.getInputStream(), 3)).containsExactly("one", "two", "three");
                }
            } finally {
                forwarder.close();
            }
        }
    }

    @Test
    void aCollectorThatStopsReadingFailsTheBatchInsteadOfBlocking() throws Exception {
        try (ServerSocket listener = new ServerSocket()) {
            listener.setReceiveBufferSize(4096);
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 5);
            SyslogForwarder forwarder = forwarder(listener.getLocalPort());
            forwarder.writeTimeoutMillis = 500;
            String big = "x".repeat(64 * 1024);
            List<StoredEvent> batch = LongStream.rangeClosed(1, 200).mapToObj(i -> event(i, big)).toList();
            try {
                assertTimeoutPreemptively(Duration.ofSeconds(20), () ->
                        assertThatThrownBy(() -> forwarder.send(batch)).isInstanceOf(SocketTimeoutException.class));
            } finally {
                forwarder.close();
            }
        }
    }

    /**
     * AUD-16: close() waited for the send monitor, so stopping the application while a send was
     * blocked on a collector that stopped reading waited out the whole write timeout (30 s by
     * default). It closes the connection under the send instead, which then fails at once.
     */
    @Test
    void closingWhileASendIsBlockedReturnsAtOnceAndFailsTheSend() throws Exception {
        try (ServerSocket listener = new ServerSocket()) {
            listener.setReceiveBufferSize(4096);
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 5);
            listener.setSoTimeout(5000);
            SyslogForwarder forwarder = forwarder(listener.getLocalPort());
            forwarder.writeTimeoutMillis = 60_000;
            String big = "x".repeat(64 * 1024);
            List<StoredEvent> batch = LongStream.rangeClosed(1, 200).mapToObj(i -> event(i, big)).toList();
            java.util.concurrent.CompletableFuture<Void> sending = java.util.concurrent.CompletableFuture.runAsync(() -> {
                try {
                    forwarder.send(batch);
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            try (Socket accepted = listener.accept()) { // connected, and then never read
                Thread.sleep(500); // the socket buffers fill and the write blocks
                assertThat(sending).isNotDone();

                assertTimeoutPreemptively(Duration.ofSeconds(5), forwarder::close);

                assertThatThrownBy(() -> sending.get(5, java.util.concurrent.TimeUnit.SECONDS))
                        .isInstanceOf(java.util.concurrent.ExecutionException.class)
                        .hasRootCauseInstanceOf(java.net.SocketException.class);
            } finally {
                forwarder.close();
                sending.cancel(true);
            }
        }
    }

    /**
     * AUD-1: an event over about 64 KB could never be sent as a datagram, so UDP delivery
     * failed on it for good and held the cursor - and retention - where it was. It goes as a
     * stub saying which event it was.
     */
    @Test
    void anEventTooLongForADatagramIsSentAsAStub() throws Exception {
        try (java.net.DatagramSocket collector = new java.net.DatagramSocket(0, java.net.InetAddress.getLoopbackAddress())) {
            collector.setSoTimeout(5000);
            EnsAuditProperties.Syslog settings = new EnsAuditProperties.Syslog();
            settings.setHost("127.0.0.1");
            settings.setPort(collector.getLocalPort());
            settings.setProtocol("udp");
            settings.setFacility("local0");
            SyslogForwarder udp = new SyslogForwarder(settings, "host-1", "certalert");
            String hash = "a".repeat(64);
            String longLine = "{\"actor\":\"" + "\u4e2d".repeat(23_000) + "\",\"hash\":\"" + hash + "\"}";

            udp.send(List.of(event(41, longLine)));

            java.net.DatagramPacket packet = new java.net.DatagramPacket(new byte[65_536], 65_536);
            collector.receive(packet);
            String received = new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8);
            assertThat(packet.getLength()).isLessThanOrEqualTo(SyslogForwarder.MAX_DATAGRAM_BYTES);
            assertThat(received).contains("\"seq\":41").contains("\"truncated\":true").contains(hash);
            udp.close();
        }
    }

    private static SyslogForwarder forwarder(int port) {
        EnsAuditProperties.Syslog settings = new EnsAuditProperties.Syslog();
        settings.setHost("127.0.0.1");
        settings.setPort(port);
        settings.setProtocol("tcp");
        settings.setFacility("local0");
        return new SyslogForwarder(settings, "host-1", "certalert");
    }

    private static StoredEvent event(long seq, String line) {
        return new StoredEvent(seq, Instant.parse("2026-10-16T02:10:11.123Z"), "auth.login", "info", line);
    }

    /** The JSON lines (the last field) of the next count octet-counted messages. */
    private static List<String> lines(InputStream in, int count) throws IOException {
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            StringBuilder length = new StringBuilder();
            int c;
            while ((c = in.read()) != ' ') {
                assertThat(c).as("frame length digit").isBetween((int) '0', (int) '9');
                length.append((char) c);
            }
            String message = new String(in.readNBytes(Integer.parseInt(length.toString())), StandardCharsets.UTF_8);
            lines.add(message.substring(message.lastIndexOf(" - ") + 3));
        }
        return lines;
    }
}
