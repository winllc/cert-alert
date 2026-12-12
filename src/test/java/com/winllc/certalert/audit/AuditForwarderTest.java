package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.observability.EnsMetrics;
import com.winllc.certalert.repository.AuditDeliveryRepository;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Splunk HEC against a stub HTTP server, and syslog against a local TCP listener: what goes
 * on the wire, retry after a failure, and the cursor that makes delivery resumable.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuditForwarderTest {

    @Autowired
    private AuditDeliveryService delivery;

    @Autowired
    private AuditDeliveryRepository cursors;

    @Autowired
    private AuditLog audit;

    @Autowired
    private AuditStore store;

    @Autowired
    private EnsAuditProperties properties;

    @Autowired
    private ObjectMapper json;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private ObjectProvider<EnsMetrics> metrics;

    @Autowired
    private JobLocks locks;

    private HttpServer server;

    @AfterEach
    void tearDown() {
        delivery.unregister("splunk");
        cursors.deleteAll();
        properties.setFailureAlertAfter(Duration.ofMinutes(15));
        if (server != null) {
            server.stop(0);
        }
    }

    private record Received(String authorization, String body) {}

    @Test
    void splunkHecGetsBatchesInItsOwnShapeRetriesAndPersistsTheCursor() throws Exception {
        List<Received> received = new CopyOnWriteArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/services/collector/event", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            received.add(new Received(exchange.getRequestHeaders().getFirst("Authorization"),
                    new String(body, StandardCharsets.UTF_8)));
            // The first attempt fails, as a Splunk being restarted would.
            int status = calls.getAndIncrement() == 0 ? 503 : 200;
            byte[] answer = (status == 200 ? "{\"text\":\"Success\",\"code\":0}" : "{\"text\":\"busy\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();

        // Start the cursor at the current head, as a newly enabled output that only wants
        // what happens from now would be after catching up.
        long head = store.headSeq();
        cursors.save(new AuditDelivery("splunk", head));
        properties.setFailureAlertAfter(Duration.ZERO);

        EnsAuditProperties.Splunk settings = new EnsAuditProperties.Splunk();
        settings.setUrl("http://127.0.0.1:" + server.getAddress().getPort());
        settings.setToken("test-hec-token");
        settings.setIndex("security");
        delivery.register(new SplunkHecForwarder(settings, "host-1", "certalert"));

        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.hec").actor(AuditRecord.Actor.system("t")));
        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.hec").actor(AuditRecord.Actor.system("t")));

        // Refused: nothing moves, and the error is on the cursor - and with the alert
        // threshold at zero, the failure is recorded as audit.delivery-failed.
        assertThatThrownBy(() -> delivery.deliverOnce("splunk")).hasMessageContaining("503");
        AuditDelivery failed = cursors.findById("splunk").orElseThrow();
        assertThat(failed.getLastSeq()).isEqualTo(head);
        assertThat(failed.getLastError()).contains("503");
        assertThat(failed.getFailingSince()).isNotNull();
        assertThat(store.after(head + 2, 10)).extracting(StoredEvent::action).containsExactly("audit.delivery-failed");

        // Retried: the same events, and then the alert itself, are delivered.
        int delivered = 0;
        while (true) {
            int batch = delivery.deliverOnce("splunk");
            if (batch == 0) {
                break;
            }
            delivered += batch;
        }
        assertThat(delivered).isGreaterThanOrEqualTo(3);
        AuditDelivery cursor = cursors.findById("splunk").orElseThrow();
        assertThat(cursor.getLastSeq()).isEqualTo(store.headSeq());
        assertThat(cursor.getFailingSince()).isNull();
        assertThat(cursor.getDeliveredAt()).isNotNull();
        // ... and the recovery is itself recorded.
        assertThat(store.after(head + 3, 1).getFirst().action()).isEqualTo("audit.delivery-recovered");

        assertThat(received).hasSizeGreaterThanOrEqualTo(2);
        assertThat(received).allSatisfy(r -> assertThat(r.authorization()).isEqualTo("Splunk test-hec-token"));
        // The retry resends what failed, from the cursor, and carries on from there.
        assertThat(received.get(1).body()).startsWith(received.get(0).body());

        List<JsonNode> events = new ArrayList<>();
        try (var values = json.readerFor(JsonNode.class).<JsonNode>readValues(received.get(1).body())) {
            values.forEachRemaining(events::add);
        }
        assertThat(events).hasSizeGreaterThanOrEqualTo(3);
        JsonNode first = events.getFirst();
        assertThat(first.properties().stream().map(java.util.Map.Entry::getKey).toList())
                .containsExactly("time", "host", "source", "sourcetype", "index", "event");
        assertThat(first.get("time").isNumber()).isTrue();
        assertThat(received.get(1).body()).matches("^\\{\"time\":\\d+\\.\\d{3},.*");
        assertThat(first.get("host").asString()).isEqualTo("host-1");
        assertThat(first.get("source").asString()).isEqualTo("certalert");
        assertThat(first.get("sourcetype").asString()).isEqualTo("ens:audit");
        assertThat(first.get("index").asString()).isEqualTo("security");
        assertThat(first.get("event").get("schema").asString()).isEqualTo("ens-audit/1");
        assertThat(first.get("event").get("seq").asLong()).isEqualTo(head + 1);
        assertThat(first.get("event").get("action").asString()).isEqualTo("test.hec");

        // The cursor is in the database: a restarted delivery service resumes from it.
        assertThat(delivery.deliverOnce("splunk")).isZero();
        assertThat(delivery.statuses()).anySatisfy(status -> {
            assertThat(status.output()).isEqualTo("splunk");
            assertThat(status.enabled()).isTrue();
            assertThat(status.backlog()).isZero();
        });
    }

    /**
     * AUD-1: one event the receiver refuses on its own - too large, say - used to fail every
     * batch it was in, for ever. The batch is sent again an event at a time, the rest are
     * delivered, and the refused one is set aside with an audit.delivery-skipped record.
     */
    @Test
    void anEventTheReceiverRefusesOnItsOwnIsSetAsideAndTheRestDelivered() throws Exception {
        List<String> accepted = new CopyOnWriteArrayList<>();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/services/collector/event", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            int status = body.contains("test.poison") ? 413 : 200;
            if (status == 200) {
                accepted.add(body);
            }
            byte[] answer = (status == 200 ? "{\"text\":\"Success\",\"code\":0}" : "{\"text\":\"too large\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        long head = store.headSeq();
        cursors.save(new AuditDelivery("splunk", head));
        EnsAuditProperties.Splunk settings = new EnsAuditProperties.Splunk();
        settings.setUrl("http://127.0.0.1:" + server.getAddress().getPort());
        settings.setToken("test-hec-token");
        delivery.register(new SplunkHecForwarder(settings, "host-1", "certalert"));

        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.before").actor(AuditRecord.Actor.system("t")));
        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.poison").actor(AuditRecord.Actor.system("t")));
        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.after").actor(AuditRecord.Actor.system("t")));

        while (delivery.deliverOnce("splunk") > 0) {
            // until the backlog is empty
        }

        assertThat(cursors.findById("splunk").orElseThrow().getLastSeq()).isEqualTo(store.headSeq());
        assertThat(String.join("\n", accepted)).contains("test.before").contains("test.after")
                .contains("audit.delivery-skipped").doesNotContain("test.poison\"");
        assertThat(store.after(head + 3, 10)).extracting(StoredEvent::action).contains("audit.delivery-skipped");
    }

    /**
     * AUD-11: stdout and the file are written by the replica that commits each event, and what
     * they last wrote is that replica's, in memory. The panel counted the head less that as
     * their backlog, so a replica just restarted, or one that wrote none of the events, showed
     * the whole trail as waiting. There is no backlog to count for them: it is null, shown as
     * n/a. A forwarder's backlog is still counted, from its cursor in the database.
     */
    @Test
    void stdoutAndTheFileHaveNoBacklogToCountWhateverThisReplicaWrote() {
        audit.record(AuditRecord.of(AuditRecord.Category.SYSTEM, "test.backlog").actor(AuditRecord.Actor.system("t")));
        long head = store.headSeq();
        assertThat(head).isPositive();

        // A replica that has just started: both outputs on, and nothing written by it yet.
        AuditSinks fresh = new AuditSinks(properties, Clock.systemUTC());
        fresh.statuses().forEach(output -> output.enabled = true);
        AuditDeliveryService replica = new AuditDeliveryService(properties, store, cursors, audit, fresh,
                transactions, metrics, Clock.systemUTC(), locks);
        EnsAuditProperties.Splunk settings = new EnsAuditProperties.Splunk();
        settings.setUrl("http://127.0.0.1:9");
        settings.setToken("test-hec-token");
        replica.register(new SplunkHecForwarder(settings, "host-1", "certalert"));
        cursors.save(new AuditDelivery("splunk", head - 1));
        try {
            List<AuditDeliveryService.Status> rows = replica.statuses();
            assertThat(rows).filteredOn(row -> List.of("stdout", "file").contains(row.output()))
                    .hasSize(2)
                    .allSatisfy(row -> {
                        assertThat(row.enabled()).isTrue();
                        assertThat(row.backlog()).as(row.output() + " backlog").isNull();
                    });
            assertThat(rows).filteredOn(row -> row.output().equals("splunk")).singleElement()
                    .satisfies(row -> assertThat(row.backlog()).isEqualTo(1L));
        } finally {
            replica.unregister("splunk");
        }
    }

    @Test
    void syslogOverTcpIsRfc5424WithOctetCounting() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            EnsAuditProperties.Syslog settings = new EnsAuditProperties.Syslog();
            settings.setHost("127.0.0.1");
            settings.setPort(listener.getLocalPort());
            settings.setProtocol("tcp");
            settings.setFacility("local0");
            SyslogForwarder forwarder = new SyslogForwarder(settings, "host-1", "certalert");

            String lineA = "{\"schema\":\"ens-audit/1\",\"seq\":1,\"note\":\"café\"}";
            String lineB = "{\"schema\":\"ens-audit/1\",\"seq\":2}";
            Instant at = Instant.parse("2026-10-16T02:10:11.123Z");
            forwarder.send(List.of(
                    new StoredEvent(1, at, "auth.login", "warning", lineA),
                    new StoredEvent(2, at, "settings.changed", "notice", lineB)));

            try (Socket accepted = listener.accept()) {
                accepted.setSoTimeout(5000);
                InputStream in = new BufferedInputStream(accepted.getInputStream());
                String first = frame(in);
                String second = frame(in);
                assertThat(first).isEqualTo("<132>1 2026-10-16T02:10:11.123Z host-1 certalert - auth.login - " + lineA);
                assertThat(second).isEqualTo("<133>1 2026-10-16T02:10:11.123Z host-1 certalert - settings.changed - " + lineB);
            } finally {
                forwarder.close();
            }
        }
    }

    @Test
    void aBackoffIsWaitedOutInFullWhileEventsKeepArriving() throws Exception {
        Thread waiter = new Thread(() -> delivery.pause(Duration.ofMillis(1500), true));
        long start = System.nanoTime();
        waiter.start();
        while (waiter.isAlive() && System.nanoTime() - start < Duration.ofSeconds(1).toNanos()) {
            delivery.wake(); // every recorded event does this
            Thread.sleep(10);
        }
        waiter.join(5000);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofMillis(1500));

        Thread polling = new Thread(() -> delivery.pause(Duration.ofSeconds(30), false));
        start = System.nanoTime();
        polling.start();
        while (polling.isAlive() && System.nanoTime() - start < Duration.ofSeconds(10).toNanos()) {
            delivery.wake();
            Thread.sleep(10);
        }
        assertThat(polling.isAlive()).as("a poll interval ends when an event arrives").isFalse();
    }

    @Test
    void syslogDefaultsAndSeverities() {
        EnsAuditProperties.Syslog settings = new EnsAuditProperties.Syslog();
        assertThat(settings.effectivePort()).isEqualTo(514);
        settings.setProtocol("tls");
        assertThat(settings.effectivePort()).isEqualTo(6514);
        settings.setHost("x");
        SyslogForwarder forwarder = new SyslogForwarder(settings, "h", "certalert");
        Instant at = Instant.EPOCH;
        assertThat(forwarder.message(new StoredEvent(1, at, "a", "info", "{}"))).startsWith("<134>1 ");
        assertThat(forwarder.message(new StoredEvent(1, at, "a", "alert", "{}"))).startsWith("<129>1 ");
    }

    /** One octet-counted frame: the length in ASCII, a space, and that many bytes. */
    private static String frame(InputStream in) throws Exception {
        StringBuilder length = new StringBuilder();
        int c;
        while ((c = in.read()) != ' ') {
            assertThat(c).as("frame length digit").isBetween((int) '0', (int) '9');
            length.append((char) c);
        }
        byte[] message = in.readNBytes(Integer.parseInt(length.toString()));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(message);
        return out.toString(StandardCharsets.UTF_8);
    }
}
