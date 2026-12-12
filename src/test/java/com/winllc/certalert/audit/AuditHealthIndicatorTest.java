package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.recovery.ResilientFileOutputStream;
import ch.qos.logback.core.rolling.RollingFileAppender;
import ch.qos.logback.core.util.FileSize;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.unit.DataSize;

/** Readiness says DOWN when the audit file cannot be written, since a sign-in then cannot be audited. */
class AuditHealthIndicatorTest {

    @TempDir
    Path directory;

    private AuditSinks sinks;

    @AfterEach
    void detach() {
        if (sinks != null) {
            sinks.stop();
        }
    }

    @Test
    void withNoFileItIsUp() {
        EnsAuditProperties properties = new EnsAuditProperties();
        assertThat(health(properties).getStatus()).isEqualTo(Status.UP);
    }

    @Test
    void aWritableFileIsUp() {
        EnsAuditProperties properties = new EnsAuditProperties();
        properties.setFile(directory.resolve("audit.jsonl").toString());
        assertThat(health(properties).getStatus()).isEqualTo(Status.UP);
    }

    @Test
    void aFileThatCannotBeOpenedIsDown() throws Exception {
        java.nio.file.Files.writeString(directory.resolve("not-a-directory"), "x");
        EnsAuditProperties properties = new EnsAuditProperties();
        properties.setFile(directory.resolve("not-a-directory").resolve("audit.jsonl").toString());

        Health health = health(properties);

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails()).containsKey("reason");
    }

    @Test
    void aFileWhoseWritesFailIsDownUntilOneSucceedsAgain() throws Exception {
        EnsAuditProperties properties = new EnsAuditProperties();
        properties.setFile(directory.resolve("audit.jsonl").toString());
        assertThat(health(properties).getStatus()).isEqualTo(Status.UP);
        AuditSinks.OutputStatus file = sinks.statuses().get(1);

        // What logback's file stream does when the volume is full: it reports the IOException
        // to its status manager and drops what follows until it can reopen the file.
        fileStream().postIOFailure(new IOException("No space left on device"));
        sinks.emit(List.of("{\"seq\":1}"), 1);

        Health full = new AuditHealthIndicator(properties, sinks).health();
        assertThat(full.getStatus()).isEqualTo(Status.DOWN);
        assertThat((String) full.getDetails().get("reason")).contains("No space left on device");
        assertThat(file.lastSeq()).isZero();
        assertThat(file.lastError()).contains("No space left on device");

        // Room again: the stream reopens on a write after its backoff and the next one lands.
        Thread.sleep(100);
        sinks.emit(List.of("{\"seq\":2}"), 2);
        sinks.emit(List.of("{\"seq\":3}"), 3);

        assertThat(new AuditHealthIndicator(properties, sinks).health().getStatus()).isEqualTo(Status.UP);
        assertThat(file.lastSeq()).isEqualTo(3);
        assertThat(Files.readString(directory.resolve("audit.jsonl"))).contains("{\"seq\":3}");
    }

    /**
     * The same on a volume that really fills: a small tmpfs named by
     * {@code CERT_ALERT_TEST_FULL_VOLUME} (for example {@code mount -t tmpfs -o size=2m tmpfs
     * /mnt/full}), which the default suite does not have.
     */
    @Test
    @EnabledIfEnvironmentVariable(named = "CERT_ALERT_TEST_FULL_VOLUME", matches = ".+")
    void aVolumeThatFillsTurnsItDown() throws Exception {
        Path volume = Path.of(System.getenv("CERT_ALERT_TEST_FULL_VOLUME"));
        Path target = volume.resolve("audit-" + System.nanoTime() + ".jsonl");
        EnsAuditProperties properties = new EnsAuditProperties();
        properties.setFile(target.toString());
        try {
            assertThat(health(properties).getStatus()).isEqualTo(Status.UP);
            String line = "{\"pad\":\"" + "x".repeat(4000) + "\"}";
            for (int seq = 1; seq <= 1_000 && sinks.fileFailure() == null; seq++) {
                sinks.emit(List.of(line), seq);
            }

            Health full = new AuditHealthIndicator(properties, sinks).health();
            assertThat(full.getStatus()).isEqualTo(Status.DOWN);
            assertThat(sinks.statuses().get(1).lastError()).isNotNull();
        } finally {
            sinks.stop();
            Files.deleteIfExists(target);
        }
    }

    @Test
    void theRotatedFilesHaveATotalSizeCap() {
        EnsAuditProperties properties = new EnsAuditProperties();
        properties.setFile(directory.resolve("audit.jsonl").toString());
        properties.setFileMaxTotal(DataSize.ofMegabytes(300));
        health(properties);

        Object policy = appender().getRollingPolicy();
        assertThat(ReflectionTestUtils.getField(policy, "totalSizeCap"))
                .hasToString(new FileSize(DataSize.ofMegabytes(300).toBytes()).toString());
    }

    @SuppressWarnings("unchecked")
    private static RollingFileAppender<ILoggingEvent> appender() {
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        return (RollingFileAppender<ILoggingEvent>) context.getLogger(AuditSinks.LOGGER).getAppender("ENS_AUDIT_FILE");
    }

    private static ResilientFileOutputStream fileStream() {
        return (ResilientFileOutputStream) appender().getOutputStream();
    }

    private Health health(EnsAuditProperties properties) {
        sinks = new AuditSinks(properties, Clock.systemUTC());
        sinks.configure();
        return new AuditHealthIndicator(properties, sinks).health();
    }
}
