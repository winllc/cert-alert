package com.winllc.certalert.audit;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.encoder.PatternLayoutEncoder;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import ch.qos.logback.core.ConsoleAppender;
import ch.qos.logback.core.rolling.RollingFileAppender;
import ch.qos.logback.core.recovery.ResilientFileOutputStream;
import ch.qos.logback.core.rolling.SizeAndTimeBasedRollingPolicy;
import ch.qos.logback.core.status.Status;
import ch.qos.logback.core.status.StatusListener;
import ch.qos.logback.core.util.FileSize;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The synchronous outputs: stdout and the JSONL file, both through the dedicated
 * {@code ens.audit} logger.
 *
 * <p>That logger carries its own appenders, configured here from {@code ens.audit.*}, with
 * the pattern {@code %msg%n} - one raw JSON line per event, no timestamp or level in front -
 * and {@code additivity=false}, so the application's own log format never wraps it and the
 * application's log never repeats it. Docker's logging driver or a Splunk forwarder picks it
 * up from stdout or from the file.
 *
 * <p>Written after the database commit; a failure here is logged and never undoes the event,
 * which the store already holds and the forwarders will still deliver.
 */
@Component
public class AuditSinks {

    public static final String LOGGER = "ens.audit";

    private static final String STDOUT_APPENDER = "ENS_AUDIT_STDOUT";
    private static final String FILE_APPENDER = "ENS_AUDIT_FILE";

    private static final org.slf4j.Logger log = LoggerFactory.getLogger(AuditSinks.class);

    private final EnsAuditProperties properties;
    private final Clock clock;

    private final OutputStatus stdout = new OutputStatus("stdout");
    private final OutputStatus file = new OutputStatus("file");

    /**
     * Why the file is not being written, while it is not; null once a line is written again.
     * Logback's file stream catches a write's IOException (a full or vanished volume) and
     * drops the lines that follow until it has reopened the file, telling only its status
     * manager, so this listens there. Reopening succeeds on a full volume too, so only a line
     * that is then written clears it.
     */
    private volatile String fileFailure;

    /** Logback's view: between a failed write and its "Recovered", lines are dropped. */
    private volatile boolean fileStreamInError;

    /** Failed writes so far, to see whether one line's write failed. */
    private volatile long fileStreamErrors;

    private volatile StatusListener fileListener;

    public AuditSinks(EnsAuditProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    @PostConstruct
    void configure() {
        if (!(LoggerFactory.getILoggerFactory() instanceof LoggerContext context)) {
            log.warn("Audit stdout and file outputs need Logback; neither is available");
            return;
        }
        Logger logger = context.getLogger(LOGGER);
        logger.setAdditive(false);
        logger.setLevel(ch.qos.logback.classic.Level.INFO);
        detach(logger, STDOUT_APPENDER);
        detach(logger, FILE_APPENDER);
        if (fileListener != null) {
            context.getStatusManager().remove(fileListener);
            fileListener = null;
        }
        fileFailure = null;
        fileStreamInError = false;

        stdout.enabled = properties.isStdout();
        if (stdout.enabled) {
            ConsoleAppender<ILoggingEvent> console = new ConsoleAppender<>();
            console.setContext(context);
            console.setName(STDOUT_APPENDER);
            console.setEncoder(encoder(context));
            console.start();
            logger.addAppender(console);
        }

        String path = properties.getFile();
        file.enabled = path != null && !path.isBlank();
        if (file.enabled) {
            try {
                Path target = Path.of(path).toAbsolutePath();
                if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                }
                RollingFileAppender<ILoggingEvent> rolling = new RollingFileAppender<>();
                rolling.setContext(context);
                rolling.setName(FILE_APPENDER);
                rolling.setFile(target.toString());
                rolling.setAppend(true);

                SizeAndTimeBasedRollingPolicy<ILoggingEvent> policy = new SizeAndTimeBasedRollingPolicy<>();
                policy.setContext(context);
                policy.setParent(rolling);
                policy.setFileNamePattern(rotatedPattern(target.toString()));
                policy.setMaxFileSize(FileSize.valueOf("100MB"));
                policy.setMaxHistory(Math.max(1, properties.getFileKeep()));
                // keep counts days; this caps what they add up to, so a busy day of 100 MB
                // segments cannot fill the volume.
                policy.setTotalSizeCap(new FileSize(properties.getFileMaxTotal().toBytes()));
                policy.start();

                rolling.setRollingPolicy(policy);
                rolling.setEncoder(encoder(context));
                fileListener = failuresOf(target);
                context.getStatusManager().add(fileListener);
                rolling.start();
                logger.addAppender(rolling);
            } catch (Exception e) {
                file.failed("Could not open " + path + ": " + e.getMessage(), Instant.now(clock));
                log.error("Audit file output {} could not be opened; it is off until restart", path, e);
            }
        }
        log.info("Audit output stdout: {}", stdout.enabled ? "enabled (logger ens.audit)" : "disabled");
        log.info("Audit output file: {}", file.enabled
                ? "enabled, " + path + ", rotated daily or at 100 MB, keeping " + properties.getFileKeep()
                        + " days and at most " + properties.getFileMaxTotal()
                : "disabled");
    }

    @PreDestroy
    void stop() {
        if (LoggerFactory.getILoggerFactory() instanceof LoggerContext context) {
            Logger logger = context.getLogger(LOGGER);
            detach(logger, FILE_APPENDER);
            if (fileListener != null) {
                context.getStatusManager().remove(fileListener);
                fileListener = null;
            }
        }
    }

    /** Why the audit file is not being written, while it is not (a full volume); else null. */
    String fileFailure() {
        return fileFailure;
    }

    /**
     * Follows the file stream's own reports: an error when a write or a reopening fails, and
     * "Recovered ..." once a write succeeds again. Only the audit file's stream, by its path,
     * since the status manager is the whole logging system's.
     */
    private StatusListener failuresOf(Path target) {
        java.io.File expected = target.toFile();
        return new StatusListener() {
            @Override
            public void addStatusEvent(Status status) {
                if (!(status.getOrigin() instanceof ResilientFileOutputStream stream)
                        || !expected.equals(stream.getFile())) {
                    return;
                }
                if (status.getLevel() == Status.ERROR) {
                    Throwable cause = status.getThrowable();
                    fileFailure = "Could not write " + expected + (cause != null && cause.getMessage() != null
                            ? ": " + cause.getMessage() : "");
                    fileStreamInError = true;
                    fileStreamErrors++;
                } else if (status.getMessage() != null && status.getMessage().startsWith("Recovered")) {
                    fileStreamInError = false;
                }
            }

            @Override
            public boolean isResetResistant() {
                return true;
            }
        };
    }

    /**
     * Writes one transaction's committed lines, in seq order. Each transaction writes its own
     * after its commit, on its own thread, so the lines of two committing at once can come out
     * in either order: a reader of stdout or the file orders by {@code seq}, not by position.
     */
    void emit(List<String> lines, long lastSeq) {
        if (lines.isEmpty() || (!stdout.enabled && !file.enabled)) {
            return;
        }
        Instant now = Instant.now(clock);
        try {
            org.slf4j.Logger audit = LoggerFactory.getLogger(LOGGER);
            boolean watched = fileListener != null;
            int dropped = 0;
            boolean lastWritten = true;
            for (String line : lines) {
                // A line reaches the file only if the stream was not already dropping lines
                // and its own write did not fail.
                boolean clean = !fileStreamInError;
                long errors = fileStreamErrors;
                audit.info(line);
                lastWritten = !watched || (clean && fileStreamErrors == errors);
                if (!lastWritten) {
                    dropped++;
                }
            }
            if (lastWritten) {
                fileFailure = null;
            }
            if (stdout.enabled) {
                stdout.delivered(lastSeq, now);
            }
            if (file.enabled) {
                if (dropped == 0) {
                    file.delivered(lastSeq, now);
                } else {
                    String failure = fileFailure != null ? fileFailure : "Could not write " + properties.getFile();
                    // The lines are in the database, and the forwarders deliver from there.
                    file.failed(failure, now);
                    log.error("{}; {} audit line(s) were not written to it, the database holds them",
                            failure, dropped);
                }
            }
        } catch (RuntimeException e) {
            stdout.failed(e.toString(), now);
            file.failed(e.toString(), now);
            log.error("Could not write {} audit line(s) to stdout/file; the database holds them", lines.size(), e);
        }
    }

    List<OutputStatus> statuses() {
        return List.of(stdout, file);
    }

    private static PatternLayoutEncoder encoder(LoggerContext context) {
        PatternLayoutEncoder encoder = new PatternLayoutEncoder();
        encoder.setContext(context);
        encoder.setPattern("%msg%n");
        encoder.setCharset(java.nio.charset.StandardCharsets.UTF_8);
        encoder.start();
        return encoder;
    }

    /** {@code /var/log/ens/certalert/audit.jsonl} rotates to {@code audit.2026-10-16.0.jsonl}. */
    static String rotatedPattern(String file) {
        int slash = file.lastIndexOf('/');
        int dot = file.lastIndexOf('.');
        if (dot > slash + 1) {
            return file.substring(0, dot) + ".%d{yyyy-MM-dd}.%i" + file.substring(dot);
        }
        return file + ".%d{yyyy-MM-dd}.%i";
    }

    private static void detach(Logger logger, String name) {
        Appender<ILoggingEvent> existing = logger.getAppender(name);
        if (existing != null) {
            logger.detachAppender(existing);
            existing.stop();
        }
    }

    /** What the delivery panel shows for one output. */
    public static final class OutputStatus {
        private final String name;
        volatile boolean enabled;
        private volatile long lastSeq;
        private volatile Instant deliveredAt;
        private volatile String lastError;
        private volatile Instant lastErrorAt;

        OutputStatus(String name) {
            this.name = name;
        }

        void delivered(long seq, Instant at) {
            lastSeq = Math.max(lastSeq, seq);
            deliveredAt = at;
        }

        void failed(String error, Instant at) {
            lastError = error;
            lastErrorAt = at;
        }

        public String name() {
            return name;
        }

        public boolean enabled() {
            return enabled;
        }

        public long lastSeq() {
            return lastSeq;
        }

        public Instant deliveredAt() {
            return deliveredAt;
        }

        public String lastError() {
            return lastError;
        }

        public Instant lastErrorAt() {
            return lastErrorAt;
        }
    }
}
