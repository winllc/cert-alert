package com.winllc.certalert.audit;

import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.stereotype.Component;

/**
 * Whether the audit trail can be written, for the readiness probe ({@code auditLog}).
 *
 * <p>The trail itself is in the database, which has a health check of its own: a sign-in or a
 * change whose audit record cannot be written there fails. This is the JSONL file output
 * ({@code ENS_AUDIT_FILE}), when there is one, which is written after the commit and never
 * fails anything: a line it cannot take is only logged, and the file - a copy of the trail
 * outside the database - has a hole for as long as that lasts. So an instance whose audit file
 * has gone read-only - a full or unmounted volume - is not one to send people to. Full is seen
 * two ways: the last write to the file failed and none has succeeded since, or the volume has
 * under a megabyte left. The forwarding outputs (Splunk, syslog) are not here: they catch up
 * from the database once the far end is back, and an outage there is no reason to stop serving.
 */
@Component("auditLogHealthIndicator")
public class AuditHealthIndicator extends AbstractHealthIndicator {
    // Named so the contributor is "auditLog" (Boot drops the HealthIndicator suffix) without
    // taking the AuditLog service's bean name.

    /** Less free than this and the next line may not fit: a volume this full is a full one. */
    static final long FULL = 1024 * 1024;

    private final EnsAuditProperties properties;
    private final AuditSinks sinks;

    public AuditHealthIndicator(EnsAuditProperties properties, AuditSinks sinks) {
        super("The audit log could not be checked");
        this.properties = properties;
        this.sinks = sinks;
    }

    @Override
    protected void doHealthCheck(Health.Builder builder) {
        String file = properties.getFile();
        if (file == null || file.isBlank()) {
            builder.up().withDetail("file", "not configured");
            return;
        }
        Path path = Path.of(file).toAbsolutePath();
        Path directory = path.getParent();
        boolean writable = Files.exists(path)
                ? Files.isRegularFile(path) && Files.isWritable(path)
                : directory != null && Files.isDirectory(directory) && Files.isWritable(directory);
        AuditSinks.OutputStatus output = sinks.statuses().stream()
                .filter(status -> "file".equals(status.name()))
                .findFirst()
                .orElse(null);
        boolean enabled = output != null && output.enabled();
        builder.withDetail("file", path.toString());
        if (!writable || !enabled) {
            builder.down().withDetail("reason", !enabled
                    ? "the file output could not be opened" + (output != null && output.lastError() != null
                            ? ": " + output.lastError() : "")
                    : "not writable");
            return;
        }
        // Writable by its permissions is not written to: a full volume fails the write itself.
        String failure = sinks.fileFailure();
        if (failure != null) {
            builder.down().withDetail("reason", failure);
            return;
        }
        Long free = usableSpace(directory);
        if (free != null) {
            builder.withDetail("free", free);
            if (free < FULL) {
                builder.down().withDetail("reason", "the volume is full");
                return;
            }
        }
        builder.up();
    }

    private static Long usableSpace(Path directory) {
        try {
            return directory == null ? null : Files.getFileStore(directory).getUsableSpace();
        } catch (java.io.IOException | SecurityException e) {
            return null;
        }
    }
}
