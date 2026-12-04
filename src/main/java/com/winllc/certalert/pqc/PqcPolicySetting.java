package com.winllc.certalert.pqc;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * The post-quantum framework an administrator chose here, and any of its dates they moved.
 *
 * <p>One row with a fixed id, as {@code notification_setting} is: there is one policy for the
 * deployment. No row means nobody has chosen, and {@code cert-alert.pqc.framework} stands.
 */
@Entity
@Table(name = "pqc_policy_setting")
public class PqcPolicySetting {

    public static final long SINGLETON_ID = 1L;

    @Id
    private Long id = SINGLETON_ID;

    @Column(nullable = false, length = 64)
    private String framework;

    /** {@code milestone=date} pairs, comma separated; null for none. */
    @Column(length = 1000)
    private String overrides;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "updated_by", length = 320)
    private String updatedBy;

    protected PqcPolicySetting() {}

    public PqcPolicySetting(String framework, Map<String, LocalDate> overrides, String updatedBy, Instant updatedAt) {
        update(framework, overrides, updatedBy, updatedAt);
    }

    public final void update(String framework, Map<String, LocalDate> overrides, String updatedBy, Instant updatedAt) {
        this.id = SINGLETON_ID;
        this.framework = framework;
        this.overrides = overrides == null || overrides.isEmpty()
                ? null
                : overrides.entrySet().stream()
                        .map(entry -> entry.getKey() + "=" + entry.getValue())
                        .collect(Collectors.joining(","));
        this.updatedBy = updatedBy;
        this.updatedAt = updatedAt;
    }

    public String getFramework() {
        return framework;
    }

    /** The moved dates; a pair that does not read is dropped rather than failing a page. */
    public Map<String, LocalDate> getOverrides() {
        Map<String, LocalDate> dates = new LinkedHashMap<>();
        if (overrides == null || overrides.isBlank()) {
            return dates;
        }
        for (String pair : overrides.split(",")) {
            int equals = pair.indexOf('=');
            if (equals <= 0) {
                continue;
            }
            try {
                dates.put(pair.substring(0, equals).trim(), LocalDate.parse(pair.substring(equals + 1).trim()));
            } catch (java.time.format.DateTimeParseException e) {
                // Written by this class, so it does not happen; read leniently all the same.
            }
        }
        return dates;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public String getUpdatedBy() {
        return updatedBy;
    }
}
