package com.winllc.certalert.pqc;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The post-quantum policy in force: the chosen framework, with any dates an administrator has
 * moved.
 *
 * @param framework the framework with the overridden dates already applied
 * @param published the framework as the standards file gives it
 * @param overrides milestone id to the date an administrator set in place of the published one
 * @param fromConfiguration whether nobody has chosen here, so the configured default stands
 */
public record PqcPolicy(
        PqcStandards standards,
        PqcStandards.Framework framework,
        PqcStandards.Framework published,
        Map<String, LocalDate> overrides,
        boolean fromConfiguration,
        Instant updatedAt,
        String updatedBy) {

    static PqcPolicy of(
            PqcStandards standards,
            PqcStandards.Framework published,
            Map<String, LocalDate> overrides,
            boolean fromConfiguration,
            Instant updatedAt,
            String updatedBy) {
        Map<String, LocalDate> applied = new TreeMap<>();
        List<PqcStandards.Milestone> milestones = new ArrayList<>();
        for (PqcStandards.Milestone milestone : published.milestones()) {
            LocalDate moved = overrides.get(milestone.id());
            if (moved != null && !moved.equals(milestone.date())) {
                applied.put(milestone.id(), moved);
                milestones.add(milestone.withDate(moved));
            } else {
                milestones.add(milestone);
            }
        }
        milestones.sort(java.util.Comparator.comparing(PqcStandards.Milestone::date));
        PqcStandards.Framework effective = new PqcStandards.Framework(
                published.id(), published.name(), published.description(), published.source(), published.checked(),
                published.status(), published.note(), published.minimumClassicalStrength(), published.minimumClassical(),
                published.minimumClassicalNote(), published.approvedPq(), published.tls(), List.copyOf(milestones));
        return new PqcPolicy(standards, effective, published, Map.copyOf(applied), fromConfiguration, updatedAt, updatedBy);
    }

    /** Whether this milestone's date is an administrator's rather than the published one. */
    public boolean overridden(String milestoneId) {
        return overrides.containsKey(milestoneId);
    }

    /**
     * What a certificate's stored classification was decided under. It changes when the
     * framework, a date or the standards file changes - and when a milestone's date passes,
     * since that moves certificates from one class to another - so a stored classification
     * whose key differs from this one is out of date.
     */
    public String key(LocalDate today) {
        int passed = 0;
        for (PqcStandards.Milestone milestone : framework.milestones()) {
            if (milestone.date().isBefore(today)) {
                passed++;
            }
        }
        return framework.id() + "@" + fingerprint() + "/" + passed;
    }

    private String fingerprint() {
        StringBuilder text = new StringBuilder(standards.revision());
        // The classifier's own rules: a change to them reclassifies as a new standards file does.
        text.append("|rules=").append(PqcClassifier.RULES);
        for (PqcStandards.Milestone milestone : framework.milestones()) {
            text.append('|').append(milestone.id()).append('=').append(milestone.date()).append(milestone.action());
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 6);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
