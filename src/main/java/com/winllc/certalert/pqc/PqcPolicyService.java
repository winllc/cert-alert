package com.winllc.certalert.pqc;

import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.audit.AuditRecord;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Which post-quantum framework the deployment is judged by, and who decided.
 *
 * <p>It starts at {@code cert-alert.pqc.framework} and is settled from the Post-quantum page
 * after that, by an administrator - who may also move a milestone's date, where the
 * organisation has committed to an earlier one than the guidance sets. Every change is
 * audited as {@code settings.changed}, and every certificate is classified again under the
 * new policy (by the caller, as a background run).
 *
 * <p>Read once a minute at most: a sweep asks for it once per entry, and a policy changed on
 * another replica reaches this one within that minute.
 */
@Service
public class PqcPolicyService {

    private static final Logger log = LoggerFactory.getLogger(PqcPolicyService.class);

    /** How long a read policy is reused before the row is read again. */
    private static final Duration FRESH_FOR = Duration.ofSeconds(60);

    /** Overridden dates are kept within this range, which no guidance goes outside. */
    private static final LocalDate EARLIEST = LocalDate.of(2020, 1, 1);

    private static final LocalDate LATEST = LocalDate.of(2060, 12, 31);

    private final PqcStandards standards;
    private final PqcPolicySettingRepository settings;
    private final PqcProperties properties;
    private final AuditLog auditLog;
    private final Clock clock;

    private volatile Cached cached;

    private record Cached(PqcPolicy policy, Instant readAt) {}

    public PqcPolicyService(
            PqcStandards standards,
            PqcPolicySettingRepository settings,
            PqcProperties properties,
            AuditLog auditLog,
            Clock clock) {
        this.standards = standards;
        this.settings = settings;
        this.properties = properties;
        this.auditLog = auditLog;
        this.clock = clock;
    }

    public PqcStandards standards() {
        return standards;
    }

    /** The policy in force. */
    public PqcPolicy current() {
        Cached held = cached;
        Instant now = Instant.now(clock);
        if (held != null && held.readAt().plus(FRESH_FOR).isAfter(now) && !held.readAt().isAfter(now)) {
            return held.policy();
        }
        PqcPolicy policy = read();
        cached = new Cached(policy, now);
        return policy;
    }

    /** Today, in UTC, which is what the milestones' dates are read in. */
    public LocalDate today() {
        return LocalDate.ofInstant(Instant.now(clock), ZoneOffset.UTC);
    }

    private PqcPolicy read() {
        PqcStandards.Framework configured = standards.framework(properties.getFramework()).orElseThrow();
        return settings.findById(PqcPolicySetting.SINGLETON_ID)
                .map(setting -> standards.framework(setting.getFramework())
                        .map(framework -> PqcPolicy.of(standards, framework, setting.getOverrides(), false,
                                setting.getUpdatedAt(), setting.getUpdatedBy()))
                        .orElseGet(() -> {
                            // Chosen under a standards file that has since dropped it.
                            log.warn("The post-quantum framework '{}' chosen here is not in the standards file; using {}",
                                    setting.getFramework(), configured.id());
                            return PqcPolicy.of(standards, configured, Map.of(), true, null, null);
                        }))
                .orElseGet(() -> PqcPolicy.of(standards, configured, Map.of(), true, null, null));
    }

    /**
     * Chooses the framework, and the dates moved in it.
     *
     * @param overrides milestone id to date; a date equal to the published one is not an override
     * @throws IllegalArgumentException for a framework or milestone the standards file does not
     *     define, or a date outside any plausible range
     */
    @Transactional
    public PqcPolicy update(String frameworkId, Map<String, LocalDate> overrides, String actor) {
        PqcStandards.Framework framework = standards.framework(frameworkId)
                .orElseThrow(() -> new IllegalArgumentException("'%s' is not a framework this knows".formatted(frameworkId)));
        Map<String, LocalDate> moved = new LinkedHashMap<>();
        if (overrides != null) {
            overrides.forEach((milestoneId, date) -> {
                PqcStandards.Milestone milestone = framework.milestone(milestoneId)
                        .orElseThrow(() -> new IllegalArgumentException(
                                "'%s' is not a milestone of %s".formatted(milestoneId, framework.name())));
                if (date == null || date.equals(milestone.date())) {
                    return;
                }
                if (date.isBefore(EARLIEST) || date.isAfter(LATEST)) {
                    throw new IllegalArgumentException("A milestone's date must be between %s and %s".formatted(EARLIEST, LATEST));
                }
                moved.put(milestoneId, date);
            });
        }
        PqcPolicy previous = current();
        Instant now = Instant.now(clock);
        settings.findById(PqcPolicySetting.SINGLETON_ID).ifPresentOrElse(
                setting -> setting.update(framework.id(), moved, actor, now),
                () -> settings.save(new PqcPolicySetting(framework.id(), moved, actor, now)));

        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "settings.changed")
                .target("settings", "pqc", "Post-quantum policy")
                .detail("keys", "framework,overrides")
                .change("framework", previous.framework().id(), framework.id())
                .change("overrides", describe(previous.overrides()), describe(moved)));
        log.info("Post-quantum policy is now {} {}, set by {}", framework.id(), moved, actor);
        cached = null;
        return current();
    }

    /** Back to the configured framework and its published dates. */
    @Transactional
    public PqcPolicy reset(String actor) {
        PqcPolicy previous = current();
        settings.findById(PqcPolicySetting.SINGLETON_ID).ifPresent(settings::delete);
        cached = null;
        PqcPolicy now = current();
        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "settings.changed")
                .target("settings", "pqc", "Post-quantum policy")
                .detail("keys", "framework,overrides")
                .detail("reset", true)
                .change("framework", previous.framework().id(), now.framework().id())
                .change("overrides", describe(previous.overrides()), ""));
        log.info("Post-quantum policy reset to {} by {}", now.framework().id(), actor);
        return now;
    }

    /** Forgets the policy read, so the next question reads the row. */
    public void forget() {
        cached = null;
    }

    private static String describe(Map<String, LocalDate> overrides) {
        return overrides.isEmpty() ? "" : overrides.toString();
    }
}
