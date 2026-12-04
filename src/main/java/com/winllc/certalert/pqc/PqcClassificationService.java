package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.PqcReadiness;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Puts the post-quantum classification on cached certificates.
 *
 * <p>Three ways in. A sweep classifies each certificate it touches, new or already cached, as
 * part of the same write ({@link #classify(CachedCertificate)}). The hourly refresh, and the
 * start-up backfill, walk the cache in pages for anything classified under another policy -
 * never classified, the framework changed, a date moved, or a milestone's date passed since -
 * and classify that ({@link #reclassifyStale()}). And an administrator's change of policy
 * starts the same walk at once.
 *
 * <p>Nothing here reads the directory: everything the classification needs is on the row.
 */
@Service
public class PqcClassificationService {

    private static final Logger log = LoggerFactory.getLogger(PqcClassificationService.class);

    private final PqcPolicyService policies;
    private final PqcClassificationPages pages;
    private final PqcProperties properties;
    private final com.winllc.certalert.cluster.JobLocks locks;
    private final Clock clock;

    public PqcClassificationService(
            PqcPolicyService policies,
            PqcClassificationPages pages,
            PqcProperties properties,
            com.winllc.certalert.cluster.JobLocks locks,
            Clock clock) {
        this.policies = policies;
        this.pages = pages;
        this.properties = properties;
        this.locks = locks;
        this.clock = clock;
    }

    /**
     * {@link #reclassifyStale()} under the walk's lock, so the refresh, the backfill and a
     * change of policy never walk the cache at the same time; empty where one already is.
     */
    public java.util.Optional<Run> reclassifyWhenFree() {
        return locks.runExclusively(PqcBackfill.LOCK, this::reclassifyStale);
    }

    /** What one walk did. */
    public record Run(long examined, long changed, String policy) {}

    /**
     * Classifies one certificate under the policy in force.
     *
     * @return whether its classification changed
     */
    public boolean classify(CachedCertificate certificate) {
        PqcPolicy policy = policies.current();
        return classify(certificate, policy, policies.today(), Instant.now(clock));
    }

    static boolean classify(CachedCertificate certificate, PqcPolicy policy, LocalDate today, Instant now) {
        PqcClassifier.Classification verdict = PqcClassifier.classify(facts(certificate), policy, today);
        return certificate.classifyPostQuantum(
                verdict.readiness(),
                verdict.keyLabel(),
                verdict.signatureLabel(),
                verdict.reason(),
                verdict.migrateBy(),
                verdict.milestone(),
                policy.key(today),
                now);
    }

    /** What the classifier is told about a cached certificate. */
    public static PqcClassifier.Facts facts(CachedCertificate certificate) {
        return new PqcClassifier.Facts(
                certificate.getKeyAlgorithmOid(),
                certificate.getKeyAlgorithm(),
                certificate.getKeySize(),
                certificate.getSignatureAlgorithmOid(),
                certificate.getSignatureAlgorithm(),
                certificate.getUse(),
                certificate.getNotAfter());
    }

    /**
     * Classifies everything whose classification was made under another policy than today's,
     * a page per transaction, then records today's counts for the trend.
     */
    public Run reclassifyStale() {
        PqcPolicy policy = policies.current();
        LocalDate today = policies.today();
        String key = policy.key(today);
        long examined = 0;
        long changed = 0;
        long cursor = 0;
        int size = Math.max(1, properties.getPageSize());
        while (true) {
            PqcClassificationPages.Page page = pages.classifyPage(policy, today, key, cursor, size, Instant.now(clock));
            if (page.examined() == 0) {
                break;
            }
            examined += page.examined();
            changed += page.changed();
            cursor = page.lastId();
        }
        pages.recordSnapshot(policy.framework().id(), today);
        if (examined > 0) {
            log.info("Post-quantum classification under {}: {} examined, {} changed", key, examined, changed);
        }
        return new Run(examined, changed, key);
    }

    /** How many certificates have not been classified under the policy in force. */
    public long staleCount() {
        return pages.countStale(policies.current().key(policies.today()));
    }

    /** Whether readiness counts are worth showing yet: everything has a class. */
    public static boolean classified(PqcReadiness readiness) {
        return readiness != null;
    }
}
