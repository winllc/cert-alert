package com.winllc.certalert.pqc;

import com.winllc.certalert.audit.JobAudit;
import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.license.Licensing;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Classifies the existing cache once the application has started: everything cached before
 * the post-quantum module existed, and everything classified under a policy that has since
 * changed. In pages, on a thread of its own so start-up does not wait for it, under the same
 * lock the hourly refresh's reclassification takes (one replica does it), and audited as a
 * run of {@code post-quantum classification}.
 */
@Component
public class PqcBackfill {

    /** The lock the walk holds, whoever started it. */
    public static final String LOCK = "pqc-classification";

    /** What the audit trail and the jobs list call it. */
    public static final String JOB = "post-quantum classification";

    private static final Logger log = LoggerFactory.getLogger(PqcBackfill.class);

    private final PqcClassificationService classification;
    private final PqcProperties properties;
    private final Licensing licensing;
    private final JobLocks locks;
    private final JobAudit jobs;

    public PqcBackfill(
            PqcClassificationService classification,
            PqcProperties properties,
            Licensing licensing,
            JobLocks locks,
            JobAudit jobs) {
        this.classification = classification;
        this.properties = properties;
        this.licensing = licensing;
        this.locks = locks;
        this.jobs = jobs;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void started() {
        if (!properties.isBackfillOnStartup()) {
            return;
        }
        Thread.ofVirtual().name("pqc-backfill").start(this::run);
    }

    /** One walk, unless another is already running here or on another replica. */
    public void run() {
        try {
            if (!licensing.mayRun(JOB)) {
                return;
            }
            if (classification.staleCount() == 0) {
                return;
            }
            if (locks.runExclusively(LOCK, () -> jobs.run(JOB, classification::reclassifyStale)).isEmpty()) {
                log.info("Skipping the post-quantum backfill: it is already running");
            }
        } catch (RuntimeException e) {
            log.error("The post-quantum backfill failed; the next refresh tries again", e);
        }
    }
}
