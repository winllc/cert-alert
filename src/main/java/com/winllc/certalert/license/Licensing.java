package com.winllc.certalert.license;

import com.enssolutions.license.LicenseCheck;
import com.enssolutions.license.LicenseManager;
import com.enssolutions.license.LicenseState;
import com.winllc.certalert.audit.LicenseAudit;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * What the application asks about its license: the one place jobs, services and templates
 * go to, so none of them handles a {@link LicenseManager} directly. Templates reach it as
 * {@code @licensing}.
 *
 * <ul>
 *   <li>{@link #isEnabled} - may this feature <em>do</em> something now: full mode and
 *       listed. Jobs, syncs, outgoing email and the buttons that start them ask this.
 *   <li>{@link #shows} - may what this feature has gathered be <em>shown</em>: listed, and
 *       the application is not unlicensed. In read-only mode data stays visible, so menus,
 *       cards and pages ask this.
 *   <li>{@link #mayRun} - {@code isEnabled} for a scheduled job, which says once in the log
 *       why it is standing down.
 *   <li>{@link #mayAdd} - the size limit, for the directory sync.
 * </ul>
 *
 * <p>{@link LicenseManager#current()} is cheap (it re-reads the file only when it changes),
 * so everything here asks it afresh: a license uploaded or renewed takes effect at once.
 * Every check is also shown to {@link LicenseAudit}, which records {@code license.mode-changed}
 * when the mode is not the one last recorded.
 *
 * <p>Only one thread at a time asks the manager, though. Its {@code current()} is synchronized
 * and, every few seconds, reads the license state from the database while it holds that lock.
 * When the connection pool is busy that read waits for a connection, and every request (the
 * {@link LicenseInterceptor} asks on each one) would queue behind it, including the requests
 * that would have got a connection. So a thread that finds another one already asking is
 * given the check that thread last made instead of waiting for it. A check is at most as old
 * as the slowest read in progress; one that changed is in force from the next check after it.
 */
@Component("licensing")
public class Licensing {

    private static final Logger log = LoggerFactory.getLogger(Licensing.class);

    private final LicenseManager licenses;
    private final ObjectProvider<LicenseAudit> audit;

    /** Jobs that have already said they are standing down. */
    private final Set<String> standingDown = ConcurrentHashMap.newKeySet();

    /** Held by the one thread asking the manager; see the class description. */
    private final ReentrantLock asking = new ReentrantLock();
    /** The check the manager last gave, for the threads that find it being asked. */
    private volatile LicenseCheck last;

    public Licensing(LicenseManager licenses, ObjectProvider<LicenseAudit> audit) {
        this.licenses = licenses;
        this.audit = audit;
    }

    public LicenseManager manager() {
        return licenses;
    }

    public LicenseCheck current() {
        return check();
    }

    /**
     * The license as the manager reads it, without showing it to the audit: for readers such as
     * the metrics, whose thread must not be the one that records a mode change.
     */
    public LicenseCheck reading() {
        LicenseCheck known = last;
        if (known == null) {
            // The first check of all: nothing to answer with but the manager's.
            asking.lock();
            try {
                return ask();
            } finally {
                asking.unlock();
            }
        }
        if (asking.tryLock()) {
            try {
                return ask();
            } finally {
                asking.unlock();
            }
        }
        return known; // another thread is asking; do not queue behind it
    }

    /** Asks the manager, with {@link #asking} held, and keeps its answer for the others. */
    private LicenseCheck ask() {
        LicenseCheck check = licenses.current();
        last = check;
        return check;
    }

    /** The license as it stands, shown to the audit on the way past. */
    private LicenseCheck check() {
        LicenseCheck check = reading();
        LicenseAudit recorder = audit.getIfAvailable();
        if (recorder != null) {
            recorder.observe(check);
        }
        return check;
    }

    /** Full mode, and the license lists the feature. */
    public boolean isEnabled(String feature) {
        return check().isFeatureEnabled(feature);
    }

    /** Full or read-only mode, and the license lists the feature. */
    public boolean shows(String feature) {
        return shows(check(), feature);
    }

    static boolean shows(LicenseCheck check, String feature) {
        if (check.mode() == LicenseState.Mode.UNLICENSED || check.license().isEmpty()) {
            return false;
        }
        String id = feature.contains(".") ? feature : check.license().get().product() + "." + feature;
        return check.license().get().features().contains(id);
    }

    /** Full mode: the license is valid or in its grace period. */
    public boolean isFullyLicensed() {
        return check().isFullyLicensed();
    }

    /**
     * Whether a scheduled job may run: full mode, and its feature licensed. Says so once when
     * it may not, and again after it could and then could not, rather than once per firing.
     */
    public boolean mayRun(String feature, String job) {
        LicenseCheck check = check();
        if (check.isFeatureEnabled(feature)) {
            standingDown.remove(job);
            return true;
        }
        if (standingDown.add(job)) {
            String reason = check.isFullyLicensed()
                    ? LicensedFeature.labelOf(feature) + " is not included in the license"
                    : check.message();
            log.info("Skipping the scheduled {} job: {}", job, reason);
            skipped(job, feature, check, reason);
        }
        return false;
    }

    private void skipped(String job, String feature, LicenseCheck check, String reason) {
        LicenseAudit recorder = audit.getIfAvailable();
        if (recorder != null) {
            recorder.jobSkipped(job, feature, check, reason);
        }
    }

    /** Whether housekeeping with no feature of its own may run: full mode. */
    public boolean mayRun(String job) {
        LicenseCheck check = check();
        if (check.isFullyLicensed()) {
            standingDown.remove(job);
            return true;
        }
        if (standingDown.add(job)) {
            log.info("Skipping the scheduled {} job: {}", job, check.message());
            skipped(job, null, check, check.message());
        }
        return false;
    }

    /**
     * Whether one more directory user may be added to {@code currentCount}. A refusal is
     * recorded as {@code license.limit-exceeded} (collapsed, see {@link LicenseAudit}).
     */
    public boolean mayAdd(long currentCount) {
        LicenseCheck check = check();
        boolean may = check.mayAdd(currentCount);
        if (!may) {
            LicenseAudit recorder = audit.getIfAvailable();
            if (recorder != null) {
                recorder.limitExceeded(currentCount,
                        check.license().map(l -> l.limitQuantity()).orElse(null),
                        check.license().map(l -> l.limitUnit()).orElse(null));
            }
        }
        return may;
    }

    /** "1,234 of 2,500 directory users." and so on, for the license screen and the log. */
    public String usageMessage(long count) {
        return check().usageMessage(count);
    }

    public String installationId() {
        return licenses.installationId();
    }
}
