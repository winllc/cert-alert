package com.winllc.certalert.scheduling;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.ldap.LdapProperties;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Says at startup what {@code cert-alert.ldap.sync.enabled=false} has switched off besides the
 * sweeps.
 *
 * <p>The flag takes the whole {@link DirectoryJobScheduler} with it: the hourly refresh, the
 * round-up, the revocation check, certificate cleanup and prune, as well as the two sweeps. That
 * is what it is for - every job driven through the API instead - but it reads like a switch for
 * the sweeps alone, and somebody who turns the sweeps off to rely on the changelog connector
 * otherwise finds out when the alerts stop: without the hourly refresh, cached statuses never
 * age. Their own settings still read enabled, so the log says so, once.
 */
@Component
@ConditionalOnProperty(prefix = "cert-alert.ldap.sync", name = "enabled", havingValue = "false")
public class SchedulesOffNotice {

    private static final Logger log = LoggerFactory.getLogger(SchedulesOffNotice.class);

    private final NotificationProperties notifications;
    private final RevocationProperties revocation;
    private final LdapProperties ldap;

    public SchedulesOffNotice(NotificationProperties notifications, RevocationProperties revocation, LdapProperties ldap) {
        this.notifications = notifications;
        this.revocation = revocation;
        this.ldap = ldap;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void tell() {
        List<String> off = offAsWell();
        log.warn("cert-alert.ldap.sync.enabled is false, so nothing is scheduled: the sweeps, and also {}. "
                + "They run only when started through the API.", String.join(", ", off));
    }

    /** What would otherwise run on a schedule, beside the sweeps. */
    List<String> offAsWell() {
        List<String> off = new ArrayList<>();
        off.add("the hourly expiry refresh (cached statuses do not age, so expiry alerts stop)");
        if (notifications.getDigest().isEnabled()) {
            off.add("the expiry round-up (cert-alert.notifications.digest.enabled is true)");
        }
        if (revocation.isEnabled()) {
            off.add("the revocation check (cert-alert.revocation.enabled is true)");
        }
        if (ldap.getCertificateCleanup().isEnabled()) {
            off.add("certificate cleanup (cert-alert.ldap.certificate-cleanup.enabled is true)");
        }
        if (ldap.getPrune().isEnabled()) {
            off.add("the prune (cert-alert.ldap.prune.enabled is true)");
        }
        return off;
    }
}
