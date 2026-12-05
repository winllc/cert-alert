package com.winllc.certalert.scheduling;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.ldap.LdapProperties;
import org.junit.jupiter.api.Test;

/** What turning the sweeps off turns off as well, said rather than found out. */
class SchedulesOffNoticeTest {

    @Test
    void theRefreshAndEveryJobStillSwitchedOnAreNamed() {
        NotificationProperties notifications = new NotificationProperties();
        notifications.getDigest().setEnabled(true);
        RevocationProperties revocation = new RevocationProperties();
        revocation.setEnabled(true);

        assertThat(new SchedulesOffNotice(notifications, revocation, new LdapProperties()).offAsWell())
                .anySatisfy(job -> assertThat(job).contains("hourly expiry refresh"))
                .anySatisfy(job -> assertThat(job).contains("round-up"))
                .anySatisfy(job -> assertThat(job).contains("revocation"))
                .noneSatisfy(job -> assertThat(job).contains("prune"));
    }
}
