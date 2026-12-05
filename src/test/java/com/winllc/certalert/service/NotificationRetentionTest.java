package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.Notification;
import com.winllc.certalert.domain.NotificationKind;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.repository.NotificationRepository;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * Retention of notifications: read ones go once they are old enough, and so do those to an
 * address alone, which nobody can ever read - but not before the repeat window, and not the
 * round-ups, which the round-up replaces itself.
 */
@SpringBootTest
@ActiveProfiles("test")
class NotificationRetentionTest {

    private static final AuditEvent.SubjectRef SUBJECT = new AuditEvent.SubjectRef(OwnerType.SERVER, 1L, "cn=web,ou=servers", "web");

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private NotificationProperties properties;

    private Duration repeatBefore;

    @BeforeEach
    void retainThirtyDays() {
        notifications.deleteAll();
        repeatBefore = properties.getRepeatAfter();
        properties.getRetention().setEnabled(true);
        properties.getRetention().setAfter(Duration.ofDays(30));
    }

    @AfterEach
    void restore() {
        properties.getRetention().setEnabled(false);
        properties.getRetention().setAfter(Duration.ofDays(90));
        properties.setRepeatAfter(repeatBefore);
        notifications.deleteAll();
    }

    private Notification save(Long userId, String address, NotificationKind kind, int daysAgo, boolean read) {
        Instant at = Instant.now().minus(Duration.ofDays(daysAgo));
        Notification notification = new Notification(userId, address, kind, SUBJECT, "ab", Severity.WARNING, "m", at);
        if (read) {
            notification.markRead(at);
        }
        return notifications.save(notification);
    }

    @Test
    void addressOnlyNotificationsGoOnceTheyAreOld() {
        save(null, "ops-list@example.gov", NotificationKind.CERTIFICATE_STATUS, 40, false);
        Notification recentList = save(null, "ops-list@example.gov", NotificationKind.CERTIFICATE_STATUS, 10, false);
        Notification oldRoundUp = save(null, "ops-list@example.gov", NotificationKind.EXPIRY_DIGEST, 40, false);
        Notification oldUnreadPerson = save(7L, "alice@example.gov", NotificationKind.CERTIFICATE_STATUS, 40, false);
        save(7L, "alice@example.gov", NotificationKind.CERTIFICATE_STATUS, 40, true);

        assertThat(notificationService.trim()).isEqualTo(2);

        assertThat(notifications.findAll()).extracting(Notification::getId)
                .containsExactlyInAnyOrder(recentList.getId(), oldRoundUp.getId(), oldUnreadPerson.getId());
    }

    @Test
    void notBeforeTheRepeatWindowHasPassed() {
        properties.setRepeatAfter(Duration.ofDays(60));
        save(null, "ops-list@example.gov", NotificationKind.CERTIFICATE_STATUS, 40, false);

        assertThat(notificationService.trim()).isZero();
        assertThat(notifications.count()).isEqualTo(1);
    }
}
