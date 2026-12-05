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

/** Notification retention, for the recipients who can never read theirs. */
@SpringBootTest
@ActiveProfiles("test")
class NotificationRetentionTest {

    @Autowired
    private NotificationService service;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private NotificationProperties properties;

    @BeforeEach
    void enable() {
        notifications.deleteAll();
        properties.getRetention().setEnabled(true);
    }

    @AfterEach
    void restore() {
        properties.getRetention().setEnabled(false);
        notifications.deleteAll();
    }

    /**
     * A distribution list has no directory entry to sign in as, so its notifications were
     * never read, and retention - which removed only read ones - never removed them.
     */
    @Test
    void anOldNotificationForAnAddressWithNobodyBehindItIsRemoved() {
        Instant old = Instant.now().minus(properties.getRetention().getAfter()).minus(Duration.ofDays(1));
        Notification list = notifications.save(notice(null, "pki-list@example.gov", old));
        Notification recent = notifications.save(notice(null, "pki-list@example.gov", Instant.now()));
        Notification person = notifications.save(notice(42L, "alice@example.gov", old));

        service.trim();

        assertThat(notifications.findById(list.getId())).isEmpty();
        assertThat(notifications.findById(recent.getId())).as("not old enough").isPresent();
        assertThat(notifications.findById(person.getId())).as("unread by somebody who can read it").isPresent();
    }

    private static Notification notice(Long userId, String address, Instant at) {
        return new Notification(userId, address, NotificationKind.CERTIFICATE_STATUS,
                new AuditEvent.SubjectRef(OwnerType.SERVER, 7L, "cn=web01,ou=servers", "web01"),
                "f".repeat(64), Severity.WARNING, "Expiring", at);
    }
}
