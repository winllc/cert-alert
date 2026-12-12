package com.winllc.certalert.service;

import com.winllc.certalert.config.NotificationProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationStartedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

/**
 * At startup: the allowed base DN list started from the configuration where it is empty, and
 * a warning in the log where it is empty still.
 *
 * <p>The warning is the point. An empty list sends no notifications at all, which after an
 * upgrade is the state every deployment starts in, and a deployment that has gone quiet says
 * nothing about it by itself.
 *
 * <p>Done once the application has started, before any runner runs. The demo's first sweep
 * and round-up is a runner (DemoDirectoryLoader), and the application only counts as ready
 * after every runner has run: seeded then, the list was still empty when the demo's first
 * round-up ran, which said so and told nobody anything. Each replica still does this as it
 * starts; two seeding an empty list at once are kept apart by the unique base DN, and the
 * one refused leaves the other's list standing (below).
 */
@Component
public class AllowedBaseDnStartup {

    private static final Logger log = LoggerFactory.getLogger(AllowedBaseDnStartup.class);

    private final AllowedBaseDnService allowed;
    private final NotificationProperties properties;

    public AllowedBaseDnStartup(AllowedBaseDnService allowed, NotificationProperties properties) {
        this.allowed = allowed;
        this.properties = properties;
    }

    @EventListener(ApplicationStartedEvent.class)
    public void atStartup() {
        try {
            allowed.seed(properties.getAllowedBaseDns());
        } catch (DataIntegrityViolationException e) {
            // Another replica starting at the same moment seeded it first; theirs stands.
            log.debug("The allowed base DN list was started by another replica: {}", e.getMessage());
        }
        if (allowed.isEmpty()) {
            log.warn("{} Until then nobody is told about any certificate, by email or on the page. "
                    + "(cert-alert.notifications.allowed-base-dns can start the list.)", AllowedBaseDnService.EMPTY_WARNING);
        }
    }
}
