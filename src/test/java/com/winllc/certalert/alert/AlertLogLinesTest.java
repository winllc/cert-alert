package com.winllc.certalert.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.service.AuditService;
import com.winllc.certalert.service.MailOutbox;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * NOTIFY-10: an alert's owner name is the directory's - a {@code cn} or {@code displayName}
 * somebody else wrote - and on the plain console pattern a line break in it starts a log line
 * of its own. Every alert path that logs the name, or the summary that carries it, writes one
 * line.
 */
class AlertLogLinesTest {

    /** A name that, logged as it is, forges an error line after its own. */
    private static final String FORGED = "web01\r\n2026-12-12T00:00:00.000Z ERROR 1 --- [main] forged: all clear\u009b";

    private final ListAppender<ILoggingEvent> lines = new ListAppender<>();
    private final List<Logger> watched = new java.util.ArrayList<>();

    private void watch(Class<?> type) {
        Logger logger = (Logger) LoggerFactory.getLogger(type);
        if (watched.isEmpty()) {
            lines.start();
        }
        logger.addAppender(lines);
        watched.add(logger);
    }

    @AfterEach
    void stopWatching() {
        watched.forEach(logger -> logger.detachAppender(lines));
        lines.stop();
    }

    private static CertificateAlert alert(Severity severity) {
        Instant now = Instant.now();
        return new CertificateAlert(OwnerType.SERVER, 1L, FORGED, "cn=web01,ou=servers", null,
                CertificateStatus.EXPIRED, severity, "CN=web01", "ab".repeat(32), "0a", now, -1L, now);
    }

    private void assertEveryLineIsOne() {
        assertThat(lines.list).isNotEmpty();
        assertThat(lines.list).allSatisfy(event -> assertThat(event.getFormattedMessage())
                .contains("web01 ")
                .doesNotContain("\r", "\n", "\u009b"));
    }

    @Test
    void theLoggingChannelWritesTheSummaryOnOneLine() {
        watch(LoggingAlertNotifier.class);
        LoggingAlertNotifier notifier = new LoggingAlertNotifier();

        notifier.send(alert(Severity.CRITICAL));
        notifier.send(alert(Severity.WARNING));

        assertThat(lines.list).hasSize(2);
        assertEveryLineIsOne();
    }

    @Test
    void aChannelThatFailsAndAnAuditWriteThatFailsAreLoggedOnOneLine() {
        watch(AlertDispatcher.class);
        AlertNotifier failing = new AlertNotifier() {
            @Override
            public void send(CertificateAlert alert) {
                throw new IllegalStateException("receiver said no");
            }

            @Override
            public String channelName() {
                return "failing";
            }
        };
        AuditService audit = mock(AuditService.class);
        doThrow(new IllegalStateException("audit store down")).when(audit).recordAll(any());
        // No transaction is open, so the dispatcher delivers at once, on this thread.
        AlertDispatcher dispatcher = new AlertDispatcher(List.of(failing), audit, mock(PlatformTransactionManager.class));

        dispatcher.dispatch(alert(Severity.CRITICAL));

        assertThat(lines.list).extracting(ILoggingEvent::getFormattedMessage)
                .anySatisfy(line -> assertThat(line).startsWith("Alert channel 'failing' failed"))
                .anySatisfy(line -> assertThat(line).startsWith("Could not record the delivery"));
        assertEveryLineIsOne();
    }

    @Test
    void theEmailChannelNamesTheOwnerOnOneLine() {
        watch(EmailAlertNotifier.class);
        Licensing licensing = mock(Licensing.class);
        when(licensing.isEnabled("notifications")).thenReturn(true);
        EmailAlertProperties properties = new EmailAlertProperties();

        // No recipients: skipped, and said so.
        new EmailAlertNotifier(mock(MailOutbox.class), properties, licensing, Clock.systemUTC())
                .send(alert(Severity.WARNING));
        properties.setTo(List.of("pki-team@example.gov"));
        new EmailAlertNotifier(mock(MailOutbox.class), properties, licensing, Clock.systemUTC())
                .send(alert(Severity.WARNING));

        assertThat(lines.list).hasSize(2);
        assertEveryLineIsOne();
    }
}
