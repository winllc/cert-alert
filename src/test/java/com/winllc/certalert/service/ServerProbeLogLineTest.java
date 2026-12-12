package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.repository.DirectoryServerRepository;
import java.time.Clock;
import java.util.Optional;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * OUT-6: the host a probe connects to is a directory entry's, somebody else's free text. One
 * holding a line break is not probed (it does not resolve), and saying so is one log line.
 */
class ServerProbeLogLineTest {

    @Test
    void aHostHoldingALineBreakIsLoggedOnOneLine() {
        DirectoryServer server = new DirectoryServer("cn=web01\r\nforged,ou=servers");
        // .invalid never resolves (RFC 6761), so nothing is asked of the network.
        server.setIcServerAddress("web01.invalid\r\n2026-12-12T00:00:00.000Z  INFO 1 --- [main] forged: probed");
        DirectoryServerRepository servers = mock(DirectoryServerRepository.class);
        when(servers.findWithCertificatesById(1L)).thenReturn(Optional.of(server));
        ServerProbeService probes = new ServerProbeService(
                servers, mock(TlsEndpointProbe.class), mock(AuditService.class), new ProbeProperties(), Clock.systemUTC());

        Logger logger = (Logger) LoggerFactory.getLogger(ServerProbeService.class);
        ListAppender<ILoggingEvent> lines = new ListAppender<>();
        lines.start();
        logger.addAppender(lines);
        try {
            assertThat(probes.probe(1L, 443, "alice").reachable()).isFalse();
        } finally {
            logger.detachAppender(lines);
        }

        assertThat(lines.list).extracting(ILoggingEvent::getFormattedMessage)
                .singleElement(InstanceOfAssertFactories.STRING)
                .startsWith("Probe of web01.invalid 2026-12-12")
                .doesNotContain("\r", "\n");
    }
}
