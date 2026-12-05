package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.security.ConsentBanner;
import com.winllc.certalert.security.EnsSecurityProperties;
import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.server.ResponseStatusException;

/**
 * The consent banner's per-address limit is a setting (ENS_CONSENT_BANNER_PER_ADDRESS): behind
 * a proxy the application does not trust to name the client, every browser has the proxy's
 * address, and ten a minute turned people away at the start of the day.
 */
class ConsentControllerLimitTest {

    @Test
    void theLimitPerAddressIsTheSetting() {
        EnsSecurityProperties properties = new EnsSecurityProperties();
        properties.getConsentBanner().setEnabled(true);
        properties.getConsentBanner().setPerAddress(25);
        ConsentController consent = new ConsentController(
                new ConsentBanner(properties), mock(AuditLog.class), Clock.systemUTC(), properties);

        for (int i = 0; i < 25; i++) {
            assertThat(consent.acknowledge(from("10.0.0.1"))).isEqualTo("redirect:/");
        }
        assertThatThrownBy(() -> consent.acknowledge(from("10.0.0.1")))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("429");
        assertThat(consent.acknowledge(from("10.0.0.2"))).isEqualTo("redirect:/");
    }

    private static MockHttpServletRequest from(String address) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/consent");
        request.setRemoteAddr(address);
        return request;
    }
}
