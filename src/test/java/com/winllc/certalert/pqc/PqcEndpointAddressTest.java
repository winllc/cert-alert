package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.net.OutboundAddressPolicyTest;
import com.winllc.certalert.net.OutboundAddressPolicyTest.Kind;
import java.time.Clock;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * OUT-8: the post-quantum test refuses what the webhooks, revocation fetches and the endpoint
 * probe refuse - the same table as {@link OutboundAddressPolicyTest}, asked of its address
 * check with nothing in {@code refused-networks}, and with the private ranges in it.
 */
class PqcEndpointAddressTest {

    @ParameterizedTest(name = "{0}: {2}")
    @MethodSource("com.winllc.certalert.net.OutboundAddressPolicyTest#addresses")
    void theTestRefusesWhatEveryOtherCallerRefuses(String literal, Kind kind, String what) {
        assertThat(refuses(literal, List.of()))
                .as("with nothing in refused-networks, refusing %s (%s)", literal, what)
                .isEqualTo(kind == Kind.NEVER);
        assertThat(refuses(literal, OutboundAddressPolicyTest.PRIVATE_RANGES))
                .as("with the private ranges in refused-networks, refusing %s (%s)", literal, what)
                .isEqualTo(kind != Kind.PUBLIC);
    }

    private static boolean refuses(String literal, List<String> refusedNetworks) {
        PqcProperties properties = new PqcProperties();
        properties.getEndpointTest().setRefusedNetworks(refusedNetworks);
        // Only the address check is asked, which needs none of the rest.
        PqcEndpointTestService tests = new PqcEndpointTestService(null, null, null, null, null,
                new ProbeProperties(), properties, null, mock(PlatformTransactionManager.class), null,
                Clock.systemUTC(), null);
        try {
            tests.resolveAndCheck(literal);
            return false;
        } catch (PqcEndpointTestService.RefusedAddressException e) {
            return true;
        }
    }
}
