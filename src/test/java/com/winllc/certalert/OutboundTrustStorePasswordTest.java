package com.winllc.certalert;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/** The outbound trust store's password comes from the environment, not the command line. */
class OutboundTrustStorePasswordTest {

    @Test
    void thePasswordIsTakenFromTheEnvironmentAsGiven() {
        Properties properties = new Properties();

        OutboundTrustStorePassword.apply(
                Map.of(OutboundTrustStorePassword.VARIABLE, "with spaces * and ? 'quotes'"), properties);

        assertThat(properties.getProperty(OutboundTrustStorePassword.PROPERTY))
                .isEqualTo("with spaces * and ? 'quotes'");
    }

    @Test
    void aPasswordAlreadyOnTheCommandLineIsLeftAsItIs() {
        Properties properties = new Properties();
        properties.setProperty(OutboundTrustStorePassword.PROPERTY, "from -D");

        OutboundTrustStorePassword.apply(Map.of(OutboundTrustStorePassword.VARIABLE, "from the environment"), properties);

        assertThat(properties.getProperty(OutboundTrustStorePassword.PROPERTY)).isEqualTo("from -D");
    }

    @Test
    void noVariableOrAnEmptyOneSetsNothing() {
        Properties properties = new Properties();

        OutboundTrustStorePassword.apply(Map.of(), properties);
        OutboundTrustStorePassword.apply(Map.of(OutboundTrustStorePassword.VARIABLE, ""), properties);

        assertThat(properties.getProperty(OutboundTrustStorePassword.PROPERTY)).isNull();
    }
}
