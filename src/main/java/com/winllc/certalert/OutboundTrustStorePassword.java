package com.winllc.certalert;

import java.util.Map;
import java.util.Properties;

/**
 * The password of the trust store for outbound TLS (a private CA's {@code ldaps://} directory,
 * SMTP server or Splunk), taken from {@value #VARIABLE} rather than from the command line.
 *
 * <p>The JDK reads {@code javax.net.ssl.trustStorePassword} as a system property, and a
 * property given as {@code -D} on the command line can be read by anyone who can list the
 * container's processes ({@code /proc/1/cmdline}, {@code ps}, {@code jcmd VM.command_line}).
 * So the trust store and its type still go in {@code JAVA_OPTS}, and its password in this
 * variable, set as the property here before anything has made a TLS connection - the JDK
 * reads it once, when the first one is made.
 *
 * <p>A password already given as {@code -D} is left as it is, so a deployment that has one
 * there keeps working until it is moved.
 */
final class OutboundTrustStorePassword {

    static final String VARIABLE = "CERT_ALERT_CA_TRUSTSTORE_PASSWORD";

    static final String PROPERTY = "javax.net.ssl.trustStorePassword";

    private OutboundTrustStorePassword() {}

    static void apply() {
        apply(System.getenv(), System.getProperties());
    }

    /** Sets the property from the variable, where the variable has a value and the property none. */
    static void apply(Map<String, String> environment, Properties properties) {
        String password = environment.get(VARIABLE);
        if (password == null || password.isEmpty() || properties.getProperty(PROPERTY) != null) {
            return;
        }
        properties.setProperty(PROPERTY, password);
    }
}
