package com.winllc.certalert.security;

import static com.winllc.certalert.security.CertificateIdentityTest.certificate;
import static org.assertj.core.api.Assertions.assertThat;

import org.bouncycastle.asn1.x509.GeneralName;
import org.junit.jupiter.api.Test;

/**
 * The values a certificate the directory does not publish is matched on: the uid and the
 * addresses in its subject and alternative names, and never its common name.
 */
class X509IdentifiersTest {

    /**
     * The JDK spells out emailAddress only as a dotted OID with a hex value, so the subject
     * has to be rendered with its keyword for the address to be found at all.
     */
    @Test
    void anAddressInTheSubjectIsAnIdentifier() throws Exception {
        assertThat(X509Identifiers.of(certificate("EMAILADDRESS=Pat@Example.gov, CN=Pat Doe")))
                .containsExactly("pat@example.gov");
    }

    /** The directory's own mail attribute (0.9.2342.19200300.100.1.3), which some CAs use. */
    @Test
    void aMailAttributeInTheSubjectIsAnIdentifier() throws Exception {
        assertThat(X509Identifiers.of(certificate("0.9.2342.19200300.100.1.3=pat@example.gov, CN=Pat Doe")))
                .containsExactly("pat@example.gov");
    }

    @Test
    void theUidAndAlternativeNamesAreIdentifiersAndTheCommonNameIsNot() throws Exception {
        assertThat(X509Identifiers.of(certificate("UID=jdoe, EMAILADDRESS=jdoe@example.gov, CN=Jane Doe, O=Test",
                        new GeneralName(GeneralName.rfc822Name, "jane.doe@example.gov"))))
                .containsExactlyInAnyOrder("jdoe", "jdoe@example.gov", "jane.doe@example.gov");
    }
}
