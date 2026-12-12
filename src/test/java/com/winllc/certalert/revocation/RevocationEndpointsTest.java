package com.winllc.certalert.revocation;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.support.TestCa;
import com.winllc.certalert.support.TestCertificates;
import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * Reading out of a certificate where to ask whether it has been revoked.
 *
 * <p>Both answers are in extensions the JDK does not hand over parsed, so they are read
 * from the encoding. Against certificates a CA really issued, because the thing that would
 * break this is an encoding that is correct and shaped differently from what was expected.
 */
class RevocationEndpointsTest {

    private static final Instant NOW = Instant.now();

    private final TestCa ca = new TestCa("Example Test CA");

    @Test
    void theDistributionPointAndTheResponderAreBothRead() {
        TestCa.Issued issued = ca.issue(
                "web01.example.gov",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                "http://crl.example.gov/ca.crl",
                "http://ocsp.example.gov");

        RevocationEndpoints endpoints = RevocationEndpoints.of(issued.certificate());

        assertThat(endpoints.crlUrls()).containsExactly("http://crl.example.gov/ca.crl");
        assertThat(endpoints.ocspUrl()).isEqualTo("http://ocsp.example.gov");
    }

    /**
     * The access method is what separates a responder from a place to fetch the CA's own
     * certificate, and both are URIs in the same extension. Taking the first URI would
     * quietly point every OCSP request at a file.
     */
    @Test
    void theCaIssuersUrlIsNotMistakenForAResponder() {
        TestCa.Issued issued = ca.issue(
                "web02.example.gov",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                null,
                "http://ocsp.example.gov/responder");

        RevocationEndpoints endpoints = RevocationEndpoints.of(issued.certificate());

        // The fixture puts a caIssuers entry first, as a real certificate does.
        assertThat(endpoints.ocspUrl()).isEqualTo("http://ocsp.example.gov/responder");
        assertThat(endpoints.crlUrls()).isEmpty();
    }

    @Test
    void aDistributionPointInsideADirectoryIsAUrlLikeAnyOther() {
        // Which is how a PKI with no route to the internet publishes its lists, and the
        // reason the stored form is space-separated: this one contains commas.
        TestCa.Issued issued = ca.issue(
                "web03.example.gov",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                "ldap://pki.example.gov/cn=CRL1,ou=pki,o=gov?certificateRevocationList;binary",
                null);

        assertThat(RevocationEndpoints.of(issued.certificate()).crlUrls())
                .containsExactly("ldap://pki.example.gov/cn=CRL1,ou=pki,o=gov?certificateRevocationList;binary");
    }

    @Test
    void aCertificateThatNamesNowhereSaysSoRatherThanFailing() {
        // Self-signed, no extensions of this kind at all - which is most of the fixtures
        // here, and every certificate in a directory that predates a PKI worth the name.
        RevocationEndpoints endpoints = RevocationEndpoints.of(
                TestCertificates.certificate("plain", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(1))));

        assertThat(endpoints.isEmpty()).isTrue();
        assertThat(endpoints.crlUrls()).isEmpty();
        assertThat(endpoints.ocspUrl()).isNull();
    }

    @Test
    void theIssuerIsIdentifiedByKeyRatherThanByName() {
        TestCa.Issued issued = ca.issue(
                "web04.example.gov",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                "http://crl.example.gov/ca.crl",
                null);

        // What the leaf points at and what the CA carries are the same value, which is what
        // lets an issuer be found among several of the same name.
        assertThat(RevocationEndpoints.authorityKeyId(issued.certificate()))
                .isNotNull()
                .isEqualTo(RevocationEndpoints.subjectKeyId(ca.certificate()));
    }

    /**
     * Fifty distribution points was fifty requests to addresses of the certificate's choosing,
     * every run (OUT-5). Five are kept, the first five, in order.
     */
    @Test
    void noMoreThanFiveDistributionPointsAreRead() {
        java.io.ByteArrayOutputStream uris = new java.io.ByteArrayOutputStream();
        for (int i = 1; i <= 8; i++) {
            uris.writeBytes(tlv(0x86, ("http://crl.example.gov/" + i + ".crl")
                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        }
        // CRLDistributionPoints { DistributionPoint { [0] fullName [0] GeneralNames } }
        byte[] extension = tlv(0x30, tlv(0x30, tlv(0xA0, tlv(0xA0, uris.toByteArray()))));
        var certificate = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("many-cdp", "2.5.29.31", extension));

        assertThat(RevocationEndpoints.of(certificate).crlUrls())
                .hasSize(RevocationEndpoints.MAX_CRL_URLS)
                .containsExactly(
                        "http://crl.example.gov/1.crl",
                        "http://crl.example.gov/2.crl",
                        "http://crl.example.gov/3.crl",
                        "http://crl.example.gov/4.crl",
                        "http://crl.example.gov/5.crl");
    }

    /**
     * OUT-6: a URI holding a line break, a tab, a space or any other control character is no
     * address, and in a certificate it is a way to write log lines of one's own into every
     * message that names the URL - or, past a space, a second URL, since the cache keeps the
     * list space-separated. It is not read; the good one beside it is.
     */
    @Test
    void aUriHoldingAControlCharacterOrASpaceIsNotRead() {
        java.io.ByteArrayOutputStream uris = new java.io.ByteArrayOutputStream();
        for (String uri : java.util.List.of(
                "http://crl.example.gov/a.crl\r\n2026-12-12T00:00:00.000Z  WARN 1 --- [main] forged: line",
                "http://crl.example.gov/b.crl\t2026-12-12 forged",
                "http://crl.example.gov/c.crl http://169.254.169.254/",
                "http://crl.example.gov/d\u0000.crl",
                "http://crl.example.gov/e\u007f.crl",
                "http://crl.example.gov/good.crl")) {
            uris.writeBytes(tlv(0x86, uri.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)));
        }
        uris.writeBytes(tlv(0x86, new byte[] {'h', 't', 't', 'p', ':', '/', '/', 'x', (byte) 0x9b, '/'}));
        byte[] extension = tlv(0x30, tlv(0x30, tlv(0xA0, tlv(0xA0, uris.toByteArray()))));
        var certificate = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("forged-cdp", "2.5.29.31", extension));

        assertThat(RevocationEndpoints.of(certificate).crlUrls()).containsExactly("http://crl.example.gov/good.crl");

        TestCa.Issued responder = ca.issue(
                "web05.example.gov",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                null,
                "http://ocsp.example.gov/\r\n2026-12-12T00:00:00.000Z  WARN 1 --- [main] forged: line");
        assertThat(RevocationEndpoints.of(responder.certificate()).ocspUrl()).isNull();
    }

    /** A length near 2^31: the sum with the offset overflowed int and passed the bounds check (OUT-1). */
    private static final byte[] HUGE_LENGTH = {0x30, (byte) 0x84, 0x7F, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};

    @Test
    void aDistributionPointWithAnImpossibleLengthReadsAsNoEndpoints() {
        var certificate = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("huge-cdp", "2.5.29.31", HUGE_LENGTH));

        RevocationEndpoints endpoints = RevocationEndpoints.of(certificate);

        assertThat(endpoints.isEmpty()).isTrue();
    }

    @Test
    void anAuthorityKeyIdWithAnImpossibleLengthReadsAsNone() {
        var certificate = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("huge-aki", "2.5.29.35", HUGE_LENGTH));

        assertThat(RevocationEndpoints.authorityKeyId(certificate)).isNull();
    }

    @Test
    void fourLengthOctetsAreRefusedEvenWhenTheyFit() {
        // 30 84 00 00 00 00: a four-octet length of zero. Nothing in a certificate needs
        // four; refusing them is what keeps a length near 2^31 from being read at all.
        assertThat(Der.parse(new byte[] {0x30, (byte) 0x84, 0, 0, 0, 0})).isEmpty();
    }

    /** About 100 KB of nested SEQUENCEs, which overflowed the stack one frame per level. */
    @Test
    void deeplyNestedStructureIsNotWalkedToTheBottom() {
        byte[] uri = "http://crl.example.gov/deep.crl".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] nested = tlv(0x86, uri);
        for (int i = 0; i < 20_000; i++) {
            nested = tlv(0x30, nested);
        }
        var certificate = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("deep-cdp", "2.5.29.31", nested));

        RevocationEndpoints endpoints = RevocationEndpoints.of(certificate);

        // The URI sits far below the depth that is walked, so it is not found - and the walk
        // returns rather than throwing StackOverflowError.
        assertThat(endpoints.crlUrls()).isEmpty();
    }

    @Test
    void aUriAtTheDepthLimitIsStillFound() {
        byte[] uri = "http://crl.example.gov/limit.crl".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] nested = tlv(0x86, uri);
        // The outermost SEQUENCE is at depth 0, so MAX_DEPTH wrappers put the URI at the
        // deepest level that is read; a real CRLDistributionPoints puts it at depth 4.
        for (int i = 0; i < Der.MAX_DEPTH; i++) {
            nested = tlv(0x30, nested);
        }
        var atLimit = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("limit-cdp", "2.5.29.31", nested));
        var belowLimit = TestCertificates.certificateOf(
                TestCertificates.withRawExtension("below-limit-cdp", "2.5.29.31", tlv(0x30, nested)));

        assertThat(RevocationEndpoints.of(atLimit).crlUrls()).containsExactly("http://crl.example.gov/limit.crl");
        assertThat(RevocationEndpoints.of(belowLimit).crlUrls()).isEmpty();
    }

    private static byte[] tlv(int tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(value.length + 6);
        out.write(tag);
        int length = value.length;
        if (length < 0x80) {
            out.write(length);
        } else if (length < 0x100) {
            out.write(0x81);
            out.write(length);
        } else if (length < 0x10000) {
            out.write(0x82);
            out.write(length >> 8);
            out.write(length);
        } else {
            out.write(0x83);
            out.write(length >> 16);
            out.write(length >> 8);
            out.write(length);
        }
        out.writeBytes(value);
        return out.toByteArray();
    }
}
