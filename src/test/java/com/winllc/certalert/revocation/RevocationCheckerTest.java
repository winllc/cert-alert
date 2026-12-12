package com.winllc.certalert.revocation;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.config.RiskProperties;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.service.CertificateParser;
import com.winllc.certalert.support.TestCa;
import com.winllc.certalert.support.TestHttpServer;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * What the check does when the answer is not simply yes or no.
 *
 * <p>The interesting cases are all about not knowing: a distribution point that does not
 * answer, a list that cannot be shown to be the authority's own. None of them may come back
 * as {@link RevocationStatus#GOOD}, because the difference between "the authority does not
 * list this" and "nobody could be asked" is the whole value of the check.
 */
class RevocationCheckerTest {

    private static final Instant NOW = Instant.now();
    private static final String CRL_PATH = "/ca.crl";

    private final CertificateParser parser = new CertificateParser(new RiskProperties());
    private final TestCa ca = new TestCa("Example Verification CA");

    private TestHttpServer publisher;
    private RevocationProperties properties;

    @BeforeEach
    void publish() {
        publisher = new TestHttpServer();
        properties = new RevocationProperties();
    }

    @AfterEach
    void stop() {
        publisher.close();
    }

    @Test
    void aListFromAnUnknownIssuerIsUsedAndSaidToBeUnverified() {
        // No issuer certificates configured, which is the out-of-the-box state: the list
        // is worth more than no answer, and the result says what it could not establish.
        CachedCertificate certificate = issueAndRevoke();

        RevocationChecker.Outcome outcome = checker(null).check(certificate, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.REVOKED);
        assertThat(outcome.detail()).contains("signature not verified");
    }

    @Test
    void andIsRefusedWhereThatIsNotGoodEnough() {
        CachedCertificate certificate = issueAndRevoke();
        properties.setAllowUnverifiedCrl(false);

        RevocationChecker.Outcome outcome = checker(null).check(certificate, NOW);

        // Not GOOD, and not REVOKED either: an unverifiable list answers nothing.
        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail()).contains("could not be verified");
    }

    @Test
    void aListFromTheKnownIssuerIsVerified() throws IOException {
        CachedCertificate certificate = issueAndRevoke();

        RevocationChecker.Outcome outcome = checker(issuerDirectory()).check(certificate, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.REVOKED);
        assertThat(outcome.detail()).doesNotContain("not verified");
        assertThat(outcome.reason()).isEqualTo("KEY_COMPROMISE");
    }

    @Test
    void aDistributionPointThatDoesNotAnswerLeavesTheQuestionOpen() {
        CachedCertificate certificate = parse(ca.issue(
                        "gone", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(364)),
                        publisher.url(CRL_PATH), null)
                .der());
        // Nothing published at that path: a 404, which is what a distribution point that
        // has moved looks like.

        RevocationChecker.Outcome outcome = checker(null).check(certificate, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail()).contains("No distribution point answered");
    }

    @Test
    void theSecondDistributionPointIsTriedWhenTheFirstFails() {
        // A certificate naming two, the first of them dead. Issuers publish several for
        // exactly this reason, so trying only the first would throw the answer away.
        TestCa.Issued issued = ca.issue(
                "two-points",
                NOW.minus(Duration.ofDays(1)),
                NOW.plus(Duration.ofDays(364)),
                publisher.url("/missing.crl"),
                null);
        CachedCertificate certificate = parse(issued.der());
        certificate.describeRevocationEndpoints(
                java.util.List.of(publisher.url("/missing.crl"), publisher.url(CRL_PATH)),
                null,
                certificate.getAuthorityKeyId());
        publisher.put(CRL_PATH, ca.emptyCrl());

        RevocationChecker.Outcome outcome = checker(null).check(certificate, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.GOOD);
        assertThat(outcome.detail()).contains(CRL_PATH);
    }

    /**
     * A list past its next update has been superseded, perhaps to announce this very
     * revocation, so not being on it says nothing. Being on it still does.
     */
    @Test
    void aListPastItsNextUpdateDoesNotSayGood() {
        TestCa.Issued listed = ca.issue("listed", NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(300)),
                publisher.url(CRL_PATH), null);
        TestCa.Issued unlisted = ca.issue("unlisted", NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(300)),
                publisher.url(CRL_PATH), null);
        TestCa.Issued another = ca.issue("another", NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(300)),
                publisher.url(CRL_PATH), null);
        publisher.put(CRL_PATH, ca.crl(NOW.minus(Duration.ofDays(8)), NOW.minus(Duration.ofDays(1)),
                Map.of(listed.serial(), NOW.minus(Duration.ofDays(9)))));
        RevocationChecker checker = checker(null);

        RevocationChecker.Outcome notListed = checker.check(parse(unlisted.der()), NOW);
        assertThat(notListed.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(notListed.detail()).contains("out of date");
        assertThat(checker.check(parse(listed.der()), NOW).status()).isEqualTo(RevocationStatus.REVOKED);
        // And every other certificate of that authority gets the same answer, from the one download.
        assertThat(checker.check(parse(another.der()), NOW).detail()).contains("out of date");
        assertThat(publisher.requestCount()).isEqualTo(1);
    }

    /**
     * With no issuer certificate to check a signature against, the list at least has to name
     * the certificate's issuer: the configured default can be some other authority's list.
     */
    @Test
    void anUnverifiedListFromAnotherAuthorityAnswersNothing() {
        TestCa other = new TestCa("Some Other CA");
        TestCa.Issued issued = ca.issue("no-crldp", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null);
        publisher.put(CRL_PATH, other.emptyCrl());
        properties.setDefaultCrlUrl(publisher.url(CRL_PATH));

        RevocationChecker.Outcome outcome = checker(null).check(parse(issued.der()), NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail()).contains("not by the certificate's issuer");
    }

    /**
     * Where the issuer's certificate is known and the list fails its signature check, it is
     * not the issuer's list - whatever {@code allow-unverified-crl} says, which is for
     * deployments with no issuer certificates at all.
     */
    @Test
    void aListThatFailsItsSignatureCheckAnswersNothingEvenWhereUnverifiedListsAreAllowed() throws IOException {
        TestCa impostor = new TestCa("Example Verification CA");
        TestCa.Issued issued = ca.issue("forged", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)),
                publisher.url(CRL_PATH), null);
        publisher.put(CRL_PATH, impostor.emptyCrl());

        RevocationChecker.Outcome outcome = checker(issuerDirectory()).check(parse(issued.der()), NOW);

        assertThat(properties.isAllowUnverifiedCrl()).isTrue();
        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail()).contains("not signed by the certificate's issuer");
    }

    // --- the configured responder ----------------------------------------------------------

    /**
     * Where to ask is carried by the certificate and by nothing else, and an internal CA
     * issuing inside one network often leaves the extension out - everything that will
     * ever validate the certificate already knows where the responder is. The configured
     * default is how this application is told.
     */
    @Test
    void aCertificateNamingNoResponderFallsBackToTheConfiguredOne() {
        CachedCertificate certificate = parse(ca.issue(
                "no-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());

        assertThat(certificate.getOcspUrl()).as("nothing in the certificate to go on").isNull();
        assertThat(RevocationChecker.responderFor(certificate, "http://ocsp.example.gov"))
                .isEqualTo("http://ocsp.example.gov");
    }

    /**
     * And the issuer saying where to ask outranks the setting. A deployment reading more
     * than one authority has at most one configured address that is right for a given
     * certificate, so the one in the certificate wins wherever there is one.
     */
    @Test
    void butTheCertificatesOwnResponderWins() {
        CachedCertificate certificate = parse(ca.issue(
                "with-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)),
                null, "http://ocsp.issuer.example.gov").der());

        assertThat(RevocationChecker.responderFor(certificate, "http://ocsp.example.gov"))
                .isEqualTo("http://ocsp.issuer.example.gov");
    }

    @Test
    void andWithNeitherThereIsNowhereToAsk() {
        CachedCertificate certificate = parse(ca.issue(
                "no-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());

        assertThat(RevocationChecker.responderFor(certificate, null)).isNull();
        assertThat(RevocationChecker.responderFor(certificate, "   ")).isNull();
    }

    /**
     * A result from the configured default says so. "The responder said it is good" means
     * something different when the certificate never named that responder, and whoever
     * reads the result is owed the difference.
     */
    @Test
    void aResultFromTheConfiguredResponderSaysWhereItCameFrom() {
        CachedCertificate named = parse(ca.issue(
                "with-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)),
                null, "http://ocsp.issuer.example.gov").der());
        CachedCertificate silent = parse(ca.issue(
                "no-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());

        assertThat(RevocationChecker.describeResponder(named, "http://ocsp.issuer.example.gov"))
                .isEqualTo("OCSP responder http://ocsp.issuer.example.gov");
        assertThat(RevocationChecker.describeResponder(silent, "http://ocsp.example.gov"))
                .isEqualTo("OCSP responder http://ocsp.example.gov (configured default)");
    }

    /**
     * The same bargain for the list, and the cheaper one to take: a CA that leaves out the
     * responder address usually leaves out the distribution point too, and one list answers
     * for every certificate it ever issued where a responder is one request each.
     */
    @Test
    void aCertificateNamingNoDistributionPointFallsBackToTheConfiguredOne() {
        CachedCertificate certificate = parse(ca.issue(
                "no-crldp", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());
        publisher.put(CRL_PATH, ca.emptyCrl());
        properties.setDefaultCrlUrl(publisher.url(CRL_PATH));

        assertThat(certificate.getCrlUrls()).as("nothing in the certificate to go on").isEmpty();

        RevocationChecker.Outcome outcome = checker(null).check(certificate, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.GOOD);
        // And says it was a guess, for the same reason the responder result does.
        assertThat(outcome.detail()).contains(CRL_PATH).contains("(configured default)");
    }

    /** The certificate's own points win, and all of them are still tried in its order. */
    @Test
    void butTheCertificatesOwnDistributionPointWins() {
        CachedCertificate certificate = parse(ca.issue(
                "with-crldp", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)),
                publisher.url(CRL_PATH), null).der());

        assertThat(RevocationChecker.distributionPointsFor(certificate, "http://crl.example.gov/other.crl"))
                .containsExactly(publisher.url(CRL_PATH));
    }

    /**
     * A responder that is configured and could not be asked says which piece was missing.
     * Reporting "the certificate names no CRL distribution point" against a certificate
     * whose responder the deployment configured itself is how a check looks broken while
     * behaving exactly as written.
     */
    @Test
    void aResponderThatCouldNotBeAskedSaysWhyRatherThanBlamingTheCertificate() throws IOException {
        CachedCertificate certificate = parse(ca.issue(
                "no-aia", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());
        properties.setDefaultOcspUrl("http://ocsp.example.gov");

        // The issuer is known and the certificate itself is not to hand.
        RevocationChecker.Outcome withoutLeaf = checker(issuerDirectory()).check(certificate, null, NOW);
        assertThat(withoutLeaf.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(withoutLeaf.detail())
                .contains("http://ocsp.example.gov")
                .contains("needs the certificate itself")
                .doesNotContain("names no CRL distribution point");

        // And the other way round: nothing to name the certificate by.
        RevocationChecker.Outcome withoutIssuer = checker(null).check(certificate, null, NOW);
        assertThat(withoutIssuer.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(withoutIssuer.detail()).contains("needs the issuer's certificate");
    }

    /**
     * What a responder that did not answer did instead - a status, a refused connection, a
     * timeout - is the log's, not the certificate's (OUT-5): the address is whatever the
     * issuer wrote, and the outcome is shown to whoever can see the certificate.
     */
    @Test
    void aResponderThatDidNotAnswerIsDescribedInGeneralTerms() throws IOException {
        // Nothing published there: the responder answers HTTP 404.
        properties.setDefaultOcspUrl(publisher.url("/ocsp"));
        TestCa.Issued issued = ca.issue(
                "unanswered", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null);

        RevocationChecker.Outcome outcome = checker(issuerDirectory()).check(parse(issued.der()), issued.certificate(), NOW);

        assertThat(publisher.requestCount()).isEqualTo(1);
        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail())
                .contains("the responder did not answer")
                .doesNotContain("404")
                .doesNotContain("HTTP");
    }

    /** A distribution point a policy refuses says so, and no more. */
    @Test
    void aResponderThePolicyRefusesIsDescribedAsSuch() throws IOException {
        properties.setDefaultOcspUrl("http://127.0.0.9:9/ocsp");
        TestCa.Issued issued = ca.issue(
                "refused", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null);

        RevocationChecker.Outcome outcome = checker(issuerDirectory(), FetchPolicy.of(java.util.List.of()))
                .check(parse(issued.der()), issued.certificate(), NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail())
                .contains("not one this deployment fetches from")
                .doesNotContain("127.0.0.9")
                .doesNotContain("loopback");
    }

    /** A row read before the cap still holds every point it was given; five are fetched. */
    @Test
    void aCachedRowNamingManyDistributionPointsIsFetchedFromTheFirstFive() {
        CachedCertificate certificate = parse(ca.issue(
                "many", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());
        java.util.List<String> eight = java.util.stream.IntStream.rangeClosed(1, 8)
                .mapToObj(i -> "http://crl.example.gov/" + i + ".crl")
                .toList();
        certificate.describeRevocationEndpoints(eight, null, certificate.getAuthorityKeyId());

        assertThat(RevocationChecker.distributionPointsFor(certificate, null))
                .containsExactlyElementsOf(eight.subList(0, RevocationEndpoints.MAX_CRL_URLS));
    }

    /**
     * An issuer is found by key identifier and name together (OUT-5). A certificate that
     * copied a configured authority's key identifier into its own was taken for one of that
     * authority's, and its responder asked as if the authority had named it.
     */
    @Test
    void anIssuerIsNotFoundByAKeyIdentifierAlone() throws IOException {
        properties.setIssuerDirectory(issuerDirectory().toString());
        IssuerCertificates issuers = new IssuerCertificates(properties);
        String caKeyId = RevocationEndpoints.subjectKeyId(ca.certificate());

        CachedCertificate genuine = parse(ca.issue(
                "genuine", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());
        assertThat(genuine.getAuthorityKeyId()).isEqualToIgnoringCase(caKeyId);
        assertThat(issuers.issuerOf(genuine)).contains(ca.certificate());

        TestCa impostor = new TestCa("Somebody Else CA");
        CachedCertificate copied = parse(impostor.issue(
                "copied", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());
        copied.describeRevocationEndpoints(java.util.List.of(), "http://ocsp.example.test/", caKeyId);

        assertThat(issuers.issuerOf(copied)).isEmpty();
    }

    /** With no responder to ask either, the certificate really does say nothing. */
    @Test
    void andWithNothingConfiguredItIsTheCertificateThatSaysNothing() {
        CachedCertificate certificate = parse(ca.issue(
                "silent", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());

        RevocationChecker.Outcome outcome = checker(null).check(certificate, null, NOW);

        assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
        assertThat(outcome.detail()).isEqualTo("The certificate names no CRL distribution point");
    }

    /**
     * The scheduled check stays on lists wherever there are lists. A responder answers
     * about one certificate and costs one request; a list answers about all of them and
     * costs one download, and on a directory of any size that is the whole difference.
     */
    @Test
    void aCertificateWithAListIsNotWorthFetchingTheCertificateFor() throws IOException {
        properties.setDefaultOcspUrl("http://ocsp.example.gov");
        RevocationChecker checker = checker(issuerDirectory());

        CachedCertificate withList = parse(ca.issue(
                "with-crldp", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)),
                publisher.url(CRL_PATH), null).der());
        CachedCertificate withNothing = parse(ca.issue(
                "no-crldp", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null).der());

        assertThat(checker.onlyAResponderCanAnswer(withList)).isFalse();
        assertThat(checker.onlyAResponderCanAnswer(withNothing)).isTrue();

        // And a configured list does the same, since it answers for these too.
        properties.setDefaultCrlUrl(publisher.url(CRL_PATH));
        assertThat(checker(issuerDirectory()).onlyAResponderCanAnswer(withNothing)).isFalse();
    }

    /**
     * A responder that has stopped answering is left alone after a few failures, so the
     * certificates that would have asked it come back at once rather than each waiting out a
     * timeout - which over a large directory is a run that never finishes.
     */
    @Test
    void aResponderThatStopsAnsweringIsLeftAlone() throws IOException {
        // Nothing published there: every request comes back an HTTP error.
        properties.setDefaultOcspUrl(publisher.url("/ocsp"));
        RevocationChecker checker = checker(issuerDirectory());

        for (int i = 0; i < 20; i++) {
            TestCa.Issued issued = ca.issue(
                    "silent-" + i, NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), null, null);
            RevocationChecker.Outcome outcome = checker.check(parse(issued.der()), issued.certificate(), NOW);
            assertThat(outcome.status()).isEqualTo(RevocationStatus.UNKNOWN);
            if (i >= ResponderHealth.FAILURES_BEFORE_REST) {
                assertThat(outcome.detail()).contains("not asked again until");
            }
        }
        assertThat(publisher.requestCount()).isEqualTo(ResponderHealth.FAILURES_BEFORE_REST);
    }

    /** A responder that answers anything at all is answering, and the count starts again. */
    @Test
    void aResponderThatAnswersIsAskedAgain() {
        java.util.concurrent.atomic.AtomicReference<java.time.Instant> now =
                new java.util.concurrent.atomic.AtomicReference<>(NOW);
        java.time.Clock clock = new java.time.Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return java.time.ZoneOffset.UTC;
            }

            @Override
            public java.time.Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public java.time.Instant instant() {
                return now.get();
            }
        };
        ResponderHealth health = new ResponderHealth(clock);
        String responder = "http://ocsp.example.gov";
        for (int i = 0; i < ResponderHealth.FAILURES_BEFORE_REST; i++) {
            assertThat(health.restingUntil(responder)).isNull();
            health.failed(responder);
        }
        assertThat(health.restingUntil(responder)).isEqualTo(NOW.plus(ResponderHealth.REST));

        // Once the rest is over, one caller tries it; the others wait for that answer.
        now.set(NOW.plus(ResponderHealth.REST).plusSeconds(1));
        assertThat(health.restingUntil(responder)).isNull();
        assertThat(health.restingUntil(responder)).isNotNull();
        health.answered(responder);
        assertThat(health.restingUntil(responder)).isNull();
    }

    // --- helpers ---------------------------------------------------------------------------

    private RevocationChecker checker(Path issuers) {
        // The publisher is on loopback, which is only fetched from when named.
        return checker(issuers, FetchPolicy.of(java.util.List.of("localhost", "127.0.0.1")));
    }

    private RevocationChecker checker(Path issuers, FetchPolicy policy) {
        properties.setIssuerDirectory(issuers == null ? null : issuers.toString());
        return new RevocationChecker(
                new CrlStore(properties, policy, java.time.Clock.systemUTC()), new IssuerCertificates(properties), properties);
    }

    private Path issuerDirectory() throws IOException {
        Path directory = Files.createTempDirectory("cert-alert-issuer");
        Files.writeString(directory.resolve("ca.pem"), ca.certificatePem());
        return directory;
    }

    /** A certificate the authority has revoked, with its list published where it says. */
    private CachedCertificate issueAndRevoke() {
        TestCa.Issued issued = ca.issue(
                "revoked",
                NOW.minus(Duration.ofDays(10)),
                NOW.plus(Duration.ofDays(355)),
                publisher.url(CRL_PATH),
                null);
        publisher.put(CRL_PATH, ca.crl(
                NOW.minus(Duration.ofHours(1)),
                NOW.plus(Duration.ofDays(1)),
                Map.of(issued.serial(), NOW.minus(Duration.ofDays(3)))));
        return parse(issued.der());
    }

    private CachedCertificate parse(byte[] der) {
        return parser.parse(der, NOW);
    }
}
