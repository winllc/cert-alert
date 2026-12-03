package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.pqc.tls.KeyShares;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import com.winllc.certalert.support.TestCertificates;
import com.winllc.certalert.support.TestTlsServer;
import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The probe against a real TLS stack: the JDK's own TLS 1.3 server on loopback. Java 21's
 * JSSE has no ML-KEM groups, so this is a classical server - which is what most endpoints are
 * today - and it shows that the hellos the probe builds are ones a real implementation reads,
 * answers and refuses the way the canned tests assume.
 *
 * <p>A server that does negotiate the hybrid groups (Bouncy Castle's bctls) could not be
 * fetched for the build, so the post-quantum answers are covered by recorded bytes in
 * {@code TlsMessagesTest} and {@code PqTlsProbeTest}.
 */
class PqTlsProbeLiveTest {

    @Test
    void aClassicalTls13ServerIsFoundToRefuseEveryPostQuantumGroup() throws Exception {
        Instant now = Instant.now();
        try (TestTlsServer server = new TestTlsServer(
                TestCertificates.certificate("live.example.test", now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(30))),
                TestCertificates.sharedKeyPair().getPrivate())) {
            PqcStandards standards = PqcStandards.bundled();
            PqTlsProbe.Findings findings = new PqTlsProbe(new ProbeProperties())
                    .run(InetAddress.getLoopbackAddress(), "live.example.test", server.port(), standards);

            assertThat(findings.tls13()).isTrue();
            assertThat(findings.classicalAccepted()).isTrue();
            assertThat(findings.classicalGroup()).isEqualTo(KeyShares.X25519);
            assertThat(findings.groups()).isNotEmpty().allSatisfy(result ->
                    assertThat(result.outcome()).as(result.group().name()).isEqualTo(PqTlsProbe.GroupOutcome.REFUSED));
            // Offered post-quantum first with an x25519 share, it takes the share it has.
            assertThat(findings.preferredGroup()).isEqualTo(KeyShares.X25519);
            assertThat(findings.preferredByRetry()).isFalse();
            assertThat(findings.browserGroup()).isEqualTo(KeyShares.X25519);
            assertThat(findings.tls12Accepted()).isTrue();

            PqcPolicy policy = PqcPolicy.of(standards, standards.framework("nist-ir-8547").orElseThrow(), java.util.Map.of(), true, null, null);
            PqcClassifier.Classification rsa = new PqcClassifier.Classification(
                    PqcReadiness.VULNERABLE, "RSA 2048", "RSA", "RSA 2048 is quantum-vulnerable.", LocalDate.of(2030, 12, 31), "deprecated");
            PqcEndpointEvaluator.Verdict verdict = PqcEndpointEvaluator.evaluate(
                    findings, List.of(new PqcEndpointEvaluator.ChainEntry("CN=live.example.test", rsa)), null, policy,
                    LocalDate.of(2026, 12, 3));
            assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.FAIL);
            assertThat(verdict.checks()).filteredOn(check -> check.id().equals("pq-key-exchange"))
                    .singleElement().satisfies(check ->
                            assertThat(check.outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.FAIL));
        }
    }
}
