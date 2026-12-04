package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.CertificateUse;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Pass, partial and fail, from canned findings, against each framework. */
class PqcEndpointEvaluatorTest {

    private static final PqcStandards STANDARDS = PqcStandards.bundled();
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 3);

    private static PqcPolicy policy(String framework) {
        return PqcPolicy.of(STANDARDS, STANDARDS.framework(framework).orElseThrow(), Map.of(), true, null, null);
    }

    private static PqTlsProbe.Findings findings(List<String> supported, Integer preferred, boolean retry, boolean tls12) {
        List<PqTlsProbe.GroupResult> groups = STANDARDS.testedGroups().stream()
                .map(group -> new PqTlsProbe.GroupResult(group,
                        supported.contains(group.name()) ? PqTlsProbe.GroupOutcome.SUPPORTED : PqTlsProbe.GroupOutcome.REFUSED,
                        null))
                .toList();
        return new PqTlsProbe.Findings(true, 29, null, groups, preferred, retry, null,
                supported.contains("X25519MLKEM768") ? 0x11EC : 29, tls12, null);
    }

    private static PqcEndpointEvaluator.ChainEntry leaf(String keyOid, String key, Integer size, String sigOid) {
        return new PqcEndpointEvaluator.ChainEntry("CN=web01", PqcClassifier.classify(
                new PqcClassifier.Facts(keyOid, key, size, sigOid, null, CertificateUse.DUAL, Instant.parse("2027-12-01T00:00:00Z")),
                policy("nist-ir-8547"), TODAY));
    }

    private static PqcEndpointEvaluator.Check check(PqcEndpointEvaluator.Verdict verdict, String id) {
        return verdict.checks().stream().filter(c -> c.id().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void aHybridPreferringServerWithAnRsaCertificateIsPartial() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of("X25519MLKEM768", "SecP256r1MLKEM768"), 0x11EC, true, false),
                List.of(leaf("1.2.840.113549.1.1.1", "RSA", 2048, "1.2.840.113549.1.1.11")),
                null, policy("nist-ir-8547"), TODAY);
        assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.PARTIAL);
        assertThat(check(verdict, "tls13").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.PASS);
        assertThat(check(verdict, "pq-key-exchange").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.PASS);
        assertThat(check(verdict, "pq-preferred").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.PASS);
        assertThat(check(verdict, "pq-preferred").explanation()).contains("HelloRetryRequest", "X25519MLKEM768 (0x11EC)");
        assertThat(check(verdict, "classical-only").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.INFO);
        assertThat(check(verdict, "certificate").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.WARN);
        assertThat(verdict.summary()).startsWith("Partial: TLS 1.3; post-quantum X25519MLKEM768, SecP256r1MLKEM768");
    }

    @Test
    void aQuantumSafeCertificateAndPreferredHybridPass() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of("X25519MLKEM768"), 0x11EC, true, false),
                List.of(leaf("2.16.840.1.101.3.4.3.18", null, null, "2.16.840.1.101.3.4.3.18")),
                null, policy("nist-ir-8547"), TODAY);
        assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.PASS);
    }

    @Test
    void noPostQuantumGroupIsAFail() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of(), 29, false, true), List.of(), "unreadable", policy("nist-ir-8547"), TODAY);
        assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.FAIL);
        assertThat(check(verdict, "pq-key-exchange").explanation()).contains("harvest", "decrypted").doesNotContain("null");
        assertThat(check(verdict, "pq-preferred").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.INFO);
        assertThat(check(verdict, "certificate").explanation()).contains("unreadable");
    }

    @Test
    void supportedButNotAskedForFallsShort() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of("X25519MLKEM768"), 29, false, false),
                List.of(leaf("2.16.840.1.101.3.4.3.18", null, null, "2.16.840.1.101.3.4.3.18")),
                null, policy("nist-ir-8547"), TODAY);
        assertThat(check(verdict, "pq-preferred").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.WARN);
        assertThat(check(verdict, "pq-preferred").explanation()).contains("browsers");
        assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.PARTIAL);
    }

    @Test
    void cnsaCountsAHybridAsTransitional() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of("SecP384r1MLKEM1024"), 0x11ED, true, false), List.of(), null, policy("cnsa-2.0-web"), TODAY);
        assertThat(check(verdict, "pq-key-exchange").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.WARN);
        assertThat(check(verdict, "pq-key-exchange").explanation()).contains("MLKEM1024", "draft");
    }

    @Test
    void highImpactSystemsFailClassicalKeyExchangeAfter2030() {
        var verdict = PqcEndpointEvaluator.evaluate(
                findings(List.of("X25519MLKEM768"), 0x11EC, true, true), List.of(), null,
                policy("nist-ir-8547-high-impact"), LocalDate.of(2031, 2, 1));
        assertThat(check(verdict, "classical-only").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.FAIL);
        assertThat(check(verdict, "tls12").outcome()).isEqualTo(PqcEndpointEvaluator.CheckOutcome.FAIL);
        assertThat(verdict.outcome()).isEqualTo(PqcEndpointTest.Outcome.FAIL);
        assertThat(PqcReadiness.NON_COMPLIANT.needsAction()).isTrue();
    }
}
