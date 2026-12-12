package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.CertificateUse;
import com.winllc.certalert.domain.PqcReadiness;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The classification, case by case, under each shipped framework. */
class PqcClassifierTest {

    private static final PqcStandards STANDARDS = PqcStandards.bundled();
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 3);
    private static final Instant LATER = Instant.parse("2032-06-01T00:00:00Z");

    private static final String RSA = "1.2.840.113549.1.1.1";
    private static final String EC = "1.2.840.10045.2.1";
    private static final String ED25519 = "1.3.101.112";
    private static final String SHA256_RSA = "1.2.840.113549.1.1.11";
    private static final String SHA384_ECDSA = "1.2.840.10045.4.3.3";
    private static final String ML_DSA_44 = "2.16.840.1.101.3.4.3.17";
    private static final String ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
    private static final String ML_DSA_87 = "2.16.840.1.101.3.4.3.19";
    private static final String SLH_DSA = "2.16.840.1.101.3.4.3.20";
    private static final String ML_KEM_1024 = "2.16.840.1.101.3.4.4.3";
    private static final String COMPOSITE_65_P256 = "1.3.6.1.5.5.7.6.45";

    private static PqcPolicy policy(String framework) {
        return PqcPolicy.of(STANDARDS, STANDARDS.framework(framework).orElseThrow(), Map.of(), true, null, null);
    }

    private static PqcClassifier.Classification classify(
            String framework, String keyOid, String key, Integer size, String sigOid, String sig, CertificateUse use, LocalDate today) {
        return PqcClassifier.classify(new PqcClassifier.Facts(keyOid, key, size, sigOid, sig, use, LATER), policy(framework), today);
    }

    @Test
    void rsa2048IsVulnerableWithIr8547sDeprecationAsItsDeadline() {
        var verdict = classify("nist-ir-8547", RSA, "RSA", 2048, SHA256_RSA, "SHA256withRSA", CertificateUse.DUAL, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.VULNERABLE);
        assertThat(verdict.keyLabel()).isEqualTo("RSA 2048");
        assertThat(verdict.signatureLabel()).isEqualTo("RSA");
        assertThat(verdict.migrateBy()).isEqualTo(LocalDate.of(2030, 12, 31));
        assertThat(verdict.milestone()).isEqualTo("deprecated");
        assertThat(verdict.reason()).contains("quantum-vulnerable", "2030-12-31", "112-bit");
    }

    @Test
    void afterDeprecationTheDisallowanceIsNextAndAfterThatItIsNonCompliant() {
        var deprecated = classify("nist-ir-8547", RSA, "RSA", 3072, SHA256_RSA, "SHA256withRSA", CertificateUse.DUAL,
                LocalDate.of(2032, 1, 1));
        assertThat(deprecated.readiness()).isEqualTo(PqcReadiness.VULNERABLE);
        assertThat(deprecated.migrateBy()).isEqualTo(LocalDate.of(2035, 12, 31));
        assertThat(deprecated.reason()).contains("Deprecated under NIST IR 8547 since 2031-01-01");

        var disallowed = classify("nist-ir-8547", EC, "EC", 256, SHA384_ECDSA, "SHA384withECDSA", CertificateUse.DUAL,
                LocalDate.of(2036, 1, 1));
        assertThat(disallowed.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
        assertThat(disallowed.milestone()).isEqualTo("disallowed");
        assertThat(disallowed.migrateBy()).isNull();
    }

    @Test
    void aKeyBelow112BitsIsNonCompliantNow() {
        var verdict = classify("nist-ir-8547", RSA, "RSA", 1024, SHA256_RSA, "SHA256withRSA", CertificateUse.DUAL, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
        assertThat(verdict.reason()).contains("80 bits", "112 bits");
    }

    @Test
    void mlDsaSignedWithMlDsaIsQuantumSafe() {
        var verdict = classify("nist-ir-8547", ML_DSA_65, ML_DSA_65, null, ML_DSA_87, ML_DSA_87, CertificateUse.SIGNING, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
        assertThat(verdict.keyLabel()).isEqualTo("ML-DSA-65");
        assertThat(verdict.signatureLabel()).isEqualTo("ML-DSA-87");
        assertThat(verdict.migrateBy()).isNull();
    }

    @Test
    void anSlhDsaKeyIsRecognisedByNameAloneForAnOlderRow() {
        // Cached before the OIDs were kept, by a JDK that named the algorithm by its OID.
        var verdict = classify("nist-ir-8547", null, SLH_DSA, null, null, SLH_DSA, CertificateUse.SIGNING, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
        assertThat(verdict.keyLabel()).isEqualTo("SLH-DSA-SHA2-128s");
    }

    @Test
    void aPostQuantumKeyUnderAClassicalSignatureIsTransitional() {
        var verdict = classify("nist-ir-8547", ML_DSA_44, null, null, SHA256_RSA, "SHA256withRSA", CertificateUse.SIGNING, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.HYBRID);
        assertThat(verdict.reason()).contains("signed it with RSA");
    }

    @Test
    void aCompositeKeyIsTransitional() {
        var verdict = classify("nist-ir-8547", COMPOSITE_65_P256, null, null, COMPOSITE_65_P256, null, CertificateUse.SIGNING, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.HYBRID);
        assertThat(verdict.keyLabel()).isEqualTo("ML-DSA-65 + ECDSA-P256");
        // IR 8547 sets no date for leaving a composite.
        assertThat(verdict.migrateBy()).isNull();
    }

    @Test
    void anUnknownAlgorithmIsUnknown() {
        var verdict = classify("nist-ir-8547", "1.2.3.4.5", "1.2.3.4.5", null, null, "1.2.3.4.6", CertificateUse.DUAL, TODAY);
        assertThat(verdict.readiness()).isEqualTo(PqcReadiness.UNKNOWN);
    }

    @Test
    void namesAloneStillClassifyTheClassicalAlgorithms() {
        assertThat(classify("nist-ir-8547", null, "EC", 384, null, "SHA384withECDSA", CertificateUse.DUAL, TODAY).keyLabel())
                .isEqualTo("EC 384");
        assertThat(classify("nist-ir-8547", ED25519, "EdDSA", null, ED25519, "Ed25519", CertificateUse.SIGNING, TODAY).readiness())
                .isEqualTo(PqcReadiness.VULNERABLE);
        assertThat(classify("nist-ir-8547", null, "DSA", 2048, null, "SHA256withDSA", CertificateUse.SIGNING, TODAY).keyLabel())
                .isEqualTo("DSA 2048");
    }

    @Test
    void highImpactSystemsMoveKeyEstablishmentBeforeSignatures() {
        var signing = classify("nist-ir-8547-high-impact", RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.SIGNING, TODAY);
        assertThat(signing.migrateBy()).isEqualTo(LocalDate.of(2031, 12, 31));
        var encryption = classify("nist-ir-8547-high-impact", RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.ENCRYPTION, TODAY);
        assertThat(encryption.migrateBy()).isEqualTo(LocalDate.of(2030, 12, 31));
        var server = classify("nist-ir-8547-high-impact", RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.DUAL, TODAY);
        assertThat(server.migrateBy()).isEqualTo(LocalDate.of(2030, 12, 31));
        var lapsed = classify("nist-ir-8547-high-impact", RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.ENCRYPTION,
                LocalDate.of(2031, 3, 1));
        assertThat(lapsed.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
    }

    @Test
    void cnsaAcceptsOnlyItsOwnParameterSets() {
        var mlDsa65 = classify("cnsa-2.0-web", ML_DSA_65, null, null, ML_DSA_65, null, CertificateUse.SIGNING, TODAY);
        assertThat(mlDsa65.readiness()).isEqualTo(PqcReadiness.HYBRID);
        assertThat(mlDsa65.migrateBy()).isEqualTo(LocalDate.of(2033, 12, 31));
        var mlDsa87 = classify("cnsa-2.0-web", ML_DSA_87, null, null, ML_DSA_87, null, CertificateUse.SIGNING, TODAY);
        assertThat(mlDsa87.readiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
        var mlKem = classify("cnsa-2.0-web", ML_KEM_1024, null, null, ML_DSA_87, null, CertificateUse.ENCRYPTION, TODAY);
        assertThat(mlKem.readiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
    }

    /**
     * Quantum-safe is "signed post-quantum, in a parameter set the policy accepts" - for a
     * key-establishment key as much as any other, and for a composite by its post-quantum
     * half. Each of these was called quantum-safe under CNSA 2.0 (PQX-3).
     */
    @Test
    void cnsaHoldsTheSignatureToItsParameterSetsWhateverTheKey() {
        String composite44Rsa2048 = "1.3.6.1.5.5.7.6.37";

        var kemUnder44 = classify("cnsa-2.0-web", ML_KEM_1024, null, null, ML_DSA_44, null, CertificateUse.ENCRYPTION, TODAY);
        var kemUnderSlh = classify("cnsa-2.0-web", ML_KEM_1024, null, null, SLH_DSA, null, CertificateUse.ENCRYPTION, TODAY);
        var underComposite = classify("cnsa-2.0-web", ML_DSA_87, null, null, composite44Rsa2048, null, CertificateUse.SIGNING, TODAY);
        var underUnknown = classify("cnsa-2.0-web", ML_DSA_87, null, null, "1.2.3.4", null, CertificateUse.SIGNING, TODAY);

        assertThat(java.util.List.of(kemUnder44, kemUnderSlh, underComposite, underUnknown))
                .allSatisfy(verdict -> assertThat(verdict.readiness()).isNotEqualTo(PqcReadiness.QUANTUM_SAFE));
        // Held to the policy the way an ML-DSA-87 key signed with ML-DSA-65 always was.
        var under65 = classify("cnsa-2.0-web", ML_DSA_87, null, null, ML_DSA_65, null, CertificateUse.SIGNING, TODAY);
        assertThat(kemUnder44.readiness()).isEqualTo(under65.readiness()).isEqualTo(PqcReadiness.HYBRID);
        assertThat(kemUnder44.reason()).contains("its issuer signed it with ML-DSA-44");
        assertThat(underComposite.readiness()).isEqualTo(PqcReadiness.HYBRID);
        // Not recognised is not judged.
        assertThat(underUnknown.readiness()).isEqualTo(PqcReadiness.UNKNOWN);
        assertThat(underUnknown.reason()).contains("not one this recognises");

        // Where the framework accepts every parameter set, the same certificates are fine.
        var anyKem = classify("nist-ir-8547", ML_KEM_1024, null, null, ML_DSA_44, null, CertificateUse.ENCRYPTION, TODAY);
        assertThat(anyKem.readiness()).isEqualTo(PqcReadiness.QUANTUM_SAFE);
    }

    @Test
    void cnsaWantsCnsa10SizesOfWhatIsStillClassical() {
        var rsa2048 = classify("cnsa-2.0-web", RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.DUAL, TODAY);
        assertThat(rsa2048.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
        var rsa3072 = classify("cnsa-2.0-web", RSA, "RSA", 3072, SHA256_RSA, null, CertificateUse.DUAL, TODAY);
        assertThat(rsa3072.readiness()).isEqualTo(PqcReadiness.VULNERABLE);
        assertThat(rsa3072.migrateBy()).isEqualTo(LocalDate.of(2033, 12, 31));
        var p256 = classify("cnsa-2.0-web", EC, "EC", 256, SHA384_ECDSA, null, CertificateUse.DUAL, TODAY);
        assertThat(p256.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
        var ed25519 = classify("cnsa-2.0-web", ED25519, "EdDSA", null, ED25519, null, CertificateUse.SIGNING, TODAY);
        assertThat(ed25519.readiness()).isEqualTo(PqcReadiness.NON_COMPLIANT);
    }

    @Test
    void anAdministratorsDateReplacesThePublishedOne() {
        PqcPolicy moved = PqcPolicy.of(STANDARDS, STANDARDS.framework("nist-ir-8547").orElseThrow(),
                Map.of("deprecated", LocalDate.of(2028, 6, 30)), false, null, "admin");
        var verdict = PqcClassifier.classify(
                new PqcClassifier.Facts(RSA, "RSA", 2048, SHA256_RSA, null, CertificateUse.DUAL, LATER), moved, TODAY);
        assertThat(verdict.migrateBy()).isEqualTo(LocalDate.of(2028, 6, 30));
        assertThat(moved.overridden("deprecated")).isTrue();
        assertThat(moved.key(TODAY)).isNotEqualTo(policy("nist-ir-8547").key(TODAY));
    }

    @Test
    void thePolicyKeyMovesWhenAMilestonePasses() {
        PqcPolicy nist = policy("nist-ir-8547");
        assertThat(nist.key(TODAY)).isEqualTo(nist.key(LocalDate.of(2027, 6, 1)));
        assertThat(nist.key(TODAY)).isNotEqualTo(nist.key(LocalDate.of(2031, 1, 1)));
    }

    @Test
    void aCertificateExpiringBeforeTheDeadlineSaysItsReplacementMustChange() {
        var verdict = PqcClassifier.classify(new PqcClassifier.Facts(RSA, "RSA", 2048, SHA256_RSA, null,
                CertificateUse.DUAL, Instant.parse("2027-05-01T00:00:00Z")), policy("nist-ir-8547"), TODAY);
        assertThat(verdict.reason()).contains("expires on 2027-05-01", "replacement");
    }
}
