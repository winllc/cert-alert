package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.junit.jupiter.api.Test;

/**
 * The standards file: that it reads, that every value in it says where it came from, and that
 * its identifiers agree with Bouncy Castle's - two independent transcriptions of the same
 * registries, so a typo in either shows here.
 */
class PqcStandardsTest {

    private final PqcStandards standards = PqcStandards.bundled();

    @Test
    void everyPostQuantumOidMatchesBouncyCastle() {
        Map<String, ASN1ObjectIdentifier> expected = new java.util.LinkedHashMap<>();
        expected.put("ML-DSA-44", NISTObjectIdentifiers.id_ml_dsa_44);
        expected.put("ML-DSA-65", NISTObjectIdentifiers.id_ml_dsa_65);
        expected.put("ML-DSA-87", NISTObjectIdentifiers.id_ml_dsa_87);
        expected.put("HashML-DSA-44 with SHA-512", NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512);
        expected.put("HashML-DSA-65 with SHA-512", NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512);
        expected.put("HashML-DSA-87 with SHA-512", NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512);
        expected.put("SLH-DSA-SHA2-128s", NISTObjectIdentifiers.id_slh_dsa_sha2_128s);
        expected.put("SLH-DSA-SHA2-128f", NISTObjectIdentifiers.id_slh_dsa_sha2_128f);
        expected.put("SLH-DSA-SHA2-192s", NISTObjectIdentifiers.id_slh_dsa_sha2_192s);
        expected.put("SLH-DSA-SHA2-192f", NISTObjectIdentifiers.id_slh_dsa_sha2_192f);
        expected.put("SLH-DSA-SHA2-256s", NISTObjectIdentifiers.id_slh_dsa_sha2_256s);
        expected.put("SLH-DSA-SHA2-256f", NISTObjectIdentifiers.id_slh_dsa_sha2_256f);
        expected.put("SLH-DSA-SHAKE-128s", NISTObjectIdentifiers.id_slh_dsa_shake_128s);
        expected.put("SLH-DSA-SHAKE-128f", NISTObjectIdentifiers.id_slh_dsa_shake_128f);
        expected.put("SLH-DSA-SHAKE-192s", NISTObjectIdentifiers.id_slh_dsa_shake_192s);
        expected.put("SLH-DSA-SHAKE-192f", NISTObjectIdentifiers.id_slh_dsa_shake_192f);
        expected.put("SLH-DSA-SHAKE-256s", NISTObjectIdentifiers.id_slh_dsa_shake_256s);
        expected.put("SLH-DSA-SHAKE-256f", NISTObjectIdentifiers.id_slh_dsa_shake_256f);
        expected.put("ML-KEM-512", NISTObjectIdentifiers.id_alg_ml_kem_512);
        expected.put("ML-KEM-768", NISTObjectIdentifiers.id_alg_ml_kem_768);
        expected.put("ML-KEM-1024", NISTObjectIdentifiers.id_alg_ml_kem_1024);
        expected.put("ML-DSA-44 + RSA-2048-PSS", IANAObjectIdentifiers.id_MLDSA44_RSA2048_PSS_SHA256);
        expected.put("ML-DSA-44 + RSA-2048-PKCS1", IANAObjectIdentifiers.id_MLDSA44_RSA2048_PKCS15_SHA256);
        expected.put("ML-DSA-44 + Ed25519", IANAObjectIdentifiers.id_MLDSA44_Ed25519_SHA512);
        expected.put("ML-DSA-44 + ECDSA-P256", IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256);
        expected.put("ML-DSA-65 + RSA-3072-PSS", IANAObjectIdentifiers.id_MLDSA65_RSA3072_PSS_SHA512);
        expected.put("ML-DSA-65 + RSA-3072-PKCS1", IANAObjectIdentifiers.id_MLDSA65_RSA3072_PKCS15_SHA512);
        expected.put("ML-DSA-65 + RSA-4096-PSS", IANAObjectIdentifiers.id_MLDSA65_RSA4096_PSS_SHA512);
        expected.put("ML-DSA-65 + RSA-4096-PKCS1", IANAObjectIdentifiers.id_MLDSA65_RSA4096_PKCS15_SHA512);
        expected.put("ML-DSA-65 + ECDSA-P256", IANAObjectIdentifiers.id_MLDSA65_ECDSA_P256_SHA512);
        expected.put("ML-DSA-65 + ECDSA-P384", IANAObjectIdentifiers.id_MLDSA65_ECDSA_P384_SHA512);
        expected.put("ML-DSA-65 + ECDSA-brainpoolP256r1", IANAObjectIdentifiers.id_MLDSA65_ECDSA_brainpoolP256r1_SHA512);
        expected.put("ML-DSA-65 + Ed25519", IANAObjectIdentifiers.id_MLDSA65_Ed25519_SHA512);
        expected.put("ML-DSA-87 + ECDSA-P384", IANAObjectIdentifiers.id_MLDSA87_ECDSA_P384_SHA512);
        expected.put("ML-DSA-87 + ECDSA-brainpoolP384r1", IANAObjectIdentifiers.id_MLDSA87_ECDSA_brainpoolP384r1_SHA512);
        expected.put("ML-DSA-87 + Ed448", IANAObjectIdentifiers.id_MLDSA87_Ed448_SHAKE256);
        expected.put("ML-DSA-87 + RSA-3072-PSS", IANAObjectIdentifiers.id_MLDSA87_RSA3072_PSS_SHA512);
        expected.put("ML-DSA-87 + RSA-4096-PSS", IANAObjectIdentifiers.id_MLDSA87_RSA4096_PSS_SHA512);
        expected.put("ML-DSA-87 + ECDSA-P521", IANAObjectIdentifiers.id_MLDSA87_ECDSA_P521_SHA512);

        assertThat(standards.algorithms()).hasSize(expected.size());
        expected.forEach((name, oid) -> assertThat(standards.algorithmNamed(name))
                .as(name)
                .hasValueSatisfying(algorithm -> assertThat(algorithm.oid()).isEqualTo(oid.getId())));
    }

    @Test
    void theHybridGroupsHaveTheirRegisteredCodepoints() {
        assertThat(standards.group("X25519MLKEM768")).hasValueSatisfying(g -> assertThat(g.code()).isEqualTo(0x11EC));
        assertThat(standards.group("SecP256r1MLKEM768")).hasValueSatisfying(g -> assertThat(g.code()).isEqualTo(0x11EB));
        assertThat(standards.group("SecP384r1MLKEM1024")).hasValueSatisfying(g -> assertThat(g.code()).isEqualTo(0x11ED));
        assertThat(standards.group("MLKEM768")).hasValueSatisfying(g -> assertThat(g.code()).isEqualTo(0x0201));
        assertThat(standards.group("MLKEM1024")).hasValueSatisfying(g -> assertThat(g.code()).isEqualTo(0x0202));
        assertThat(standards.testedGroups()).extracting(PqcStandards.TlsGroup::name)
                .containsExactly("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024");
        assertThat(standards.signatureSchemes()).extracting(PqcStandards.SignatureScheme::code)
                .contains(0x0904, 0x0905, 0x0906, 0x0804, 0x0403);
    }

    @Test
    void everyValueSaysWhereItCameFromAndWhen() {
        for (PqcStandards.Source source : standards.sources()) {
            assertThat(source.url()).as(source.id()).startsWith("https://");
            assertThat(source.checked()).as(source.id()).isNotNull();
        }
        for (PqcStandards.Framework framework : standards.frameworks()) {
            assertThat(standards.source(framework.source())).as(framework.id()).isPresent();
            for (PqcStandards.Milestone milestone : framework.milestones()) {
                assertThat(standards.source(milestone.source())).as(milestone.id()).isPresent();
                assertThat(milestone.checked()).as(milestone.id()).isNotNull();
            }
        }
    }

    @Test
    void nistIr8547IsTheFinalScheduleAndVerified() {
        PqcStandards.Framework nist = standards.framework("nist-ir-8547").orElseThrow();
        assertThat(nist.weakestStatus()).isEqualTo(PqcStandards.Status.VERIFIED);
        assertThat(nist.milestone("deprecated")).hasValueSatisfying(m -> {
            assertThat(m.date()).isEqualTo(LocalDate.of(2030, 12, 31));
            assertThat(m.action()).isEqualTo(PqcStandards.Action.DEPRECATED);
        });
        assertThat(nist.milestone("disallowed")).hasValueSatisfying(m -> {
            assertThat(m.date()).isEqualTo(LocalDate.of(2035, 12, 31));
            assertThat(m.action()).isEqualTo(PqcStandards.Action.DISALLOWED);
        });
        assertThat(nist.milestone("tls13")).hasValueSatisfying(m -> assertThat(m.date()).isEqualTo(LocalDate.of(2030, 1, 2)));
    }

    @Test
    void cnsaIsMarkedUnverifiedWhereItCouldNotBeChecked() {
        PqcStandards.Framework cnsa = standards.framework("cnsa-2.0-web").orElseThrow();
        assertThat(cnsa.status()).isEqualTo(PqcStandards.Status.UNVERIFIED);
        assertThat(cnsa.milestones()).allMatch(m -> m.status() == PqcStandards.Status.UNVERIFIED);
        assertThat(cnsa.tls().status()).isEqualTo(PqcStandards.Status.DRAFT);
        assertThat(cnsa.approvedPq()).containsExactlyInAnyOrder("ML-DSA-87", "ML-KEM-1024");
        assertThat(cnsa.milestone("exclusive")).hasValueSatisfying(m -> assertThat(m.date()).isEqualTo(LocalDate.of(2033, 12, 31)));
    }

    @Test
    void strengthComesFromTheKeyManagementTable() {
        assertThat(standards.ifcStrength(1024)).isEqualTo(80);
        assertThat(standards.ifcStrength(2048)).isEqualTo(112);
        assertThat(standards.ifcStrength(3072)).isEqualTo(128);
        assertThat(standards.ifcStrength(4096)).isEqualTo(128);
        assertThat(standards.ifcStrength(512)).isZero();
        assertThat(standards.eccStrength(256)).isEqualTo(128);
        assertThat(standards.eccStrength(384)).isEqualTo(192);
        assertThat(standards.eccStrength(521)).isEqualTo(256);
        assertThat(standards.eccStrength(224)).isEqualTo(112);
    }

    @Test
    void aFileNamingAnUnknownSourceIsRefused() {
        String yaml = """
                revision: "x"
                sources: {}
                classical-strength: { ifc-ffc: {}, ecc: {}, eddsa: {} }
                algorithms:
                  - { oid: 1.2.3, name: X, family: X, kind: SIGNATURE, source: nowhere, checked: "2026-01-01", status: verified }
                tls-groups: []
                tls-signature-schemes: []
                frameworks: []
                """;
        assertThatThrownBy(() -> PqcStandards.read(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("nowhere");
    }

    /**
     * PQX-11: a framework's id is kept in columns of 64 characters and is the start of the
     * policy key every certificate is stamped with. One longer, or not a plain lower-case id,
     * is refused when the file is read rather than failing every write that names it.
     */
    @Test
    void aFrameworkIdThatWouldNotFitIsRefused() throws Exception {
        String bundled;
        try (var in = PqcStandards.class.getResourceAsStream("/pqc/standards.yml")) {
            bundled = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (String id : java.util.List.of("a".repeat(65), "CNSA 2.0 (web)")) {
            String yaml = bundled.replace("- id: cnsa-2.0-web", "- id: \"" + id + "\"");
            assertThatThrownBy(() -> PqcStandards.read(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8))))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining(id);
        }
        String longest = "a".repeat(64);
        String yaml = bundled.replace("- id: cnsa-2.0-web", "- id: " + longest);
        assertThat(PqcStandards.read(new ByteArrayInputStream(yaml.getBytes(StandardCharsets.UTF_8))).framework(longest)).isPresent();
    }
}
