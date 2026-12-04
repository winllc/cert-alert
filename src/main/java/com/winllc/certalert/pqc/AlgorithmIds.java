package com.winllc.certalert.pqc;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Says what a certificate's key and signature algorithms are, from their OIDs where the
 * certificate gave them and from the names the provider used where only the name was kept.
 *
 * <p>The post-quantum and composite OIDs come from the standards file ({@link PqcStandards});
 * the classical ones from Bouncy Castle's own constants. Names are the fallback for what was
 * cached before the OIDs were: the JDK spells an algorithm it does not know as its OID, so a
 * name that looks like an OID is read as one.
 */
final class AlgorithmIds {

    /** What an algorithm is, as far as a quantum computer is concerned. */
    enum Kind {
        /** ML-DSA, SLH-DSA, ML-KEM. */
        PQ,
        /** A post-quantum and a traditional algorithm together. */
        COMPOSITE,
        /** RSA, elliptic curve, EdDSA, DSA, DH. */
        CLASSICAL,
        UNKNOWN
    }

    /**
     * @param family RSA, EC, EdDSA, DSA, DH, ML-DSA, SLH-DSA, ML-KEM, Composite ML-DSA
     * @param label what a report shows: {@code RSA 2048}, {@code ML-DSA-65}
     * @param strength classical security strength in bits, where it can be worked out
     * @param pqName the post-quantum parameter set, or for a composite its post-quantum half
     * @param keyEstablishment whether the key can only establish keys (ML-KEM, DH, X25519)
     */
    record Resolved(Kind kind, String family, String label, Integer strength, String pqName, boolean keyEstablishment) {

        static Resolved unknown(String label) {
            return new Resolved(Kind.UNKNOWN, null, label == null ? "Unknown" : label, null, null, false);
        }
    }

    private static final Pattern OID = Pattern.compile("^\\d+(\\.\\d+)+$");

    /** Classical public key OIDs, by family. */
    private static final Map<String, String> KEYS = new HashMap<>();

    /** Classical signature OIDs, by family. */
    private static final Map<String, String> SIGNATURES = new HashMap<>();

    static {
        key(PKCSObjectIdentifiers.rsaEncryption, "RSA");
        key(PKCSObjectIdentifiers.id_RSASSA_PSS, "RSA");
        key(PKCSObjectIdentifiers.id_RSAES_OAEP, "RSA");
        key(X9ObjectIdentifiers.id_ecPublicKey, "EC");
        key(X9ObjectIdentifiers.id_dsa, "DSA");
        key(X9ObjectIdentifiers.dhpublicnumber, "DH");
        key(PKCSObjectIdentifiers.dhKeyAgreement, "DH");
        key(EdECObjectIdentifiers.id_Ed25519, "EdDSA");
        key(EdECObjectIdentifiers.id_Ed448, "EdDSA");
        key(EdECObjectIdentifiers.id_X25519, "EC");
        key(EdECObjectIdentifiers.id_X448, "EC");

        for (ASN1ObjectIdentifier oid : new ASN1ObjectIdentifier[] {
                PKCSObjectIdentifiers.md2WithRSAEncryption, PKCSObjectIdentifiers.md5WithRSAEncryption,
                PKCSObjectIdentifiers.sha1WithRSAEncryption, PKCSObjectIdentifiers.sha224WithRSAEncryption,
                PKCSObjectIdentifiers.sha256WithRSAEncryption, PKCSObjectIdentifiers.sha384WithRSAEncryption,
                PKCSObjectIdentifiers.sha512WithRSAEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS,
                NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_224, NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_256,
                NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_384, NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_512}) {
            SIGNATURES.put(oid.getId(), "RSA");
        }
        for (ASN1ObjectIdentifier oid : new ASN1ObjectIdentifier[] {
                X9ObjectIdentifiers.ecdsa_with_SHA1, X9ObjectIdentifiers.ecdsa_with_SHA224, X9ObjectIdentifiers.ecdsa_with_SHA256,
                X9ObjectIdentifiers.ecdsa_with_SHA384, X9ObjectIdentifiers.ecdsa_with_SHA512,
                NISTObjectIdentifiers.id_ecdsa_with_sha3_224, NISTObjectIdentifiers.id_ecdsa_with_sha3_256,
                NISTObjectIdentifiers.id_ecdsa_with_sha3_384, NISTObjectIdentifiers.id_ecdsa_with_sha3_512}) {
            SIGNATURES.put(oid.getId(), "ECDSA");
        }
        for (ASN1ObjectIdentifier oid : new ASN1ObjectIdentifier[] {
                X9ObjectIdentifiers.id_dsa_with_sha1, NISTObjectIdentifiers.dsa_with_sha224, NISTObjectIdentifiers.dsa_with_sha256,
                NISTObjectIdentifiers.dsa_with_sha384, NISTObjectIdentifiers.dsa_with_sha512,
                NISTObjectIdentifiers.id_dsa_with_sha3_224, NISTObjectIdentifiers.id_dsa_with_sha3_256,
                NISTObjectIdentifiers.id_dsa_with_sha3_384, NISTObjectIdentifiers.id_dsa_with_sha3_512}) {
            SIGNATURES.put(oid.getId(), "DSA");
        }
        SIGNATURES.put(EdECObjectIdentifiers.id_Ed25519.getId(), "EdDSA");
        SIGNATURES.put(EdECObjectIdentifiers.id_Ed448.getId(), "EdDSA");
    }

    private static void key(ASN1ObjectIdentifier oid, String family) {
        KEYS.put(oid.getId(), family);
    }

    private AlgorithmIds() {}

    static boolean looksLikeOid(String value) {
        return value != null && OID.matcher(value.trim()).matches();
    }

    /**
     * The subject public key.
     *
     * @param size bits as cached: the modulus for RSA, DSA and DH, the field size for EC
     */
    static Resolved key(PqcStandards standards, String oid, String name, Integer size) {
        String id = oid != null ? oid : looksLikeOid(name) ? name.trim() : null;
        if (id != null) {
            var pq = standards.algorithm(id);
            if (pq.isPresent()) {
                return postQuantum(pq.get());
            }
            String family = KEYS.get(id);
            if (family != null) {
                return classical(standards, family, curveOf(id), size);
            }
        }
        if (name == null || name.isBlank() || looksLikeOid(name)) {
            return Resolved.unknown(name);
        }
        var pq = standards.algorithmNamed(name);
        if (pq.isPresent()) {
            return postQuantum(pq.get());
        }
        String upper = name.trim().toUpperCase(Locale.ROOT);
        // A provider that knows the family but not the parameter set (an older cache row, or
        // a JDK naming the key "ML-DSA"): post-quantum, its strength unknown.
        for (String family : List.of("ML-DSA", "SLH-DSA", "ML-KEM")) {
            if (upper.equals(family) || upper.equals(family.replace("-", ""))) {
                return new Resolved(Kind.PQ, family, family, null, family, family.equals("ML-KEM"));
            }
        }
        return switch (upper) {
            case "RSA", "RSASSA-PSS", "RSAES-OAEP" -> classical(standards, "RSA", null, size);
            case "EC", "ECDSA", "ECDH" -> classical(standards, "EC", null, size);
            case "ED25519" -> classical(standards, "EdDSA", "Ed25519", size);
            case "ED448" -> classical(standards, "EdDSA", "Ed448", size);
            case "EDDSA" -> classical(standards, "EdDSA", null, size);
            case "XDH", "X25519", "X448" -> classical(standards, "EC", upper.equals("XDH") ? null : upper, size);
            case "DSA" -> classical(standards, "DSA", null, size);
            case "DH", "DIFFIEHELLMAN" -> classical(standards, "DH", null, size);
            default -> Resolved.unknown(name);
        };
    }

    /** The certificate's signature, which is its issuer's key at work. */
    static Resolved signature(PqcStandards standards, String oid, String name) {
        String id = oid != null ? oid : looksLikeOid(name) ? name.trim() : null;
        if (id != null) {
            var pq = standards.algorithm(id);
            if (pq.isPresent()) {
                return postQuantum(pq.get());
            }
            String family = SIGNATURES.get(id);
            if (family != null) {
                return new Resolved(Kind.CLASSICAL, family, signatureLabel(family, name), null, null, false);
            }
        }
        if (name == null || name.isBlank() || looksLikeOid(name)) {
            return Resolved.unknown(name);
        }
        var pq = standards.algorithmNamed(name);
        if (pq.isPresent()) {
            return postQuantum(pq.get());
        }
        String upper = name.toUpperCase(Locale.ROOT);
        if (upper.startsWith("ML-DSA") || upper.startsWith("MLDSA") || upper.startsWith("SLH-DSA") || upper.startsWith("SLHDSA")) {
            return new Resolved(Kind.PQ, upper.startsWith("S") ? "SLH-DSA" : "ML-DSA", name, null, name, false);
        }
        if (upper.contains("ECDSA")) {
            return new Resolved(Kind.CLASSICAL, "ECDSA", name, null, null, false);
        }
        if (upper.contains("RSA")) {
            return new Resolved(Kind.CLASSICAL, "RSA", name, null, null, false);
        }
        if (upper.contains("ED25519") || upper.contains("ED448") || upper.equals("EDDSA")) {
            return new Resolved(Kind.CLASSICAL, "EdDSA", name, null, null, false);
        }
        if (upper.contains("DSA")) {
            return new Resolved(Kind.CLASSICAL, "DSA", name, null, null, false);
        }
        return Resolved.unknown(name);
    }

    private static Resolved postQuantum(PqcStandards.Algorithm algorithm) {
        if (algorithm.composite()) {
            return new Resolved(Kind.COMPOSITE, algorithm.family(), algorithm.name(), null, algorithm.pq(), false);
        }
        return new Resolved(
                Kind.PQ,
                algorithm.family(),
                algorithm.name(),
                algorithm.strength(),
                algorithm.name(),
                algorithm.kind() == PqcStandards.AlgorithmKind.KEM);
    }

    private static Resolved classical(PqcStandards standards, String family, String curve, Integer size) {
        return switch (family) {
            case "RSA", "DSA", "DH" -> new Resolved(
                    Kind.CLASSICAL,
                    family,
                    size == null ? family : family + " " + size,
                    size == null ? null : standards.ifcStrength(size),
                    null,
                    family.equals("DH"));
            case "EdDSA" -> new Resolved(
                    Kind.CLASSICAL,
                    family,
                    curve == null ? "EdDSA" : curve,
                    // Either curve is at least 128 bits (IR 8547 Table 2), which is all a
                    // policy asks of it, when the cached name does not say which.
                    curve == null ? standards.eddsaStrength("Ed25519") : standards.eddsaStrength(curve),
                    null,
                    false);
            default -> {
                boolean montgomery = curve != null && curve.startsWith("X");
                Integer bits = size != null ? size : curve == null ? null : curve.equals("X25519") ? 255 : 448;
                yield new Resolved(
                        Kind.CLASSICAL,
                        "EC",
                        montgomery ? curve : bits == null ? "EC" : "EC " + bits,
                        bits == null ? null : standards.eccStrength(bits),
                        null,
                        montgomery);
            }
        };
    }

    private static String curveOf(String oid) {
        if (EdECObjectIdentifiers.id_Ed25519.getId().equals(oid)) {
            return "Ed25519";
        }
        if (EdECObjectIdentifiers.id_Ed448.getId().equals(oid)) {
            return "Ed448";
        }
        if (EdECObjectIdentifiers.id_X25519.getId().equals(oid)) {
            return "X25519";
        }
        if (EdECObjectIdentifiers.id_X448.getId().equals(oid)) {
            return "X448";
        }
        return null;
    }

    private static String signatureLabel(String family, String name) {
        return name == null || looksLikeOid(name) ? family : name;
    }
}
