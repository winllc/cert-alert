package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CertificateUse;
import com.winllc.certalert.domain.PqcReadiness;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Decides a certificate's post-quantum standing.
 *
 * <p>Two questions, in this order. What are its algorithms - the subject's key, and the
 * signature its issuer put on it - as a quantum computer sees them: post-quantum, composite,
 * classical, or not recognised. Then what the policy in force says about that, on the given
 * day: a classical key is quantum-vulnerable with a date to move by until the policy's
 * disallowance date passes, and non-compliant after; one too weak for the policy at all is
 * non-compliant now.
 *
 * <p>The key decides more than the signature does. The key is what an attacker with a quantum
 * computer recovers, so a classical key under a post-quantum signature is still vulnerable.
 * A post-quantum key under a classical signature is transitional: the key is right, and the
 * chain above it is only as strong as the signature its issuer made.
 *
 * <p>No state, no I/O: the same facts and policy give the same answer, which is what lets the
 * backfill, the sweep and the endpoint test share it.
 */
public final class PqcClassifier {

    /**
     * What is known about a certificate.
     *
     * @param keyOid the subjectPublicKeyInfo algorithm, where the certificate was read with it
     * @param keyAlgorithm the provider's name for the key, which is all an older cached row has
     * @param keySize as cached: the modulus for RSA, DSA and DH, the field size for EC
     */
    public record Facts(
            String keyOid,
            String keyAlgorithm,
            Integer keySize,
            String signatureOid,
            String signatureAlgorithm,
            CertificateUse use,
            Instant notAfter) {}

    /**
     * The verdict.
     *
     * @param keyLabel the key as a report groups it: {@code RSA 2048}, {@code ML-DSA-65}
     * @param signatureLabel the signature's family or parameter set: {@code RSA}, {@code ML-DSA-87}
     * @param migrateBy the next date the policy sets for moving off what it is on; null when
     *     nothing is due, or when it is already non-compliant
     * @param milestone the id of that milestone, or of the one it is non-compliant under
     */
    public record Classification(
            PqcReadiness readiness,
            String keyLabel,
            String signatureLabel,
            String reason,
            LocalDate migrateBy,
            String milestone) {}

    /**
     * Bumped when a change here gives a certificate a different answer from the same facts and
     * policy, so that every certificate is classified again (see {@link PqcPolicy#key}). The
     * standards file has its own revision; this is the code's.
     *
     * <p>2: the signature is held to the policy for every post-quantum key, and an unrecognised
     * one is never quantum-safe (PQX-3).
     */
    public static final int RULES = 2;

    private PqcClassifier() {}

    /** A post-quantum or composite signature whose post-quantum part the policy does not accept. */
    private static boolean signatureUnapproved(AlgorithmIds.Resolved signature, PqcStandards.Framework framework) {
        boolean postQuantum = signature.kind() == AlgorithmIds.Kind.PQ || signature.kind() == AlgorithmIds.Kind.COMPOSITE;
        return postQuantum && signature.pqName() != null && !framework.approves(signature.pqName());
    }

    public static Classification classify(Facts facts, PqcPolicy policy, LocalDate today) {
        PqcStandards standards = policy.standards();
        PqcStandards.Framework framework = policy.framework();
        AlgorithmIds.Resolved key = AlgorithmIds.key(standards, facts.keyOid(), facts.keyAlgorithm(), facts.keySize());
        AlgorithmIds.Resolved signature =
                AlgorithmIds.signature(standards, facts.signatureOid(), facts.signatureAlgorithm());
        String signatureLabel = signature.kind() == AlgorithmIds.Kind.PQ || signature.kind() == AlgorithmIds.Kind.COMPOSITE
                ? signature.label()
                : signature.family() == null ? signature.label() : signature.family();

        if (key.kind() == AlgorithmIds.Kind.UNKNOWN) {
            return new Classification(
                    PqcReadiness.UNKNOWN, key.label(), signatureLabel,
                    "The key algorithm (%s) is not one this recognises, so its standing cannot be judged; check it by hand."
                            .formatted(key.label()),
                    null, null);
        }

        // What the policy's milestones are about: which of them apply to this certificate.
        PqcStandards.Applies category;
        String what;
        if (key.kind() == AlgorithmIds.Kind.CLASSICAL) {
            String weakness = weakness(key, framework);
            if (weakness != null) {
                return new Classification(PqcReadiness.NON_COMPLIANT, key.label(), signatureLabel, weakness, null, "minimum");
            }
            category = PqcStandards.Applies.CLASSICAL;
            what = "%s is quantum-vulnerable".formatted(described(key));
        } else if (key.kind() == AlgorithmIds.Kind.COMPOSITE) {
            category = PqcStandards.Applies.TRANSITIONAL;
            what = "%s is a composite key: post-quantum and traditional together".formatted(key.label());
        } else if (signature.kind() == AlgorithmIds.Kind.CLASSICAL) {
            category = PqcStandards.Applies.TRANSITIONAL;
            what = "%s is post-quantum, but its issuer signed it with %s, which is quantum-vulnerable"
                    .formatted(key.label(), signature.family());
        } else if (!framework.approves(key.pqName())) {
            category = PqcStandards.Applies.PQ_UNAPPROVED;
            what = "%s is post-quantum, but %s accepts only %s".formatted(
                    key.label(), framework.name(), String.join(" and ", framework.approvedPq()));
        } else if (signatureUnapproved(signature, framework)) {
            // The signature is held to the policy whatever the key is - an ML-KEM key
            // included - and a composite by its post-quantum half (PQX-3).
            category = PqcStandards.Applies.PQ_UNAPPROVED;
            what = "%s is post-quantum, but its issuer signed it with %s, and %s accepts only %s".formatted(
                    key.label(), signature.label(), framework.name(), String.join(" and ", framework.approvedPq()));
        } else if (signature.kind() == AlgorithmIds.Kind.UNKNOWN) {
            // Quantum-safe means signed post-quantum; a signature this cannot name is not
            // shown to be (PQX-3).
            return new Classification(
                    PqcReadiness.UNKNOWN, key.label(), signatureLabel,
                    ("%s is a post-quantum key %s accepts, but its signature (%s) is not one this recognises, "
                            + "so its standing cannot be judged; check it by hand.")
                            .formatted(key.label(), framework.name(), signature.label()),
                    null, null);
        } else {
            String signed = signature.kind() == AlgorithmIds.Kind.COMPOSITE
                    ? ", under a composite signature (%s)".formatted(signature.label())
                    : ", signed with %s".formatted(signature.label());
            return new Classification(
                    PqcReadiness.QUANTUM_SAFE, key.label(), signatureLabel,
                    "%s is a post-quantum key%s. %s accepts it.".formatted(key.label(), signed, framework.name()),
                    null, null);
        }

        PqcStandards.Use use = useOf(facts.use(), key);
        List<PqcStandards.Milestone> applicable = new ArrayList<>();
        for (PqcStandards.Milestone milestone : framework.milestones()) {
            if (milestone.binding() && milestone.scope().certificates() && milestone.appliesTo().contains(category)
                    && matches(milestone.use(), use)) {
                applicable.add(milestone);
            }
        }

        PqcReadiness readiness = category == PqcStandards.Applies.CLASSICAL ? PqcReadiness.VULNERABLE : PqcReadiness.HYBRID;
        PqcStandards.Milestone disallowedSince = null;
        PqcStandards.Milestone deprecatedSince = null;
        PqcStandards.Milestone next = null;
        for (PqcStandards.Milestone milestone : applicable) {
            if (milestone.date().isBefore(today)) {
                if (milestone.action() == PqcStandards.Action.DISALLOWED) {
                    disallowedSince = disallowedSince == null ? milestone : disallowedSince;
                } else {
                    deprecatedSince = milestone;
                }
            } else if (next == null) {
                next = milestone;
            }
        }

        StringBuilder reason = new StringBuilder(what).append('.');
        if (disallowedSince != null) {
            reason.append(" %s disallows it after %s (%s), so it is non-compliant now."
                    .formatted(framework.name(), disallowedSince.date(), disallowedSince.label()));
            return new Classification(PqcReadiness.NON_COMPLIANT, key.label(), signatureLabel, trim(reason),
                    null, disallowedSince.id());
        }
        if (deprecatedSince != null) {
            reason.append(" Deprecated under %s since %s.".formatted(framework.name(), deprecatedSince.date().plusDays(1)));
        }
        if (next == null) {
            reason.append(applicable.isEmpty()
                    ? " %s sets no date for moving off it.".formatted(framework.name())
                    : "");
            return new Classification(readiness, key.label(), signatureLabel, trim(reason), null,
                    deprecatedSince == null ? null : deprecatedSince.id());
        }
        reason.append(" Migrate by %s: %s (%s)."
                .formatted(next.date(), next.label(), framework.name()));
        if (facts.notAfter() != null && facts.notAfter().atOffset(ZoneOffset.UTC).toLocalDate().isBefore(next.date())) {
            reason.append(" It expires on %s, before then, so it is its replacement that has to change."
                    .formatted(facts.notAfter().atOffset(ZoneOffset.UTC).toLocalDate()));
        }
        return new Classification(readiness, key.label(), signatureLabel, trim(reason), next.date(), next.id());
    }

    /**
     * Why a classical key is unacceptable to the framework at any date, or null where it is
     * acceptable for now: below the framework's minimum classical strength, or below a size
     * the framework states for the family.
     */
    private static String weakness(AlgorithmIds.Resolved key, PqcStandards.Framework framework) {
        Integer minimum = framework.minimumClassicalStrength();
        if (minimum != null && key.strength() != null && key.strength() < minimum) {
            return ("%s gives %d bits of classical security, below the %d bits %s accepts at all, "
                    + "so it is non-compliant now whatever the quantum dates.")
                    .formatted(key.label(), key.strength(), minimum, framework.name());
        }
        java.util.Map<String, Integer> sizes = framework.minimumClassical();
        if (!sizes.isEmpty() && key.family() != null) {
            Integer floor = sizes.get(key.family().toUpperCase(Locale.ROOT));
            if (floor == null) {
                return "%s is not among the algorithms %s accepts, so it is non-compliant now."
                        .formatted(key.label(), framework.name());
            }
            Integer size = sizeOf(key.label());
            if (size != null && size < floor) {
                return "%s is smaller than the %d bits %s requires of %s, so it is non-compliant now."
                        .formatted(key.label(), floor, framework.name(), key.family());
            }
        }
        return null;
    }

    /** The key size in a label: {@code RSA 2048}, {@code EC 384}; the Montgomery curves by name. */
    private static Integer sizeOf(String label) {
        if (label.equalsIgnoreCase("X25519")) {
            return 255;
        }
        if (label.equalsIgnoreCase("X448")) {
            return 448;
        }
        int space = label.lastIndexOf(' ');
        if (space < 0) {
            return null;
        }
        try {
            return Integer.valueOf(label.substring(space + 1));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String described(AlgorithmIds.Resolved key) {
        return key.strength() == null ? key.label() : "%s (%d-bit classical strength)".formatted(key.label(), key.strength());
    }

    /** What the key is used for, as a milestone distinguishes it. */
    private static PqcStandards.Use useOf(CertificateUse use, AlgorithmIds.Resolved key) {
        if (key.keyEstablishment()) {
            return PqcStandards.Use.KEY_ESTABLISHMENT;
        }
        if (use == CertificateUse.SIGNING) {
            return PqcStandards.Use.SIGNATURE;
        }
        if (use == CertificateUse.ENCRYPTION) {
            return PqcStandards.Use.KEY_ESTABLISHMENT;
        }
        // Both, neither or unsaid: every milestone that could apply does.
        return PqcStandards.Use.ANY;
    }

    private static boolean matches(PqcStandards.Use milestone, PqcStandards.Use certificate) {
        return milestone == PqcStandards.Use.ANY || certificate == PqcStandards.Use.ANY || milestone == certificate;
    }

    private static String trim(StringBuilder reason) {
        String text = reason.toString().trim();
        return text.length() <= 500 ? text : text.substring(0, 497) + "...";
    }
}
