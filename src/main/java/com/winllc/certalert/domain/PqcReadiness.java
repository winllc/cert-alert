package com.winllc.certalert.domain;

/**
 * Where a certificate stands against a cryptographically relevant quantum computer, judged by
 * the post-quantum policy in force (see {@code pqc.PqcClassifier}).
 *
 * <p>Ordered worst first, which is the order reports sort by.
 */
public enum PqcReadiness {

    /** Quantum-vulnerable, and the policy's date for leaving it has passed - or its key is too weak for the policy at all. */
    NON_COMPLIANT("Non-compliant", "badge bg-red-lt", "Quantum-vulnerable and already past the policy's deadline, or weaker than the policy accepts at all"),

    /** RSA, elliptic-curve, EdDSA, DSA or DH: what a quantum computer breaks. Still allowed, with a date to move by. */
    VULNERABLE("Quantum-vulnerable", "badge bg-orange-lt", "RSA, elliptic-curve, EdDSA, DSA or DH: still allowed, with a date to migrate by"),

    /** Nothing this recognises: an algorithm worth a look by hand. */
    UNKNOWN("Unknown", "badge bg-secondary-lt", "An algorithm this does not recognise"),

    /**
     * On the way: a composite (post-quantum and traditional) key, a post-quantum key its issuer
     * signed classically, or a post-quantum parameter set the policy does not accept.
     */
    HYBRID("Hybrid / transitional", "status-quiet", "A composite key, a post-quantum key under a classical signature, or a parameter set the policy does not accept"),

    /** A post-quantum key, signed post-quantum, in a parameter set the policy accepts. */
    QUANTUM_SAFE("Quantum-safe", "status-quiet status-valid", "ML-DSA, SLH-DSA or ML-KEM, signed post-quantum, in a parameter set the policy accepts");

    private final String label;
    private final String style;
    private final String description;

    PqcReadiness(String label, String style, String description) {
        this.label = label;
        this.style = style;
        this.description = description;
    }

    public String label() {
        return label;
    }

    /**
     * The classes the label is drawn with, as the rest of the application draws a status:
     * what needs attention is a tinted badge, what does not is quiet text with a dot. The
     * label is always written, so neither colour nor dot is the only thing that says it.
     */
    public String style() {
        return style;
    }

    public String description() {
        return description;
    }

    /** Whether something has to be done about it. */
    public boolean needsAction() {
        return this == NON_COMPLIANT || this == VULNERABLE;
    }
}
