package com.winllc.certalert.domain;

/**
 * Where a certificate stands against a cryptographically relevant quantum computer, judged by
 * the post-quantum policy in force (see {@code pqc.PqcClassifier}).
 *
 * <p>Ordered worst first, which is the order reports sort by.
 */
public enum PqcReadiness {

    /** Quantum-vulnerable, and the policy's date for leaving it has passed - or its key is too weak for the policy at all. */
    NON_COMPLIANT("Non-compliant", "bg-red-lt", "Quantum-vulnerable and already past the policy's deadline, or weaker than the policy accepts at all"),

    /** RSA, elliptic-curve, EdDSA, DSA or DH: what a quantum computer breaks. Still allowed, with a date to move by. */
    VULNERABLE("Quantum-vulnerable", "bg-orange-lt", "RSA, elliptic-curve, EdDSA, DSA or DH: still allowed, with a date to migrate by"),

    /** Nothing this recognises: an algorithm worth a look by hand. */
    UNKNOWN("Unknown", "bg-secondary-lt", "An algorithm this does not recognise"),

    /**
     * On the way: a composite (post-quantum and traditional) key, a post-quantum key its issuer
     * signed classically, or a post-quantum parameter set the policy does not accept.
     */
    HYBRID("Hybrid / transitional", "bg-yellow-lt", "A composite key, a post-quantum key under a classical signature, or a parameter set the policy does not accept"),

    /** A post-quantum key, signed post-quantum, in a parameter set the policy accepts. */
    QUANTUM_SAFE("Quantum-safe", "bg-green-lt", "ML-DSA, SLH-DSA or ML-KEM, signed post-quantum, in a parameter set the policy accepts");

    private final String label;
    private final String badge;
    private final String description;

    PqcReadiness(String label, String badge, String description) {
        this.label = label;
        this.badge = badge;
        this.description = description;
    }

    public String label() {
        return label;
    }

    /** The Tabler class the badge is drawn with; the label is always written beside it. */
    public String badge() {
        return badge;
    }

    public String description() {
        return description;
    }

    /** Whether something has to be done about it. */
    public boolean needsAction() {
        return this == NON_COMPLIANT || this == VULNERABLE;
    }
}
