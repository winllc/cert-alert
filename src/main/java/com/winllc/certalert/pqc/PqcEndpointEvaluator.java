package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Judges what the TLS test found against the policy in force: one check per question, each
 * with an outcome and a plain explanation, and an overall pass, partial or fail.
 *
 * <ul>
 *   <li><b>Fail</b> where any check fails: no TLS 1.3, no post-quantum key exchange at all, a
 *       certificate the policy already disallows, or something the policy disallows for TLS
 *       still accepted after its date.
 *   <li><b>Partial</b> where nothing fails but something falls short: post-quantum groups
 *       supported but not preferred, only groups the framework counts as transitional, or a
 *       certificate that is still quantum-vulnerable - which, today, is most of them.
 *   <li><b>Pass</b> otherwise.
 * </ul>
 *
 * <p>No I/O, so it is tested with canned findings.
 */
public final class PqcEndpointEvaluator {

    /** How one check came out. */
    public enum CheckOutcome {
        PASS("Pass"), WARN("Falls short"), FAIL("Fail"), INFO("Note");

        private final String label;

        CheckOutcome(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public record Check(String id, String label, CheckOutcome outcome, String explanation) {}

    /**
     * What the served chain classified as.
     *
     * @param subject the certificate's subject
     */
    public record ChainEntry(String subject, PqcClassifier.Classification classification) {}

    public record Verdict(PqcEndpointTest.Outcome outcome, List<Check> checks, String summary) {}

    /** The most of a DN a check quotes, in characters. */
    private static final int SUBJECT_TEXT = 300;

    private PqcEndpointEvaluator() {}

    /**
     * @param chain the served chain, leaf first, classified; empty where it could not be read
     * @param chainError why it could not, or null
     */
    public static Verdict evaluate(
            PqTlsProbe.Findings findings, List<ChainEntry> chain, String chainError, PqcPolicy policy, LocalDate today) {
        PqcStandards.Framework framework = policy.framework();
        PqcStandards.TlsPolicy tls = framework.tls();
        List<Check> checks = new ArrayList<>();

        // TLS 1.3
        Optional<PqcStandards.Milestone> tls13Milestone = framework.milestones().stream()
                .filter(m -> m.action() == PqcStandards.Action.REQUIRED && m.scope().tls())
                .findFirst();
        if (findings.tls13()) {
            checks.add(new Check("tls13", "Negotiates TLS 1.3", CheckOutcome.PASS,
                    "The server answered a TLS 1.3 hello with TLS 1.3, which post-quantum key exchange needs."));
        } else {
            checks.add(new Check("tls13", "Negotiates TLS 1.3", CheckOutcome.FAIL,
                    "The server did not answer any TLS 1.3 hello with TLS 1.3, and post-quantum key exchange in TLS "
                            + "needs TLS 1.3." + tls13Milestone.map(m -> " %s: %s by %s.".formatted(framework.name(), m.label(), m.date()))
                                    .orElse("")
                            + (findings.classicalDetail() == null ? "" : " (" + findings.classicalDetail() + ")")));
        }

        // Post-quantum key exchange
        List<String> supported = findings.supported().stream().map(PqcStandards.TlsGroup::name).toList();
        List<String> accepted = supported.stream().filter(tls.accepted()::contains).toList();
        List<String> transitional = supported.stream().filter(name -> !tls.accepted().contains(name)).toList();
        String expects = tls.accepted().isEmpty() ? "" : " %s expects %s%s.".formatted(
                framework.name(), String.join(" or ", tls.accepted()),
                tls.status() == PqcStandards.Status.VERIFIED ? "" : " (" + tls.status().label().toLowerCase() + ")");
        if (!accepted.isEmpty()) {
            checks.add(new Check("pq-key-exchange", "Post-quantum key exchange", CheckOutcome.PASS,
                    "Completes the first step of a handshake with %s, each offered on its own.".formatted(String.join(", ", accepted))
                            + (transitional.isEmpty() ? "" : " Also %s.".formatted(String.join(", ", transitional)))));
        } else if (!supported.isEmpty()) {
            checks.add(new Check("pq-key-exchange", "Post-quantum key exchange", CheckOutcome.WARN,
                    "Supports %s, which %s counts as transitional.%s".formatted(String.join(", ", supported), framework.name(), expects)));
        } else {
            checks.add(new Check("pq-key-exchange", "Post-quantum key exchange", CheckOutcome.FAIL,
                    "Refused every post-quantum group it was offered on its own (%s): its key exchange is classical, so "
                            .formatted(findings.groups().stream().map(r -> r.group().name()).reduce((a, b) -> a + ", " + b).orElse("none"))
                            + "traffic recorded today can be decrypted once a quantum computer can break it (\"harvest now, decrypt later\")." + expects));
        }

        // Preference
        if (supported.isEmpty()) {
            checks.add(new Check("pq-preferred", "Prefers post-quantum", CheckOutcome.INFO,
                    "Not applicable: the server supports no post-quantum group."));
        } else {
            String preferred = groupName(policy, findings.preferredGroup());
            String browser = groupName(policy, findings.browserGroup());
            if (findings.preferredGroup() != null && isPostQuantum(policy, findings.preferredGroup())) {
                checks.add(new Check("pq-preferred", "Prefers post-quantum", CheckOutcome.PASS,
                        (findings.preferredByRetry()
                                ? "Offered post-quantum groups first with only an x25519 key share, the server asked for %s "
                                        + "with a HelloRetryRequest, choosing it over the share it already had."
                                : "Offered post-quantum groups first, the server chose %s.").formatted(preferred)));
            } else if (findings.browserGroup() != null && isPostQuantum(policy, findings.browserGroup())) {
                checks.add(new Check("pq-preferred", "Prefers post-quantum", CheckOutcome.WARN,
                        ("Takes %s when the client sends a share for it, as current browsers do, but given only an x25519 "
                                + "share it settled for %s rather than asking for a post-quantum one: a client that does "
                                + "not lead with a post-quantum share gets classical key exchange.").formatted(browser, preferred)));
            } else {
                checks.add(new Check("pq-preferred", "Prefers post-quantum", CheckOutcome.WARN,
                        "Supports post-quantum groups but chose %s when offered them first%s.".formatted(
                                preferred == null ? "nothing" : preferred,
                                browser == null ? "" : ", and %s when sent an X25519MLKEM768 share".formatted(browser))));
            }
        }

        // Classical-only key exchange and TLS 1.2
        Optional<PqcStandards.Milestone> tlsDisallowed = framework.milestones().stream()
                .filter(m -> m.action() == PqcStandards.Action.DISALLOWED && m.scope().tls()
                        && m.appliesTo().contains(PqcStandards.Applies.CLASSICAL)
                        && m.use() != PqcStandards.Use.SIGNATURE)
                .filter(m -> m.date().isBefore(today))
                .findFirst();
        Optional<PqcStandards.Milestone> tlsDeadline = framework.milestones().stream()
                .filter(m -> m.binding() && m.scope().tls() && m.appliesTo().contains(PqcStandards.Applies.CLASSICAL)
                        && m.use() != PqcStandards.Use.SIGNATURE && !m.date().isBefore(today))
                .findFirst();
        String allowedUntil = tlsDeadline
                .map(m -> " %s allows it until %s (%s).".formatted(framework.name(), m.date(), m.label()))
                .orElse(" %s sets no date for refusing it.".formatted(framework.name()));
        if (findings.classicalAccepted()) {
            String what = "Still completes the first step of a handshake offering only classical groups (it chose %s)."
                    .formatted(groupName(policy, findings.classicalGroup()));
            checks.add(tlsDisallowed
                    .map(m -> new Check("classical-only", "Classical-only key exchange", CheckOutcome.FAIL,
                            what + " %s disallows it after %s.".formatted(framework.name(), m.date())))
                    .orElseGet(() -> new Check("classical-only", "Classical-only key exchange", CheckOutcome.INFO,
                            what + " That keeps older clients working;" + allowedUntil)));
        } else if (findings.tls13()) {
            checks.add(new Check("classical-only", "Classical-only key exchange", CheckOutcome.PASS,
                    "Refuses a TLS 1.3 handshake that offers only classical groups."));
        }
        if (findings.tls12Accepted()) {
            String what = "Still answers a TLS 1.2 hello, and every TLS 1.2 key exchange is classical.";
            checks.add(tlsDisallowed
                    .map(m -> new Check("tls12", "TLS 1.2", CheckOutcome.FAIL,
                            what + " %s disallows classical key exchange after %s.".formatted(framework.name(), m.date())))
                    .orElseGet(() -> new Check("tls12", "TLS 1.2", CheckOutcome.INFO, what + allowedUntil)));
        } else {
            checks.add(new Check("tls12", "TLS 1.2", CheckOutcome.PASS, "Does not answer a hello offering TLS 1.2 alone."));
        }

        // Certificate
        if (chain.isEmpty()) {
            checks.add(new Check("certificate", "Certificate", CheckOutcome.INFO,
                    "The served certificate could not be read%s, so it is not judged here.".formatted(
                            chainError == null ? "" : ": " + chainError)));
        } else {
            PqcClassifier.Classification leaf = chain.getFirst().classification();
            CheckOutcome outcome = switch (leaf.readiness()) {
                case QUANTUM_SAFE -> CheckOutcome.PASS;
                case NON_COMPLIANT -> CheckOutcome.FAIL;
                default -> CheckOutcome.WARN;
            };
            StringBuilder text = new StringBuilder(leaf.readiness().label()).append(": ").append(leaf.reason());
            chain.stream().skip(1)
                    .filter(entry -> entry.classification().readiness() != PqcReadiness.QUANTUM_SAFE)
                    .findFirst()
                    .ifPresent(issuer -> text.append(" Its issuer, %s, is %s (%s).".formatted(
                            // As long as the served chain makes it. Cut here, the sentence
                            // still ends by saying what the issuer is.
                            clip(issuer.subject(), SUBJECT_TEXT), issuer.classification().readiness().label().toLowerCase(),
                            issuer.classification().keyLabel())));
            if (outcome == CheckOutcome.PASS && chain.stream().skip(1)
                    .anyMatch(entry -> entry.classification().readiness().needsAction())) {
                outcome = CheckOutcome.WARN;
            }
            checks.add(new Check("certificate", "Certificate", outcome, text.toString()));
        }

        PqcEndpointTest.Outcome overall = checks.stream().anyMatch(c -> c.outcome() == CheckOutcome.FAIL)
                ? PqcEndpointTest.Outcome.FAIL
                : checks.stream().anyMatch(c -> c.outcome() == CheckOutcome.WARN)
                        ? PqcEndpointTest.Outcome.PARTIAL
                        : PqcEndpointTest.Outcome.PASS;
        return new Verdict(overall, List.copyOf(checks), summary(overall, findings, chain, policy));
    }

    private static String summary(
            PqcEndpointTest.Outcome outcome, PqTlsProbe.Findings findings, List<ChainEntry> chain, PqcPolicy policy) {
        List<String> parts = new ArrayList<>();
        parts.add(findings.tls13() ? "TLS 1.3" : "no TLS 1.3");
        List<String> supported = findings.supported().stream().map(PqcStandards.TlsGroup::name).toList();
        parts.add(supported.isEmpty() ? "no post-quantum key exchange" : "post-quantum " + String.join(", ", supported));
        if (findings.preferredGroup() != null) {
            parts.add("chose " + groupName(policy, findings.preferredGroup()) + " when offered post-quantum first");
        }
        if (!chain.isEmpty()) {
            PqcClassifier.Classification leaf = chain.getFirst().classification();
            parts.add("certificate " + leaf.keyLabel() + " " + leaf.readiness().label().toLowerCase());
        }
        return outcome.label() + ": " + String.join("; ", parts);
    }

    private static String clip(String text, int length) {
        return text == null || text.length() <= length ? text : text.substring(0, length - 3) + "...";
    }

    static String groupName(PqcPolicy policy, Integer code) {
        if (code == null) {
            return null;
        }
        return policy.standards().group(code).map(PqcStandards.TlsGroup::display).orElse("group 0x%04X".formatted(code));
    }

    static boolean isPostQuantum(PqcPolicy policy, Integer code) {
        return code != null && policy.standards().group(code).map(PqcStandards.TlsGroup::quantumSafe).orElse(false);
    }
}
