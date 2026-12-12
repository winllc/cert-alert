package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.PqcReadiness;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.SequenceGenerator;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * What one post-quantum TLS test of a server's endpoint found. Kept as history, unlike the
 * endpoint probe's answer: whether a server has moved to post-quantum key exchange is a thing
 * that changes slowly and is reported on, and the trend is the point.
 */
@Entity
@Table(name = "pqc_endpoint_test")
public class PqcEndpointTest {

    /** The verdict against the policy. */
    public enum Outcome {
        PASS("Pass", "status-quiet status-valid"),
        PARTIAL("Partial", "badge bg-yellow-lt"),
        FAIL("Fail", "badge bg-red-lt"),
        /** The endpoint could not be tested: unreachable, or refused by the address rules. */
        ERROR("Not tested", "badge bg-secondary-lt");

        private final String label;
        private final String style;

        Outcome(String label, String style) {
            this.label = label;
            this.style = style;
        }

        public String label() {
            return label;
        }

        /** A pass is quiet text with a dot; anything else a tinted badge. */
        public String style() {
            return style;
        }
    }

    /** Room for the checks' JSON whole, each check bounded (PqcEndpointTestService); see V48. */
    private static final int CHECKS_LENGTH = 100_000;

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "pqc_endpoint_test_seq")
    @SequenceGenerator(name = "pqc_endpoint_test_seq", sequenceName = "pqc_endpoint_test_seq", allocationSize = 50)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "server_id", nullable = false, foreignKey = @ForeignKey(name = "fk_pqc_endpoint_test_server"))
    private DirectoryServer server;

    @Column(nullable = false, length = 255)
    private String host;

    @Column(nullable = false)
    private int port;

    @Column(name = "tested_at", nullable = false)
    private Instant testedAt;

    @Column(name = "tested_by", length = 320)
    private String testedBy;

    @Column(nullable = false, length = 64)
    private String framework;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Outcome outcome;

    @Column(length = 500)
    private String summary;

    @Column(length = 500)
    private String error;

    private Boolean tls13;

    @Column(name = "classical_accepted")
    private Boolean classicalAccepted;

    @Column(name = "tls12_accepted")
    private Boolean tls12Accepted;

    /** The group chosen when post-quantum groups were offered first. */
    @Column(name = "preferred_group")
    private Integer preferredGroup;

    /** Codepoints, comma separated. */
    @Column(name = "groups_supported", length = 200)
    private String groupsSupported;

    @Column(name = "groups_refused", length = 200)
    private String groupsRefused;

    @Column(name = "certificate_key", length = 100)
    private String certificateKey;

    @Column(name = "certificate_signature", length = 100)
    private String certificateSignature;

    @Enumerated(EnumType.STRING)
    @Column(name = "certificate_readiness", length = 16)
    private PqcReadiness certificateReadiness;

    /** The served chain, one certificate a line: subject, key, signature. */
    @Column(length = 2000)
    private String chain;

    /** Each check as JSON: id, label, outcome, explanation. */
    @Column(length = CHECKS_LENGTH)
    private String checks;

    protected PqcEndpointTest() {}

    public PqcEndpointTest(DirectoryServer server, String host, int port, Instant testedAt, String testedBy, String framework) {
        this.server = server;
        this.host = truncate(host, 255);
        this.port = port;
        this.testedAt = testedAt;
        this.testedBy = truncate(testedBy, 320);
        this.framework = framework;
        this.outcome = Outcome.ERROR;
    }

    public void failed(String error) {
        this.outcome = Outcome.ERROR;
        this.error = truncate(error, 500);
        this.summary = truncate(error, 500);
    }

    public void found(
            Outcome outcome,
            String summary,
            Boolean tls13,
            Boolean classicalAccepted,
            Boolean tls12Accepted,
            Integer preferredGroup,
            String groupsSupported,
            String groupsRefused,
            String certificateKey,
            String certificateSignature,
            PqcReadiness certificateReadiness,
            String chain,
            String checks) {
        this.outcome = outcome;
        this.summary = truncate(summary, 500);
        this.tls13 = tls13;
        this.classicalAccepted = classicalAccepted;
        this.tls12Accepted = tls12Accepted;
        this.preferredGroup = preferredGroup;
        this.groupsSupported = truncate(groupsSupported, 200);
        this.groupsRefused = truncate(groupsRefused, 200);
        this.certificateKey = truncate(certificateKey, 100);
        this.certificateSignature = truncate(certificateSignature, 100);
        this.certificateReadiness = certificateReadiness;
        this.chain = truncate(chain, 2000);
        // Never cut: a list cut mid-JSON reads back as no checks at all. One too long to keep
        // - which the bound on each check leaves no room for - is not kept.
        this.checks = checks == null || checks.length() <= CHECKS_LENGTH ? checks : null;
    }

    private static String truncate(String value, int length) {
        if (value == null) {
            return null;
        }
        return value.length() <= length ? value : value.substring(0, length - 3) + "...";
    }

    public Long getId() {
        return id;
    }

    public DirectoryServer getServer() {
        return server;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public Instant getTestedAt() {
        return testedAt;
    }

    public String getTestedBy() {
        return testedBy;
    }

    public String getFramework() {
        return framework;
    }

    public Outcome getOutcome() {
        return outcome;
    }

    public String getSummary() {
        return summary;
    }

    public String getError() {
        return error;
    }

    public Boolean getTls13() {
        return tls13;
    }

    public Boolean getClassicalAccepted() {
        return classicalAccepted;
    }

    public Boolean getTls12Accepted() {
        return tls12Accepted;
    }

    public Integer getPreferredGroup() {
        return preferredGroup;
    }

    public String getGroupsSupported() {
        return groupsSupported;
    }

    public String getGroupsRefused() {
        return groupsRefused;
    }

    public String getCertificateKey() {
        return certificateKey;
    }

    public String getCertificateSignature() {
        return certificateSignature;
    }

    public PqcReadiness getCertificateReadiness() {
        return certificateReadiness;
    }

    public String getChain() {
        return chain;
    }

    public String getChecks() {
        return checks;
    }
}
