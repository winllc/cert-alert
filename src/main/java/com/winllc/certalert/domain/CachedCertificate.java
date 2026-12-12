package com.winllc.certalert.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.SequenceGenerator;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Certificate details cached from the directory, so searches and expiry reporting never
 * have to re-parse DER or go back to LDAP.
 *
 * <p>A certificate belongs to exactly one owner: either a user or a server. Both foreign
 * keys are nullable and a database check constraint enforces that precisely one is set.
 * Keeping both kinds in one table means a cross-cutting "every certificate expiring this
 * month" query stays a single scan.
 *
 * <p>Identity is the SHA-256 fingerprint of the DER encoding, which is what lets a sync
 * recognise a certificate it has already cached and leave it untouched.
 */
@Entity
@Table(
        name = "cached_certificate",
        indexes = {
            @Index(name = "idx_cached_certificate_user", columnList = "user_id"),
            @Index(name = "idx_cached_certificate_server", columnList = "server_id"),
            @Index(name = "idx_cached_certificate_not_after", columnList = "not_after"),
            @Index(name = "idx_cached_certificate_status", columnList = "status"),
            @Index(name = "idx_cached_certificate_fingerprint", columnList = "sha256_fingerprint"),
            // For reporting on what the directory is signing with: which entries are still
            // on a weak digest, and which on an undersized key.
            @Index(name = "idx_cached_certificate_hash_algorithm", columnList = "hash_algorithm"),
            @Index(name = "idx_cached_certificate_key", columnList = "key_algorithm, key_size"),
            @Index(name = "idx_cached_certificate_pqc_readiness", columnList = "pqc_readiness")
        })
// Each writer's UPDATE carries the columns it changed and no others (DB-2): the sweep, the
// refresh, the revocation run, the post-quantum walk and the cleanup each own a few, and run
// under different locks. Written whole, whichever committed second put back the other's.
@org.hibernate.annotations.DynamicUpdate
public class CachedCertificate {

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "cached_certificate_seq")
    @SequenceGenerator(
            name = "cached_certificate_seq",
            sequenceName = "cached_certificate_seq",
            allocationSize = 100)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", foreignKey = @ForeignKey(name = "fk_cached_certificate_user"))
    private DirectoryUser user;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "server_id", foreignKey = @ForeignKey(name = "fk_cached_certificate_server"))
    private DirectoryServer server;

    @Column(name = "sha256_fingerprint", nullable = false, length = 64)
    private String sha256Fingerprint;

    @Column(name = "serial_number", length = 100)
    private String serialNumber;

    @Column(name = "subject_dn", length = 1000)
    private String subjectDn;

    @Column(name = "issuer_dn", length = 1000)
    private String issuerDn;

    @Column(name = "not_before")
    private Instant notBefore;

    @Column(name = "not_after")
    private Instant notAfter;

    /** As the provider names it: {@code SHA256withRSA}. Two facts in one string. */
    @Column(name = "signature_algorithm", length = 100)
    private String signatureAlgorithm;

    /**
     * The digest half of that, on its own and canonically spelled - {@code SHA-256} - so a
     * report can group and filter on it without pattern-matching the name. Null where the
     * scheme has no separate digest to name, which is the Ed25519 and Ed448 case.
     */
    @Column(name = "hash_algorithm", length = 32)
    private String hashAlgorithm;

    /** The public key's algorithm: {@code RSA}, {@code EC}, {@code DSA}. */
    @Column(name = "key_algorithm", length = 50)
    private String keyAlgorithm;

    /** Its size in bits: the modulus for RSA and DSA, the field size for EC. */
    @Column(name = "key_size")
    private Integer keySize;

    @Column(name = "subject_alternative_names", length = 2000)
    private String subjectAlternativeNames;

    /**
     * How many names the certificate carries, which is not how many are stored: the list is
     * truncated when it is long, and the count is the honest one from the certificate.
     */
    @Column(name = "san_count")
    private Integer subjectAltNameCount;

    /**
     * What is worrying about those names, as {@link CertificateRisk} names separated by
     * commas, or null where nothing is. A string rather than a table because it is read with
     * the row every time and written once, and because "is there anything" - the question
     * the tables ask - is then a null check.
     */
    @Column(name = "risk_flags", length = 200)
    private String riskFlags;

    /**
     * The key usage extension, as {@link KeyUsage} names separated by commas, or null where
     * the certificate carries no such extension. Stored the same way as the risk flags and
     * for the same reason: read with the row, written once, and the question asked of it -
     * is this the signing one or the encryption one - is answered from the string.
     */
    @Column(name = "key_usage", length = 200)
    private String keyUsage;

    /**
     * Where the certificate says to ask about its revocation: its CRL distribution points,
     * separated by spaces, and its OCSP responder. Cached because they are carried by the
     * certificate and by nothing else, and a check that has to re-read the directory to
     * find out where to ask is a check that reads the directory a hundred thousand times.
     */
    @Column(name = "crl_urls", length = 1000)
    private String crlUrls;

    @Column(name = "ocsp_url", length = 500)
    private String ocspUrl;

    /** Which issuing key signed it, for finding the issuer among several of the same name. */
    @Column(name = "authority_key_id", length = 128)
    private String authorityKeyId;

    @Enumerated(EnumType.STRING)
    @Column(name = "revocation_status", nullable = false, length = 16)
    private RevocationStatus revocationStatus = RevocationStatus.NOT_CHECKED;

    @Enumerated(EnumType.STRING)
    @Column(name = "revocation_method", length = 8)
    private RevocationMethod revocationMethod;

    @Column(name = "revocation_checked_at")
    private Instant revocationCheckedAt;

    /** When the authority says it was revoked, which is not when this noticed. */
    @Column(name = "revoked_at")
    private Instant revokedAt;

    /**
     * When this first found it revoked: set on the change into REVOKED and cleared on the way
     * out. What the certificate cleanup's {@code revoked-after} is measured from, because
     * {@code revocation_checked_at} moves on with every nightly check.
     */
    @Column(name = "revocation_found_at")
    private Instant revocationFoundAt;

    /**
     * When the certificate cleanup last tried to remove it and could not - the entry gone
     * from the directory, or the modify refused. Such rows go to the back of the next run's
     * list, so they cannot fill every run's cap and stop it reaching anything else.
     */
    @Column(name = "cleanup_attempted_at")
    private Instant cleanupAttemptedAt;

    @Column(name = "revocation_reason", length = 64)
    private String revocationReason;

    /** Why the answer is what it is - which responder said so, or why none could. */
    @Column(name = "revocation_detail", length = 500)
    private String revocationDetail;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private CertificateStatus status = CertificateStatus.VALID;

    /**
     * The severity of the last expiry alert raised about it, or null for none. What lets the
     * refresh escalate one alerted as a WARNING once it comes inside the critical threshold,
     * once, without a status change to hang it on.
     */
    @Enumerated(EnumType.STRING)
    @Column(name = "last_alert_severity", length = 16)
    private Severity lastAlertSeverity;

    @Column(name = "cached_at", nullable = false)
    private Instant cachedAt;

    /**
     * The subjectPublicKeyInfo algorithm's OID and the signature algorithm's, as the
     * certificate carries them: what the post-quantum classification is decided from. The
     * names above are the provider's, which for an algorithm it does not know is the OID
     * anyway. Null for what was cached before they were kept, until a sweep sees it again.
     */
    @Column(name = "key_algorithm_oid", length = 64)
    private String keyAlgorithmOid;

    @Column(name = "signature_algorithm_oid", length = 64)
    private String signatureAlgorithmOid;

    /**
     * Its post-quantum standing under the policy named in {@link #pqcPolicy}, and why. Stored
     * rather than worked out on the way to a page, because the tables filter and count by it.
     * Null until it has been classified.
     */
    @Enumerated(EnumType.STRING)
    @Column(name = "pqc_readiness", length = 16)
    private PqcReadiness pqcReadiness;

    /** The key as reports group it: {@code RSA 2048}, {@code ML-DSA-65}. */
    @Column(name = "pqc_key", length = 100)
    private String pqcKey;

    /** The signature's family or parameter set: {@code RSA}, {@code ML-DSA-87}. */
    @Column(name = "pqc_signature", length = 100)
    private String pqcSignature;

    @Column(name = "pqc_reason", length = 500)
    private String pqcReason;

    /** The next date the policy sets for moving off what it is on; null when none is due. */
    @Column(name = "pqc_migrate_by")
    private java.time.LocalDate pqcMigrateBy;

    /** Which of the policy's milestones that date, or its non-compliance, comes from. */
    @Column(name = "pqc_milestone", length = 64)
    private String pqcMilestone;

    /**
     * The policy it was classified under, down to the dates that have passed (see
     * {@code PqcPolicy.key}): one that differs from the current policy's is out of date.
     */
    @Column(name = "pqc_policy", length = 80)
    private String pqcPolicy;

    @Column(name = "pqc_classified_at")
    private Instant pqcClassifiedAt;

    protected CachedCertificate() {
        // for JPA
    }

    public CachedCertificate(
            String sha256Fingerprint,
            String serialNumber,
            String subjectDn,
            String issuerDn,
            Instant notBefore,
            Instant notAfter,
            String signatureAlgorithm,
            String hashAlgorithm,
            String keyAlgorithm,
            Integer keySize,
            String subjectAlternativeNames,
            Instant cachedAt) {
        this.sha256Fingerprint = sha256Fingerprint;
        // Whatever a certificate says, clipped to the column it goes in: anybody who may
        // publish their own certificate decides how long these are, and one that did not
        // fit failed the batch of entries it was swept with.
        this.serialNumber = fit(serialNumber, 100);
        this.subjectDn = fit(subjectDn, 1000);
        this.issuerDn = fit(issuerDn, 1000);
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.signatureAlgorithm = fit(signatureAlgorithm, 100);
        this.hashAlgorithm = fit(hashAlgorithm, 32);
        this.keyAlgorithm = fit(keyAlgorithm, 50);
        this.keySize = keySize;
        this.subjectAlternativeNames = subjectAlternativeNames;
        this.cachedAt = cachedAt;
    }

    void assignTo(DirectoryUser owner) {
        this.user = owner;
        this.server = null;
    }

    void assignTo(DirectoryServer owner) {
        this.server = owner;
        this.user = null;
    }

    /**
     * Refreshes the cached validity state; the status is stored so searches can index it.
     *
     * <p>{@code cachedAt} is when the status was last set, and is written only when it changes
     * (DB-2): stamped on every evaluation, every sweep rewrote every certificate it looked at.
     * It is also how far a status has got - see {@link #evaluationInstant}.
     */
    public void updateStatus(CertificateStatus status, Instant evaluatedAt) {
        if (status != this.status) {
            this.status = status;
            this.cachedAt = evaluatedAt;
        }
        if (!status.isAlertable()) {
            this.lastAlertSeverity = null;
        }
    }

    /**
     * The instant to judge this certificate's status at: {@code now}, or when its status was
     * last set if that is later (DB-1). For one notAfter a status only moves forward in time,
     * so a writer whose clock reading is older than the status already stored - a sweep that
     * read its time before the hourly refresh moved the certificate on - does not move it
     * back, nor alert about it a second time.
     */
    public Instant evaluationInstant(Instant now) {
        return cachedAt != null && cachedAt.isAfter(now) ? cachedAt : now;
    }

    /** That an expiry alert of this severity has been raised about it. */
    public void alerted(Severity severity) {
        this.lastAlertSeverity = severity;
    }

    public Severity getLastAlertSeverity() {
        return lastAlertSeverity;
    }

    public Long getId() {
        return id;
    }

    public DirectoryUser getUser() {
        return user;
    }

    public DirectoryServer getServer() {
        return server;
    }

    public String getSha256Fingerprint() {
        return sha256Fingerprint;
    }

    public String getSerialNumber() {
        return serialNumber;
    }

    public String getSubjectDn() {
        return subjectDn;
    }

    public String getIssuerDn() {
        return issuerDn;
    }

    public Instant getNotBefore() {
        return notBefore;
    }

    public Instant getNotAfter() {
        return notAfter;
    }

    public String getSignatureAlgorithm() {
        return signatureAlgorithm;
    }

    public String getHashAlgorithm() {
        return hashAlgorithm;
    }

    public String getKeyAlgorithm() {
        return keyAlgorithm;
    }

    public Integer getKeySize() {
        return keySize;
    }

    public String getSubjectAlternativeNames() {
        return subjectAlternativeNames;
    }

    /**
     * Records what the names are and what is worrying about them. Called with the
     * certificate in hand, because the stored list may be truncated and the count may not.
     */
    public void describeNames(int count, Collection<CertificateRisk> risks) {
        this.subjectAltNameCount = count;
        this.riskFlags = risks == null || risks.isEmpty()
                ? null
                : risks.stream().map(Enum::name).sorted().collect(Collectors.joining(","));
    }

    public Integer getSubjectAltNameCount() {
        return subjectAltNameCount;
    }

    /** What is worrying about the names, or empty where nothing is. */
    public Set<CertificateRisk> getRisks() {
        return flags(riskFlags, CertificateRisk.class);
    }

    /**
     * Reads one of the comma-separated flag columns.
     *
     * <p>A name this version does not know is dropped rather than thrown on: a row written
     * by a later version of the application, read by an older one during a rolling deploy,
     * is a thing that happens and is not worth a failed page for.
     */
    private static <E extends Enum<E>> Set<E> flags(String stored, Class<E> type) {
        if (stored == null || stored.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(stored.split(","))
                .map(String::trim)
                .filter(flag -> !flag.isEmpty())
                .map(flag -> {
                    try {
                        return Enum.valueOf(type, flag);
                    } catch (IllegalArgumentException e) {
                        return null;
                    }
                })
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(type)));
    }

    public boolean isRisky() {
        return riskFlags != null && !riskFlags.isBlank();
    }

    /** Records what the key is allowed to do. Called with the certificate in hand. */
    public void describeKeyUsage(Collection<KeyUsage> usages) {
        this.keyUsage = usages == null || usages.isEmpty()
                ? null
                : usages.stream().map(Enum::name).sorted().collect(Collectors.joining(","));
    }

    /** What the key is allowed to do, or empty where the certificate does not say. */
    public Set<KeyUsage> getKeyUsages() {
        return flags(keyUsage, KeyUsage.class);
    }

    /**
     * What the certificate is for: the signing half of a person's credentials, the
     * encryption half, or - as a server's usually is - both.
     */
    public CertificateUse getUse() {
        return CertificateUse.from(getKeyUsages());
    }

    /** Records where to ask about this certificate's revocation, read from the certificate. */
    public void describeRevocationEndpoints(java.util.List<String> crlUrls, String ocspUrl, String authorityKeyId) {
        // Space-separated: a URL may contain a comma, and a CRL distribution point in a
        // directory routinely does - ldap://host/cn=CRL1,ou=pki,o=gov.
        this.crlUrls = crlUrls == null || crlUrls.isEmpty() ? null : truncate(String.join(" ", crlUrls), 1000);
        this.ocspUrl = truncate(ocspUrl, 500);
        this.authorityKeyId = truncate(authorityKeyId, 128);
    }

    /** The CRL distribution points, in the order the certificate lists them. */
    public java.util.List<String> getCrlUrls() {
        if (crlUrls == null || crlUrls.isBlank()) {
            return java.util.List.of();
        }
        return Arrays.stream(crlUrls.split(" "))
                .map(String::trim)
                .filter(url -> !url.isEmpty())
                .toList();
    }

    public String getOcspUrl() {
        return ocspUrl;
    }

    public String getAuthorityKeyId() {
        return authorityKeyId;
    }

    /**
     * What an authority said about this certificate, and when it was asked.
     *
     * <p>A check that got no answer (UNKNOWN) does not undo a revocation already found: the
     * certificate stays REVOKED, with its date and reason, and only the detail says the last
     * check went unanswered.
     */
    public void recordRevocation(
            RevocationStatus status,
            RevocationMethod method,
            Instant revokedAt,
            String reason,
            String detail,
            Instant checkedAt) {

        RevocationStatus next = status == null ? RevocationStatus.NOT_CHECKED : status;
        if (next == RevocationStatus.UNKNOWN && this.revocationStatus == RevocationStatus.REVOKED) {
            if (detail != null && !detail.isBlank()) {
                this.revocationDetail = truncate("Still revoked; the last check got no answer: " + detail, 500);
            }
            this.revocationCheckedAt = checkedAt;
            return;
        }
        if (next == RevocationStatus.REVOKED) {
            if (this.revocationStatus != RevocationStatus.REVOKED || this.revocationFoundAt == null) {
                this.revocationFoundAt = checkedAt;
            }
        } else {
            this.revocationFoundAt = null;
        }
        this.revocationStatus = next;
        this.revocationMethod = method;
        this.revokedAt = revokedAt;
        this.revocationReason = truncate(reason, 64);
        this.revocationDetail = truncate(detail, 500);
        this.revocationCheckedAt = checkedAt;
    }

    public RevocationStatus getRevocationStatus() {
        return revocationStatus;
    }

    public RevocationMethod getRevocationMethod() {
        return revocationMethod;
    }

    public Instant getRevocationCheckedAt() {
        return revocationCheckedAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public Instant getRevocationFoundAt() {
        return revocationFoundAt;
    }

    /** That the cleanup tried to remove it, and the directory was missing the entry or refused. */
    public void cleanupAttempted(Instant when) {
        this.cleanupAttemptedAt = when;
    }

    public Instant getCleanupAttemptedAt() {
        return cleanupAttemptedAt;
    }

    public String getRevocationReason() {
        return revocationReason;
    }

    public String getRevocationDetail() {
        return revocationDetail;
    }

    public boolean isRevoked() {
        return revocationStatus == RevocationStatus.REVOKED;
    }

    /** As it is, but no longer than the column: unlike truncate, an empty value stays empty. */
    private static String fit(String value, int length) {
        return value == null || value.length() <= length ? value : value.substring(0, length - 3) + "...";
    }

    private static String truncate(String value, int length) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.length() <= length ? value : value.substring(0, length - 3) + "...";
    }

    public CertificateStatus getStatus() {
        return status;
    }

    /** Records the algorithm identifiers, read from the certificate. */
    public void describeAlgorithmIds(String keyAlgorithmOid, String signatureAlgorithmOid) {
        this.keyAlgorithmOid = truncate(keyAlgorithmOid, 64);
        this.signatureAlgorithmOid = truncate(signatureAlgorithmOid, 64);
    }

    /**
     * Takes the identifiers from a fresh parse of the same certificate, where this row was
     * cached before they were kept. Nothing else is taken: the row is the same certificate.
     */
    public void adoptAlgorithmIds(CachedCertificate parsed) {
        if (keyAlgorithmOid == null && parsed.keyAlgorithmOid != null) {
            this.keyAlgorithmOid = parsed.keyAlgorithmOid;
        }
        if (signatureAlgorithmOid == null && parsed.signatureAlgorithmOid != null) {
            this.signatureAlgorithmOid = parsed.signatureAlgorithmOid;
        }
    }

    public String getKeyAlgorithmOid() {
        return keyAlgorithmOid;
    }

    public String getSignatureAlgorithmOid() {
        return signatureAlgorithmOid;
    }

    /**
     * Records its post-quantum standing.
     *
     * @return whether anything changed - so a sweep over an unchanged directory, under an
     *     unchanged policy, still writes nothing
     */
    public boolean classifyPostQuantum(
            PqcReadiness readiness,
            String key,
            String signature,
            String reason,
            java.time.LocalDate migrateBy,
            String milestone,
            String policy,
            Instant now) {
        String keyLabel = truncate(key, 100);
        String signatureLabel = truncate(signature, 100);
        String why = truncate(reason, 500);
        String milestoneId = truncate(milestone, 64);
        String policyKey = truncate(policy, 80);
        boolean changed = readiness != pqcReadiness
                || !java.util.Objects.equals(keyLabel, pqcKey)
                || !java.util.Objects.equals(signatureLabel, pqcSignature)
                || !java.util.Objects.equals(why, pqcReason)
                || !java.util.Objects.equals(migrateBy, pqcMigrateBy)
                || !java.util.Objects.equals(milestoneId, pqcMilestone)
                || !java.util.Objects.equals(policyKey, pqcPolicy);
        if (changed) {
            this.pqcReadiness = readiness;
            this.pqcKey = keyLabel;
            this.pqcSignature = signatureLabel;
            this.pqcReason = why;
            this.pqcMigrateBy = migrateBy;
            this.pqcMilestone = milestoneId;
            this.pqcPolicy = policyKey;
            this.pqcClassifiedAt = now;
        }
        return changed;
    }

    public PqcReadiness getPqcReadiness() {
        return pqcReadiness;
    }

    public String getPqcKey() {
        return pqcKey;
    }

    public String getPqcSignature() {
        return pqcSignature;
    }

    public String getPqcReason() {
        return pqcReason;
    }

    public java.time.LocalDate getPqcMigrateBy() {
        return pqcMigrateBy;
    }

    public String getPqcMilestone() {
        return pqcMilestone;
    }

    public String getPqcPolicy() {
        return pqcPolicy;
    }

    public Instant getPqcClassifiedAt() {
        return pqcClassifiedAt;
    }

    public Instant getCachedAt() {
        return cachedAt;
    }
}
