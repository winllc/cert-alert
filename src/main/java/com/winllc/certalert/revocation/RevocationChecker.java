package com.winllc.certalert.revocation;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.RevocationMethod;
import com.winllc.certalert.domain.RevocationStatus;
import java.math.BigInteger;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Asks whether a certificate has been revoked.
 *
 * <p>Two mechanisms, chosen by what the caller has rather than by preference. A CRL check
 * needs only what is already cached - the serial number and the distribution point - so it
 * is what the scheduled job over every entry can afford, and one download answers for every
 * certificate an authority issued. OCSP needs the certificate itself and its issuer's
 * certificate, and gives a fresher answer about that one certificate, so it is what a check
 * of a single entry asks with.
 *
 * <p>Nothing here ever answers {@link RevocationStatus#GOOD} because it failed to find out.
 * An unreachable responder, an unparseable list, a certificate that names nowhere to ask -
 * all of those are {@link RevocationStatus#UNKNOWN}, because an unanswered question is not
 * a negative answer, and treating it as one is how a revoked certificate stays in service.
 */
@Component
public class RevocationChecker {

    private static final Logger log = LoggerFactory.getLogger(RevocationChecker.class);

    /** What the detail of an answer from a list whose signature could not be checked says. */
    public static final String UNVERIFIED = " (signature not verified)";

    /**
     * What a certificate's recorded detail starts with where a later check got no answer and
     * left an earlier REVOKED in place (see {@code CachedCertificate.recordRevocation}); the
     * earlier answer's own detail is gone.
     */
    private static final String STILL_REVOKED = "Still revoked;";

    private final CrlStore crls;
    private final IssuerCertificates issuers;
    private final RevocationProperties properties;
    private final ResponderHealth responders = new ResponderHealth(java.time.Clock.systemUTC());

    public RevocationChecker(CrlStore crls, IssuerCertificates issuers, RevocationProperties properties) {
        this.crls = crls;
        this.issuers = issuers;
        this.properties = properties;
    }

    /**
     * What an authority said.
     *
     * @param revokedAt when the authority says it was revoked, where it says
     * @param reason the authority's reason, where it gives one
     * @param detail where the answer came from, or why there is none
     */
    public record Outcome(
            RevocationStatus status,
            RevocationMethod method,
            Instant revokedAt,
            String reason,
            String detail) {

        static Outcome unknown(String detail) {
            return new Outcome(RevocationStatus.UNKNOWN, null, null, null, detail);
        }

        static Outcome good(RevocationMethod method, String detail) {
            return new Outcome(RevocationStatus.GOOD, method, null, null, detail);
        }

        static Outcome revoked(RevocationMethod method, Instant at, String reason, String detail) {
            return new Outcome(RevocationStatus.REVOKED, method, at, reason, detail);
        }

        public boolean isRevoked() {
            return status == RevocationStatus.REVOKED;
        }
    }

    /**
     * From the cache alone, which means the certificate's own revocation list.
     *
     * <p>What the scheduled job uses: it holds a hundred thousand certificates and a
     * handful of authorities, and this turns that into a handful of downloads.
     */
    public Outcome check(CachedCertificate certificate, Instant now) {
        return checkAgainstCrl(certificate, now);
    }

    /**
     * With the certificate itself in hand, which makes OCSP possible.
     *
     * <p>Preferred where it works, because it is an answer about this certificate now
     * rather than a list published at some point before now. It needs two things the cache
     * does not hold: the issuer's certificate, since OCSP names a certificate by hashes of
     * its issuer's name and key and the leaf carries neither, and the leaf's own bytes.
     * Without either it falls through to the list - and where the list has nothing to say
     * either, the result says which piece was missing rather than blaming the certificate
     * for naming no distribution point.
     *
     * @param leaf the certificate itself, or null where it could not be read back
     */
    public Outcome check(CachedCertificate certificate, X509Certificate leaf, Instant now) {
        Optional<X509Certificate> issuer = issuers.issuerOf(certificate);
        String responder = responderFor(certificate, properties.getDefaultOcspUrl());
        if (responder != null && issuer.isPresent() && leaf != null) {
            Outcome outcome = checkOverOcsp(certificate, leaf, issuer.get(), responder);
            // A responder that answered settles it; one that did not is not an answer, and
            // the list may still have one.
            if (outcome.status() != RevocationStatus.UNKNOWN) {
                return outcome;
            }
            Outcome fromList = checkAgainstCrl(certificate, now);
            return fromList.status() == RevocationStatus.UNKNOWN ? outcome : fromList;
        }

        Outcome fromList = checkAgainstCrl(certificate, now);
        if (fromList.status() != RevocationStatus.UNKNOWN || responder == null) {
            return fromList;
        }
        // There is a responder to ask and it was not asked. Saying so is the difference
        // between a deployment that knows what to fix and one that reads "names no CRL
        // distribution point" against a certificate whose responder it configured itself.
        return Outcome.unknown(whyOcspWasNotAsked(responder, issuer.isPresent(), leaf != null));
    }

    private static String whyOcspWasNotAsked(String responder, boolean haveIssuer, boolean haveLeaf) {
        if (!haveIssuer) {
            return "OCSP at " + responder + " needs the issuer's certificate; none is configured for this one";
        }
        if (!haveLeaf) {
            return "OCSP at " + responder + " needs the certificate itself, which could not be read back";
        }
        return "OCSP at " + responder + " could not be asked";
    }

    /**
     * Whether a responder is the only way to answer for this certificate.
     *
     * <p>Asked by the scheduled check before it pays for the certificate's bytes, which
     * means a read of the entry that publishes it. Three things have to be true: there is
     * a responder to ask, there is an issuer certificate to name the certificate by, and
     * there is no revocation list to use instead.
     *
     * <p>That last one keeps the job affordable. A list is one download that answers for
     * every certificate an authority issued; a responder is one request per certificate,
     * plus one directory read per entry to form it. On a hundred thousand entries that is
     * the difference between six downloads and a quarter of a million round trips - so the
     * list is used wherever there is one, and the responder is what answers for the
     * authorities that publish neither address.
     */
    public boolean onlyAResponderCanAnswer(CachedCertificate certificate) {
        return distributionPointsFor(certificate, properties.getDefaultCrlUrl()).isEmpty()
                && responderFor(certificate, properties.getDefaultOcspUrl()) != null
                && issuers.issuerOf(certificate).isPresent();
    }

    // -------------------------------------------------------------------------------------
    // The list
    // -------------------------------------------------------------------------------------

    private Outcome checkAgainstCrl(CachedCertificate certificate, Instant now) {
        List<String> urls = distributionPointsFor(certificate, properties.getDefaultCrlUrl());
        if (urls.isEmpty()) {
            return Outcome.unknown("The certificate names no CRL distribution point");
        }
        BigInteger serial = serialOf(certificate);
        if (serial == null) {
            return Outcome.unknown("The cached serial number could not be read");
        }
        X509Certificate issuer = issuers.issuerOf(certificate).orElse(null);
        Optional<CrlStore.Fetched> fetched = crls.fetch(urls, issuer);
        if (fetched.isEmpty()) {
            return Outcome.unknown("No distribution point answered: " + String.join(", ", urls));
        }
        CrlStore.Fetched crl = fetched.get();
        if (!crl.verified()) {
            if (issuer != null) {
                // The issuer's certificate is known and its key did not sign this: some other
                // list, whatever the setting for deployments with no issuer certificates says.
                return Outcome.unknown("The CRL from " + crl.url() + " is not signed by the certificate's issuer");
            }
            if (!properties.isAllowUnverifiedCrl()) {
                return Outcome.unknown(
                        "The CRL from " + crl.url() + " could not be verified against a known issuer");
            }
            if (!issuedBy(crl.crl(), certificate)) {
                // Without a signature to go on, at least the list has to be its issuer's by name.
                return Outcome.unknown("The CRL from " + crl.url() + " is issued by "
                        + crl.crl().getIssuerX500Principal().getName() + ", not by the certificate's issuer");
            }
        }
        String where = "CRL from " + crl.url()
                + (certificate.getCrlUrls().isEmpty() ? " (configured default)" : "")
                + (crl.verified() ? "" : UNVERIFIED);

        X509CRLEntry entry = crl.crl().getRevokedCertificate(serial);
        if (entry == null) {
            // Not listed by a list that has been superseded is not an answer: the revocation
            // it was replaced to announce may be this one.
            if (crl.crl().getNextUpdate() != null && now.isAfter(crl.crl().getNextUpdate().toInstant())) {
                return Outcome.unknown(where + " is out of date: its next update was due "
                        + crl.crl().getNextUpdate().toInstant());
            }
            return Outcome.good(RevocationMethod.CRL, where);
        }
        return Outcome.revoked(
                RevocationMethod.CRL,
                entry.getRevocationDate() == null ? null : entry.getRevocationDate().toInstant(),
                entry.getRevocationReason() == null ? null : entry.getRevocationReason().name(),
                where);
    }

    /** Compared as names, not as strings: spacing, case and attribute spelling do not matter. */
    private static boolean issuedBy(X509CRL crl, CachedCertificate certificate) {
        if (certificate.getIssuerDn() == null) {
            return false;
        }
        try {
            return crl.getIssuerX500Principal().equals(new X500Principal(certificate.getIssuerDn()));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Stored as hexadecimal, which is how a serial is read out and quoted. */
    private static BigInteger serialOf(CachedCertificate certificate) {
        String serial = certificate.getSerialNumber();
        if (serial == null || serial.isBlank()) {
            return null;
        }
        try {
            return new BigInteger(serial.trim(), 16);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // -------------------------------------------------------------------------------------
    // The responder
    // -------------------------------------------------------------------------------------

    /**
     * One question to the responder the certificate names, asked through the same fetcher
     * as the lists - so it is held to the same addresses and timeouts - and answered through
     * the platform's path validator. See {@link OcspCheck}.
     *
     * <p>Not asked at all while it is resting after failing several times in a row (see
     * {@link ResponderHealth}): a responder that has stopped answering would otherwise cost a
     * full timeout per certificate, and a run over a large directory would never finish.
     */
    private Outcome checkOverOcsp(
            CachedCertificate certificate, X509Certificate leaf, X509Certificate issuer, String responder) {
        java.time.Instant resting = responders.restingUntil(responder);
        if (resting != null) {
            return Outcome.unknown("OCSP responder " + responder + " has not answered the last "
                    + ResponderHealth.FAILURES_BEFORE_REST + " or more requests; not asked again until " + resting);
        }
        byte[] answer;
        try {
            answer = OcspCheck.send(crls.fetcher(), leaf, issuer, responder);
        } catch (java.io.IOException | RuntimeException e) {
            // A destination the policy refuses is not a responder that failed to answer, and
            // is refused at once anyway; anything else is the responder not answering.
            if (e instanceof FetchPolicy.RefusedDestinationException) {
                responders.notAsked(responder);
            } else {
                responders.failed(responder);
            }
            return debugged(certificate, responder, OcspCheck.couldNotAsk(responder, e));
        } catch (java.security.GeneralSecurityException e) {
            // The request could not be built: nothing was asked of the responder.
            responders.notAsked(responder);
            return debugged(certificate, responder, OcspCheck.couldNotAsk(responder, e));
        }
        responders.answered(responder);
        return debugged(certificate, responder, OcspCheck.judge(
                answer, leaf, issuer, responder, describeResponder(certificate, responder), new Date()));
    }

    private static Outcome debugged(CachedCertificate certificate, String responder, Outcome outcome) {
        if (outcome.status() == RevocationStatus.UNKNOWN) {
            log.debug("OCSP check for {} at {}: {}", certificate.getSha256Fingerprint(),
                    LogSafe.oneLine(responder), LogSafe.oneLine(outcome.detail()));
        }
        return outcome;
    }

    /**
     * Which responder to ask about this certificate.
     *
     * <p>The one the certificate names, where it names one: the issuer saying where to ask
     * outranks anything configured here, and a deployment reading more than one authority
     * has at most one configured address that is right. Otherwise the configured fallback,
     * for the internal CAs that leave the extension out because everything that will ever
     * validate the certificate already knows where to go.
     */
    static String responderFor(CachedCertificate certificate, String configuredDefault) {
        String named = certificate.getOcspUrl();
        if (named != null && !named.isBlank()) {
            return named;
        }
        return configuredDefault == null || configuredDefault.isBlank() ? null : configuredDefault.trim();
    }

    /**
     * Where to fetch this certificate's revocation list.
     *
     * <p>The points it names, in its own order, where it names any. Otherwise the
     * configured fallback, for the internal CAs that leave the extension out - the same
     * bargain as the default responder, and the cheaper one to take: a list is one download
     * that answers for every certificate the authority issued, where a responder is one
     * request each. A list that turns out to be some other authority's fails its signature
     * check - or, with no issuer certificate to check it against, names some other issuer -
     * and counts as no answer, so a wrong guess here cannot read as a good one.
     */
    static List<String> distributionPointsFor(CachedCertificate certificate, String configuredDefault) {
        List<String> named = certificate.getCrlUrls();
        if (!named.isEmpty()) {
            // Cached before the cap, perhaps; see RevocationEndpoints.MAX_CRL_URLS.
            return named.size() > RevocationEndpoints.MAX_CRL_URLS
                    ? named.subList(0, RevocationEndpoints.MAX_CRL_URLS)
                    : named;
        }
        return configuredDefault == null || configuredDefault.isBlank()
                ? List.of()
                : List.of(configuredDefault.trim());
    }

    /**
     * Where the answer came from. A result that came back from the configured fallback says
     * so, because "the responder said it is good" means something different when the
     * certificate never named that responder.
     */
    static String describeResponder(CachedCertificate certificate, String responder) {
        boolean named = certificate.getOcspUrl() != null && !certificate.getOcspUrl().isBlank();
        return "OCSP responder " + responder + (named ? "" : " (configured default)");
    }

    /**
     * Whether a certificate's recorded revocation is provably the authority's: an OCSP answer,
     * which the path validator checked, or a list whose signature checked out against the
     * issuer's certificate. Not one from a list nobody could verify - with no issuer
     * certificates configured, every list is one, fetched over plain HTTP from wherever the
     * certificate or the configuration says, and only its issuer's name is compared.
     *
     * <p>Read from what was recorded. Where a later check went unanswered the earlier answer's
     * detail has been replaced, so whether it was verified can no longer be told, and the
     * answer is no until the next check that gets through.
     */
    public static boolean provablyRevoked(CachedCertificate certificate) {
        if (certificate.getRevocationStatus() != RevocationStatus.REVOKED || certificate.getRevocationMethod() == null) {
            return false;
        }
        String detail = certificate.getRevocationDetail();
        if (detail == null || detail.startsWith(STILL_REVOKED)) {
            return false;
        }
        return certificate.getRevocationMethod() == RevocationMethod.OCSP || !detail.contains(UNVERIFIED.trim());
    }

    /** Whether a responder could be asked at all, for a status the UI can show. */
    public boolean ocspPossible() {
        return !issuers.isEmpty();
    }
}
