package com.winllc.certalert.config;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The revocation check, bound from {@code cert-alert.revocation}.
 *
 * <p>Two mechanisms, and which one is right depends entirely on how many certificates are
 * being asked about. A CRL is one download that answers for every certificate an authority
 * ever issued, so it is what the scheduled job uses on a directory of a hundred thousand
 * entries. OCSP is one request per certificate and a fresher answer, so it is what a single
 * check asks with - and what it needs, an issuer certificate, is exactly what a CRL check
 * can do without.
 */
@ConfigurationProperties(prefix = "cert-alert.revocation")
public class RevocationProperties {

    /** Whether revocation is checked at all. */
    private boolean enabled = true;

    /** When the scheduled check runs, after both sweeps have refreshed the cache. */
    private String cron = "0 30 5 * * *";

    /**
     * A directory of CA certificates, PEM or DER, one certificate per file.
     *
     * <p>Two things need them. OCSP identifies a certificate by hashes of its issuer's name
     * and key, which are computed from the issuer's certificate and cannot be had any other
     * way. And a CRL is signed by the issuer, so verifying that the list is the authority's
     * own rather than whatever answered the URL needs the same certificate.
     *
     * <p>Empty means neither is possible: OCSP is skipped, and CRLs are used unverified
     * where {@link #isAllowUnverifiedCrl()} permits it.
     */
    private String issuerDirectory;

    /**
     * Whether a CRL whose signature could not be verified may still be believed.
     *
     * <p>On by default, because the alternative on a deployment with no issuer certificates
     * configured is that nothing is ever checked - and a CRL fetched from the URL the
     * certificate itself names, over a network the operator controls, is worth more than no
     * answer at all. Every such result says so in its detail. Turn it off where the answer
     * has to be provably the authority's.
     */
    private boolean allowUnverifiedCrl = true;

    /**
     * A responder to ask about a certificate that names none of its own.
     *
     * <p>The address of a responder belongs in the certificate, in its authority
     * information access extension, and a check has nowhere to go without one. Not every
     * issuer puts it there: an internal CA issuing inside one network often leaves it out
     * because everything that will ever validate the certificate already knows where the
     * responder is. This is where to tell this application.
     *
     * <p>Only a fallback. A certificate that names its own responder is asked at that one,
     * because the issuer saying where to ask outranks a setting here - and on a deployment
     * reading more than one authority, this one is right for at most some of them. Which
     * was used is written into the result either way.
     *
     * <p>An issuer certificate is still needed: OCSP names a certificate by hashes of its
     * issuer's name and key, which no responder address supplies.
     */
    private String defaultOcspUrl;

    /**
     * Where to fetch the revocation list for a certificate that names no distribution
     * point, for the same reason and with the same caveats as {@link #defaultOcspUrl}.
     *
     * <p>The cheaper of the two fallbacks by a long way, and the one to reach for first on
     * a directory of any size: a list is one download that answers for every certificate
     * the authority ever issued, where a responder is one request per certificate. It also
     * asks less of the deployment - a list check needs only the serial number, which is
     * cached, so no certificate has to be read back out of the directory.
     *
     * <p>A wrong guess cannot read as a good answer: a list signed by some other authority
     * fails its signature check against the issuer certificates and counts as no answer.
     */
    private String defaultCrlUrl;

    /** How long a fetched CRL is reused before being fetched again, at the most. */
    private Duration crlCacheTtl = Duration.ofHours(6);

    /**
     * How much of the fetched lists is held at once, counted as downloaded; the least
     * recently used is dropped, and fetched again if it is needed again, once this is passed.
     * A parsed list takes several times its download on the heap. A list on its own larger
     * than this is still held while it is in use.
     */
    private long crlCacheMaxBytes = 64L * 1024 * 1024;

    /**
     * How much heap the fetched lists held at once may take, as estimated from their size
     * (OUT-2): a parsed list takes 12 to 15 times its download, so the limit above, counted as
     * downloaded, let the default hold most of a default heap. 0, the default, is 15% of the
     * maximum heap. Like the limit above, a list on its own larger than this is still held
     * while it is in use.
     */
    private long crlCacheMaxHeap = 0;

    /**
     * A CRL larger than this is refused. The download is counted as it arrives and dropped
     * the moment it passes this, so a list - or something posing as one - cannot fill the
     * heap before anything gets to look at its size.
     */
    private int maxCrlBytes = 16 * 1024 * 1024;

    /**
     * The longest one download may take, start to finish, redirects included. The connect
     * and read timeouts bound each wait; this bounds the whole, so a server that answers
     * one byte at a time just inside the read timeout cannot hold a worker for an hour.
     */
    private Duration maxFetchTime = Duration.ofSeconds(60);

    /**
     * Where revocation data may be fetched from, when set: host names ({@code
     * crl.example.gov}), a domain and everything under it ({@code *.example.gov}), or
     * addresses and ranges ({@code 10.20.0.0/16}). Empty means anywhere the certificates
     * name, apart from the addresses that are never fetched from whatever this says.
     *
     * <p>Those are link-local and cloud metadata addresses (169.254.0.0/16, fe80::/10,
     * fd00:ec2::254), which a certificate has no business sending this application to, and
     * loopback - unless the host is named here, or is the host of a responder or list
     * configured on this deployment, which is a decision somebody made rather than one a
     * certificate made for them.
     */
    private List<String> allowedHosts = new ArrayList<>();

    /**
     * Whether private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) are refused
     * unless {@link #allowedHosts} names them. Off by default, where an internal authority's
     * responder is on a private address and nobody has named it; on, where every authority
     * watched publishes on the internet and a certificate naming a host inside the network is
     * a way to have this application send requests there.
     */
    private boolean blockPrivateNetworks = false;

    /**
     * How many certificates to ask about at once.
     *
     * <p>Only OCSP spends this: a list is one download that answers for every certificate
     * an authority issued, and the certificates that need a responder need one request
     * each. Serially, at a few hundred milliseconds a round trip, a directory of any size
     * does not finish - and against a responder that is not answering, every one of them
     * waits out the timeout before the next begins.
     *
     * <p>Wide enough to be worth having and narrow enough not to look like an attack on the
     * responder. Set it to 1 to go back to one at a time.
     */
    private int workers = 8;

    /**
     * The longest one run of the scheduled check may take. A run still going holds the job's
     * lock, so a run that never finishes - against responders that are slow rather than
     * dead, say - would have every later night's run skipped. One that reaches this stops
     * between pages, says so in the log and its result, and the next run starts again from
     * the beginning. Keep it below the interval between runs.
     */
    private Duration maxRunTime = Duration.ofHours(20);

    private Duration connectTimeout = Duration.ofSeconds(10);

    private Duration readTimeout = Duration.ofSeconds(30);

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getCron() {
        return cron;
    }

    public void setCron(String cron) {
        this.cron = cron;
    }

    public String getIssuerDirectory() {
        return issuerDirectory;
    }

    public void setIssuerDirectory(String issuerDirectory) {
        this.issuerDirectory = issuerDirectory;
    }

    public String getDefaultOcspUrl() {
        return defaultOcspUrl;
    }

    public void setDefaultOcspUrl(String defaultOcspUrl) {
        this.defaultOcspUrl = defaultOcspUrl;
    }

    public String getDefaultCrlUrl() {
        return defaultCrlUrl;
    }

    public void setDefaultCrlUrl(String defaultCrlUrl) {
        this.defaultCrlUrl = defaultCrlUrl;
    }

    public boolean isAllowUnverifiedCrl() {
        return allowUnverifiedCrl;
    }

    public void setAllowUnverifiedCrl(boolean allowUnverifiedCrl) {
        this.allowUnverifiedCrl = allowUnverifiedCrl;
    }

    public Duration getCrlCacheTtl() {
        return crlCacheTtl;
    }

    public void setCrlCacheTtl(Duration crlCacheTtl) {
        this.crlCacheTtl = crlCacheTtl;
    }

    public long getCrlCacheMaxBytes() {
        return crlCacheMaxBytes;
    }

    public void setCrlCacheMaxBytes(long crlCacheMaxBytes) {
        this.crlCacheMaxBytes = Math.max(0, crlCacheMaxBytes);
    }

    public long getCrlCacheMaxHeap() {
        return crlCacheMaxHeap;
    }

    public void setCrlCacheMaxHeap(long crlCacheMaxHeap) {
        this.crlCacheMaxHeap = Math.max(0, crlCacheMaxHeap);
    }

    public int getMaxCrlBytes() {
        return maxCrlBytes;
    }

    public void setMaxCrlBytes(int maxCrlBytes) {
        this.maxCrlBytes = maxCrlBytes;
    }

    public Duration getMaxFetchTime() {
        return maxFetchTime;
    }

    public void setMaxFetchTime(Duration maxFetchTime) {
        this.maxFetchTime = maxFetchTime;
    }

    public List<String> getAllowedHosts() {
        return allowedHosts;
    }

    public void setAllowedHosts(List<String> allowedHosts) {
        this.allowedHosts = allowedHosts == null ? new ArrayList<>() : allowedHosts;
    }

    public boolean isBlockPrivateNetworks() {
        return blockPrivateNetworks;
    }

    public void setBlockPrivateNetworks(boolean blockPrivateNetworks) {
        this.blockPrivateNetworks = blockPrivateNetworks;
    }

    public int getWorkers() {
        return workers;
    }

    public void setWorkers(int workers) {
        this.workers = Math.max(1, workers);
    }

    public Duration getMaxRunTime() {
        return maxRunTime;
    }

    public void setMaxRunTime(Duration maxRunTime) {
        this.maxRunTime = maxRunTime == null || maxRunTime.isNegative() ? Duration.ofHours(20) : maxRunTime;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }
}
