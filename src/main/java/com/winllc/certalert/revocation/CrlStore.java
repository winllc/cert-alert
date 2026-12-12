package com.winllc.certalert.revocation;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.config.RevocationProperties;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Fetches certificate revocation lists, and holds on to them.
 *
 * <p>Holding on to them is the point. A CRL is one authority's list of every serial it has
 * revoked, so one download answers for every certificate that authority issued - and a
 * directory of a hundred thousand entries is issued by a handful of authorities. Fetching
 * per certificate would be a hundred thousand downloads of the same few files.
 *
 * <p>A CRL says when it will next be published, and that is what decides how long it is
 * kept: reusing one past its {@code nextUpdate} would mean missing the revocation it was
 * published to announce. Where it says nothing, or says something implausible, the
 * configured ceiling applies.
 *
 * <p>A distribution point that did not answer, or answered with a list already past its
 * {@code nextUpdate}, is not asked again for {@link #RETRY_AFTER}: a directory names the
 * same few points on every certificate, and asking once per certificate is a timeout per
 * certificate when one of them is down.
 *
 * <p>What is held is bounded: {@code cert-alert.revocation.crl-cache-max-bytes} of lists as
 * they were downloaded, and {@code crl-cache-max-heap} of the heap they take parsed, the least
 * recently used going first once either is passed. A parsed list takes 12 to 15 times its
 * download on the heap (OUT-2: 16 MB of DER held about 190-220 MB), a large PKI's lists can
 * each be many megabytes, and sign-in adds the lists of whatever certificates people present -
 * unbounded, a deployment reading many authorities would hold gigabytes between runs.
 *
 * <p>So is what is being downloaded: no more than {@link #DOWNLOADS_AT_ONCE} lists are read
 * and parsed at once, since a list being parsed takes its full weight before anything can be
 * dropped to make room for it, and until it is parsed its size is not known.
 */
@Component
public class CrlStore {

    private static final Logger log = LoggerFactory.getLogger(CrlStore.class);

    private static final String ACCEPT = "application/pkix-crl, application/x-pkcs7-crl, */*";

    /** How long a distribution point that gave no usable list is left alone. */
    static final Duration RETRY_AFTER = Duration.ofMinutes(2);

    /**
     * How many bytes of heap a parsed list takes for each byte downloaded: measured at 12.3
     * to 15 times (OUT-2), and taken at the top of that.
     */
    static final int HEAP_PER_BYTE = 15;

    /** The share of the maximum heap held lists may take where none is configured. */
    static final int DEFAULT_HEAP_PERCENT = 15;

    /** How many lists may be downloading and parsing at once, across every caller. */
    static final int DOWNLOADS_AT_ONCE = 2;

    /**
     * Where a list is downloaded from: a {@link RevocationFetcher}, or a test's stand-in.
     */
    interface Source {

        byte[] get(String url, String accept) throws IOException;

        /** How long a caller downloading with this waits on somebody else's download instead. */
        Duration patience();

        static Source of(RevocationFetcher fetcher) {
            return new Source() {
                @Override
                public byte[] get(String url, String accept) throws IOException {
                    return fetcher.get(url, accept);
                }

                @Override
                public Duration patience() {
                    return fetcher.maxTime();
                }
            };
        }
    }

    private final RevocationProperties properties;
    /** What the scheduled check fetches with; sign-in brings its own, with shorter timeouts. */
    private final RevocationFetcher fetcher;
    private final Source source;
    private final Clock clock;
    /**
     * By distribution point. The value is the answer rather than the list, so that a second
     * caller arriving while the first is still downloading waits for it instead of starting
     * a download of its own.
     */
    private final Map<String, CompletableFuture<Held>> held = new ConcurrentHashMap<>();
    /** Downloads under way, which weigh their full size and more before they can be weighed. */
    private final Semaphore downloading = new Semaphore(DOWNLOADS_AT_ONCE, true);

    @Autowired
    public CrlStore(RevocationProperties properties, FetchPolicy policy, Clock clock) {
        // A distribution point that redirects is ordinary, and followed - to http or https
        // only, and each hop checked against the policy. One that redirects to somewhere
        // else's idea of a CRL is caught by the signature check.
        this(properties, new RevocationFetcher(
                policy,
                properties.getConnectTimeout(),
                properties.getReadTimeout(),
                properties.getMaxFetchTime(),
                properties.getMaxCrlBytes()), null, clock);
    }

    /** With the scheduled check's downloads going to a stand-in, for a test. */
    CrlStore(RevocationProperties properties, Source source, Clock clock) {
        this(properties, null, source, clock);
    }

    private CrlStore(RevocationProperties properties, RevocationFetcher fetcher, Source source, Clock clock) {
        this.properties = properties;
        this.fetcher = fetcher;
        this.source = source != null ? source : Source.of(fetcher);
        this.clock = clock;
    }

    /** The fetcher the scheduled check uses, for the responder questions it asks as well. */
    public RevocationFetcher fetcher() {
        return fetcher;
    }

    /** A CRL and what is known about it. */
    public record Fetched(X509CRL crl, String url, boolean verified) {}

    /**
     * The first of these distribution points that answers.
     *
     * <p>A list is returned whatever its dates say; whether one past its {@code nextUpdate}
     * still answers anything is the caller's decision.
     *
     * @param urls the certificate's distribution points, in its own order
     * @param issuer the certificate of whoever issued it, for checking the signature, or
     *     null where it is not known
     */
    public Optional<Fetched> fetch(List<String> urls, X509Certificate issuer) {
        return fetch(urls, issuer, source);
    }

    /**
     * The same, downloading anything not already held with this fetcher - which is how a
     * sign-in, with somebody waiting, asks with shorter timeouts than the nightly job while
     * still sharing what either of them has already downloaded. It waits on a download
     * already under way no longer than its own would take.
     */
    public Optional<Fetched> fetch(List<String> urls, X509Certificate issuer, RevocationFetcher with) {
        return fetch(urls, issuer, Source.of(with));
    }

    Optional<Fetched> fetch(List<String> urls, X509Certificate issuer, Source with) {
        for (String url : urls) {
            Optional<Fetched> crl = fetchOne(url, issuer, with);
            if (crl.isPresent()) {
                return crl;
            }
        }
        return Optional.empty();
    }

    /** Forgets everything held, so the next check fetches again. */
    public void clear() {
        held.clear();
    }

    /** The lists held, as downloaded: what {@code crl-cache-max-bytes} bounds. */
    long heldBytes() {
        long total = 0;
        for (CompletableFuture<Held> holding : held.values()) {
            Held answer = holding.getNow(null);
            if (answer != null) {
                total += answer.bytes;
            }
        }
        return total;
    }

    /** The heap the lists held take, as estimated: what {@code crl-cache-max-heap} bounds. */
    long heldHeap() {
        long total = 0;
        for (CompletableFuture<Held> holding : held.values()) {
            Held answer = holding.getNow(null);
            if (answer != null) {
                total += answer.heap();
            }
        }
        return total;
    }

    /** {@code crl-cache-max-heap}, or where that is 0 a share of the maximum heap. */
    long heapLimit() {
        long configured = properties.getCrlCacheMaxHeap();
        return configured > 0 ? configured : Runtime.getRuntime().maxMemory() / 100 * DEFAULT_HEAP_PERCENT;
    }

    /**
     * Drops the least recently used lists until what is held fits both limits, keeping the
     * one just fetched whatever its size: it is about to be used. Failures and downloads under
     * way are left alone; a download under way is bounded by {@link #DOWNLOADS_AT_ONCE}.
     */
    private void evictBeyondLimit(String keep) {
        long limit = properties.getCrlCacheMaxBytes();
        long heapLimit = heapLimit();
        long total = heldBytes();
        long heap = heldHeap();
        while (total > limit || heap > heapLimit) {
            String oldest = null;
            Held oldestHeld = null;
            for (Map.Entry<String, CompletableFuture<Held>> entry : held.entrySet()) {
                Held answer = entry.getValue().getNow(null);
                if (answer == null || answer.crl == null || entry.getKey().equals(keep)) {
                    continue;
                }
                if (oldestHeld == null || answer.lastUsed < oldestHeld.lastUsed) {
                    oldest = entry.getKey();
                    oldestHeld = answer;
                }
            }
            if (oldest == null) {
                return;
            }
            CompletableFuture<Held> holding = held.get(oldest);
            if (holding != null && holding.getNow(null) == oldestHeld && held.remove(oldest, holding)) {
                log.debug("Dropped the CRL from {} ({} bytes, about {} on the heap) to keep what is held under "
                        + "{} bytes and {} on the heap", LogSafe.oneLine(oldest), oldestHeld.bytes, oldestHeld.heap(), limit, heapLimit);
            }
            total -= oldestHeld.bytes;
            heap -= oldestHeld.heap();
        }
    }

    /**
     * One download per distribution point, however many ask for it at once.
     *
     * <p>Whoever gets there first puts an unfinished answer in the map and goes to fetch;
     * everybody else finds it and waits on it. Looking, missing and then fetching - which
     * is the obvious way to write this - means every worker that looks before the first
     * one finishes goes and fetches the same list, and a handful of downloads for the whole
     * directory becomes a handful per batch. That is the property this cache exists for.
     *
     * <p>A finished answer is reused until its time is up - a list until its next update or
     * the ceiling, a failure for {@link #RETRY_AFTER} - and is then replaced by whoever
     * next asks.
     */
    private Optional<Fetched> fetchOne(String url, X509Certificate issuer, Source with) {
        while (true) {
            CompletableFuture<Held> current = held.get(url);
            if (current == null) {
                CompletableFuture<Held> mine = new CompletableFuture<>();
                if (held.putIfAbsent(url, mine) == null) {
                    return download(url, issuer, with, mine);
                }
                continue;
            }
            if (!current.isDone()) {
                // Somebody else is fetching it; theirs is the answer, if it comes in time.
                return answer(await(current, url, with.patience()), url, issuer);
            }
            Held finished = current.join();
            if (finished.reusableAt(clock.instant())) {
                return answer(finished, url, issuer);
            }
            CompletableFuture<Held> mine = new CompletableFuture<>();
            if (held.replace(url, current, mine)) {
                return download(url, issuer, with, mine);
            }
            // Somebody else replaced it first: look again.
        }
    }

    private Optional<Fetched> download(String url, X509Certificate issuer, Source with, CompletableFuture<Held> mine) {
        boolean permitted = false;
        try {
            permitted = downloading.tryAcquire(Math.max(1, with.patience().toNanos()), TimeUnit.NANOSECONDS);
            if (!permitted) {
                // Not this list's fault: nothing is remembered against it, and whoever asks
                // next tries again.
                log.info("Did not fetch a CRL from {}: {} other lists were downloading for longer than {}",
                        LogSafe.oneLine(url), DOWNLOADS_AT_ONCE, with.patience());
                held.remove(url, mine);
                mine.complete(new Held(null, clock.instant(), 0));
                return Optional.empty();
            }
            byte[] bytes = with.get(url, ACCEPT);
            X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509")
                    .generateCRL(new ByteArrayInputStream(bytes));
            Held fetched = new Held(crl, keepUntil(crl, clock.instant()), bytes.length);
            // Checked before anybody else is handed it.
            Fetched answer = verify(fetched, url, issuer);
            mine.complete(fetched);
            log.info("Fetched a CRL from {}: {} entries, {} bytes (about {} MB on the heap), next update {}",
                    LogSafe.oneLine(url),
                    crl.getRevokedCertificates() == null ? 0 : crl.getRevokedCertificates().size(),
                    bytes.length,
                    fetched.heap() / (1024 * 1024),
                    crl.getNextUpdate());
            evictBeyondLimit(url);
            return Optional.of(answer);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            held.remove(url, mine);
            mine.complete(new Held(null, clock.instant(), 0));
            return Optional.empty();
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            // One unreachable distribution point is not the end of the check; the next one
            // in the certificate may answer, and an unanswered question reads as unknown.
            // The URL is the certificate's, and the failure can quote it or the host it names,
            // so both go on one line (OUT-6).
            if (e instanceof FetchPolicy.RefusedDestinationException) {
                // Not a network fault: a certificate naming somewhere this will not go.
                log.warn("Did not fetch a CRL from {}: {}", LogSafe.oneLine(url), LogSafe.oneLine(describe(e)));
            } else {
                log.info("Could not fetch a CRL from {}: {}", LogSafe.oneLine(url), LogSafe.oneLine(describe(e)));
            }
            return Optional.empty();
        } finally {
            if (permitted) {
                downloading.release();
            }
            // Whatever went wrong, nobody waiting on this is left waiting.
            mine.complete(new Held(null, clock.instant().plus(RETRY_AFTER), 0));
        }
    }

    private Optional<Fetched> answer(Held answer, String url, X509Certificate issuer) {
        if (answer == null || answer.crl == null) {
            return Optional.empty();
        }
        answer.used();
        return Optional.of(verify(answer, url, issuer));
    }

    /** Somebody else's download, waited on no longer than this caller would wait on its own. */
    private static Held await(CompletableFuture<Held> holding, String url, Duration patience) {
        try {
            return holding.get(Math.max(1, patience.toNanos()), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            log.info("Gave up waiting {} for a CRL from {} that is still being fetched", patience, LogSafe.oneLine(url));
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException e) {
            return null;
        }
    }

    /**
     * Whether this list is provably the authority's own.
     *
     * <p>Not fatal either way - what to do about an unverified CRL is the caller's decision
     * and a configured one - but it is recorded, because a list fetched over plain HTTP
     * from a URL the certificate names is only as trustworthy as whatever answered.
     *
     * <p>Worked out once per list and issuer key, and remembered with the list. The platform
     * remembers only a signature that checked out, and does the check under a lock: a list
     * that is not the issuer's - a wrong issuer configured - was otherwise hashed whole again
     * for every one of that authority's certificates, every worker queuing on that lock, with
     * a warning logged each time.
     */
    private Fetched verify(Held held, String url, X509Certificate issuer) {
        X509CRL crl = held.crl;
        if (issuer == null) {
            return new Fetched(crl, url, false);
        }
        boolean verified = held.verifications.computeIfAbsent(issuer.getPublicKey(), key -> {
            try {
                crl.verify(key);
                return Boolean.TRUE;
            } catch (GeneralSecurityException e) {
                log.warn("The CRL at {} is not signed by {}: {}",
                        LogSafe.oneLine(url), issuer.getSubjectX500Principal().getName(), LogSafe.oneLine(describe(e)));
                return Boolean.FALSE;
            }
        });
        return new Fetched(crl, url, verified);
    }

    /**
     * How long this list may be reused. Its own {@code nextUpdate} decides, because that is
     * when the authority said the next one would exist; the configured ceiling stops a list
     * with a distant or missing next update from being held indefinitely. One already past
     * its next update is what the point is serving now, and is asked for again after
     * {@link #RETRY_AFTER} rather than once per certificate.
     */
    private Instant keepUntil(X509CRL crl, Instant now) {
        Instant ceiling = now.plus(properties.getCrlCacheTtl());
        if (crl.getNextUpdate() == null) {
            return ceiling;
        }
        Instant next = crl.getNextUpdate().toInstant();
        if (!next.isAfter(now)) {
            return now.plus(RETRY_AFTER);
        }
        return next.isBefore(ceiling) ? next : ceiling;
    }

    private static String describe(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }

    /**
     * A list, or - with none - a distribution point that gave none, and until when; with its
     * size as downloaded, when it was last used, and what its signature was found to be.
     */
    private static final class Held {

        private final X509CRL crl;
        private final Instant until;
        private final long bytes;
        private final Map<java.security.PublicKey, Boolean> verifications = new ConcurrentHashMap<>();
        private volatile long lastUsed = System.nanoTime();

        Held(X509CRL crl, Instant until, long bytes) {
            this.crl = crl;
            this.until = until;
            this.bytes = bytes;
        }

        boolean reusableAt(Instant now) {
            return now.isBefore(until);
        }

        /** The heap the parsed list takes, as estimated from its download. */
        long heap() {
            return bytes * HEAP_PER_BYTE;
        }

        void used() {
            lastUsed = System.nanoTime();
        }
    }
}
