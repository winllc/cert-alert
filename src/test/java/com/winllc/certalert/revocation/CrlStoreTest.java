package com.winllc.certalert.revocation;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.support.TestCa;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * How long the store holds on to what a distribution point said, and how long anybody waits
 * for it - with a stand-in for the network and a clock the test moves.
 */
class CrlStoreTest {

    private static final String URL = "http://pki.example.gov/ca.crl";

    private final TestCa ca = new TestCa("Example Store CA");
    private final SignInRevocationTest.MutableClock clock = new SignInRevocationTest.MutableClock(Instant.now());
    private final RevocationProperties properties = new RevocationProperties();

    /** The CA-C-1 case: a list whose next update has passed is fetched again, not given up on. */
    @Test
    void aListPastItsTimeIsFetchedAgain() {
        Instant start = clock.instant();
        FakeSource source = new FakeSource(Duration.ofSeconds(30), () -> ca.crl(
                clock.instant().minus(Duration.ofMinutes(5)), clock.instant().plus(Duration.ofHours(1)), Map.of()));
        CrlStore store = new CrlStore(properties, source, clock);

        assertThat(store.fetch(List.of(URL), null)).isPresent();
        assertThat(store.fetch(List.of(URL), null)).isPresent();
        assertThat(source.calls()).as("held, not fetched per certificate").isEqualTo(1);

        clock.advance(Duration.ofHours(2));
        Optional<CrlStore.Fetched> again = store.fetch(List.of(URL), null);

        assertThat(again).isPresent();
        assertThat(source.calls()).isEqualTo(2);
        assertThat(again.get().crl().getThisUpdate().toInstant()).isAfter(start);
    }

    /** The CA-C-3 case: a point that did not answer is left alone for a while, not asked per certificate. */
    @Test
    void aPointThatDidNotAnswerIsNotAskedAgainStraightAway() {
        FakeSource source = new FakeSource(Duration.ofSeconds(30), () -> {
            throw new IllegalStateException("connect timed out");
        });
        CrlStore store = new CrlStore(properties, source, clock);

        assertThat(store.fetch(List.of(URL), null)).isEmpty();
        assertThat(store.fetch(List.of(URL), null)).isEmpty();
        assertThat(source.calls()).isEqualTo(1);

        clock.advance(CrlStore.RETRY_AFTER.plusSeconds(1));
        assertThat(store.fetch(List.of(URL), null)).isEmpty();
        assertThat(source.calls()).as("asked again once the retry interval is up").isEqualTo(2);
    }

    /**
     * The CA-C-4 case: a point serving an out-of-date list is what it is serving. The list is
     * handed back (the caller decides what it answers) and not downloaded once per certificate.
     */
    @Test
    void aListAlreadyOutOfDateIsHandedBackAndHeldBriefly() {
        FakeSource source = new FakeSource(Duration.ofSeconds(30), () -> ca.crl(
                clock.instant().minus(Duration.ofDays(8)), clock.instant().minus(Duration.ofDays(1)), Map.of()));
        CrlStore store = new CrlStore(properties, source, clock);

        assertThat(store.fetch(List.of(URL), null)).isPresent();
        assertThat(store.fetch(List.of(URL), null)).isPresent();
        assertThat(source.calls()).isEqualTo(1);

        clock.advance(CrlStore.RETRY_AFTER.plusSeconds(1));
        assertThat(store.fetch(List.of(URL), null)).isPresent();
        assertThat(source.calls()).isEqualTo(2);
    }

    /**
     * The CA-C-9 case: somebody signing in while the nightly job is downloading the same list
     * waits no longer than their own download would have taken.
     */
    @Test
    void aCallerWaitsOnSomebodyElsesDownloadOnlyAsLongAsItsOwnWouldTake() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        FakeSource slow = new FakeSource(Duration.ofMinutes(5), () -> {
            started.countDown();
            try {
                release.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return ca.emptyCrl();
        });
        FakeSource impatient = new FakeSource(Duration.ofMillis(200), ca::emptyCrl);
        CrlStore store = new CrlStore(properties, slow, clock);

        CompletableFuture<Optional<CrlStore.Fetched>> nightly =
                CompletableFuture.supplyAsync(() -> store.fetch(List.of(URL), null));
        assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();

        long before = System.nanoTime();
        Optional<CrlStore.Fetched> signIn = store.fetch(List.of(URL), null, impatient);
        Duration waited = Duration.ofNanos(System.nanoTime() - before);

        assertThat(signIn).as("no answer in time is no answer").isEmpty();
        assertThat(waited).isLessThan(Duration.ofSeconds(5));
        assertThat(impatient.calls()).as("and no second download of the same list").isZero();

        release.countDown();
        assertThat(nightly.get(10, TimeUnit.SECONDS)).isPresent();
        // Once it is in, everybody has it.
        assertThat(store.fetch(List.of(URL), null, impatient)).isPresent();
        assertThat(slow.calls()).isEqualTo(1);
    }

    @Test
    void theNextPointIsTriedWhenTheFirstIsLeftAlone() {
        FakeSource source = new FakeSource(Duration.ofSeconds(30), null) {
            @Override
            public byte[] get(String url, String accept) throws IOException {
                super.get(url, accept);
                if (url.equals(URL)) {
                    throw new IOException("HTTP 404");
                }
                return ca.emptyCrl();
            }
        };
        CrlStore store = new CrlStore(properties, source, clock);
        List<String> points = List.of(URL, "http://pki2.example.gov/ca.crl");

        assertThat(store.fetch(points, null)).get().extracting(CrlStore.Fetched::url)
                .isEqualTo("http://pki2.example.gov/ca.crl");
        assertThat(store.fetch(points, null)).isPresent();
        assertThat(source.calls()).isEqualTo(2);
    }

    /**
     * What is held is bounded: once the lists pass crl-cache-max-bytes, the least recently
     * used goes, and is fetched again only if it is asked for again.
     */
    @Test
    void theLeastRecentlyUsedListIsDroppedOnceTheLimitIsPassed() {
        byte[] list = ca.emptyCrl();
        // Room for two lists, not three.
        properties.setCrlCacheMaxBytes(list.length * 2L + list.length / 2);
        FakeSource source = new FakeSource(Duration.ofSeconds(30), () -> list);
        CrlStore store = new CrlStore(properties, source, clock);
        String a = "http://a.example.gov/ca.crl";
        String b = "http://b.example.gov/ca.crl";
        String c = "http://c.example.gov/ca.crl";

        store.fetch(List.of(a), null);
        store.fetch(List.of(b), null);
        // a is used again, which makes b the one least recently used.
        store.fetch(List.of(a), null);
        store.fetch(List.of(c), null);
        assertThat(source.calls()).isEqualTo(3);
        assertThat(store.heldBytes()).isLessThanOrEqualTo(properties.getCrlCacheMaxBytes());

        store.fetch(List.of(a), null);
        assertThat(source.calls()).as("a is still held").isEqualTo(3);
        store.fetch(List.of(b), null);
        assertThat(source.calls()).as("b was dropped and is fetched again").isEqualTo(4);
    }

    /**
     * A list that is not the issuer's is found out once, not once per certificate: checking
     * a signature hashes the whole list, and the platform remembers only one that checked out.
     */
    @Test
    void aSignatureIsCheckedOncePerListAndKey() {
        TestCa impostor = new TestCa("Example Store CA");
        FakeSource source = new FakeSource(Duration.ofSeconds(30), impostor::emptyCrl);
        CrlStore store = new CrlStore(properties, source, clock);
        ch.qos.logback.classic.Logger logger =
                (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(CrlStore.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> warnings =
                new ch.qos.logback.core.read.ListAppender<>();
        warnings.start();
        logger.addAppender(warnings);
        try {
            for (int i = 0; i < 10; i++) {
                Optional<CrlStore.Fetched> fetched = store.fetch(List.of(URL), ca.certificate());
                assertThat(fetched).get().extracting(CrlStore.Fetched::verified).isEqualTo(false);
            }
        } finally {
            logger.detachAppender(warnings);
        }
        assertThat(warnings.list).filteredOn(event -> event.getFormattedMessage().contains("is not signed by"))
                .hasSize(1);
        // And the key that did sign it is still worked out for itself.
        assertThat(store.fetch(List.of(URL), impostor.certificate())).get()
                .extracting(CrlStore.Fetched::verified).isEqualTo(true);
    }

    /**
     * OUT-6: a distribution point kept from before such URLs were refused can still hold a
     * line break. Fetching it fails, and the failure is logged on one line, whatever the URL -
     * and the error quoting it - holds.
     */
    @Test
    void aUrlHoldingALineBreakIsLoggedOnOneLine() {
        String forged = "http://pki.example.gov/a.crl\r\n2026-12-12T00:00:00.000Z  WARN 1 --- [main] forged: line";
        CrlStore store = new CrlStore(properties, FetchPolicy.of(List.of()), clock);
        ch.qos.logback.classic.Logger logger =
                (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(CrlStore.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> lines =
                new ch.qos.logback.core.read.ListAppender<>();
        lines.start();
        logger.addAppender(lines);
        try {
            assertThat(store.fetch(List.of(forged), null)).isEmpty();
        } finally {
            logger.detachAppender(lines);
        }
        assertThat(lines.list).extracting(ch.qos.logback.classic.spi.ILoggingEvent::getFormattedMessage)
                .singleElement(org.assertj.core.api.InstanceOfAssertFactories.STRING)
                .startsWith("Could not fetch a CRL from http://pki.example.gov/a.crl 2026-12-12")
                .doesNotContain("\r", "\n");
    }

    /**
     * OUT-2: what is held is weighed as the heap it takes parsed, not as downloaded. A large
     * list - 300,000 entries, as a big PKI publishes - with room on the heap for one is held
     * alone: fetching a second drops the first.
     */
    @Test
    void largeListsAreWeighedByTheHeapTheyTake() {
        Map<java.math.BigInteger, Instant> revoked = new java.util.HashMap<>();
        Instant when = Instant.now().minusSeconds(86_400);
        for (int i = 1; i <= 300_000; i++) {
            revoked.put(java.math.BigInteger.valueOf(1_000_000_000L + i), when);
        }
        byte[] large = ca.crl(Instant.now().minusSeconds(60), Instant.now().plusSeconds(86_400), revoked);
        long heapOfOne = (long) large.length * CrlStore.HEAP_PER_BYTE;
        // Downloaded, two would fit the old limit three times over; on the heap only one fits.
        properties.setCrlCacheMaxBytes(large.length * 6L);
        properties.setCrlCacheMaxHeap(heapOfOne + heapOfOne / 2);
        FakeSource source = new FakeSource(Duration.ofSeconds(30), () -> large);
        CrlStore store = new CrlStore(properties, source, clock);

        assertThat(store.fetch(List.of("http://a.example.gov/big.crl"), null)).isPresent();
        assertThat(store.fetch(List.of("http://b.example.gov/big.crl"), null)).isPresent();

        assertThat(store.heldHeap()).isEqualTo(heapOfOne).isLessThanOrEqualTo(properties.getCrlCacheMaxHeap());
        store.fetch(List.of("http://b.example.gov/big.crl"), null);
        assertThat(source.calls()).as("b is still held").isEqualTo(2);
        store.fetch(List.of("http://a.example.gov/big.crl"), null);
        assertThat(source.calls()).as("a was dropped and is fetched again").isEqualTo(3);
    }

    /** With nothing configured, the lists held may take a share of the heap the JVM may grow to. */
    @Test
    void theHeapLimitDefaultsToAShareOfTheMaximumHeap() {
        CrlStore store = new CrlStore(properties, new FakeSource(Duration.ofSeconds(1), ca::emptyCrl), clock);
        assertThat(properties.getCrlCacheMaxHeap()).isZero();
        assertThat(store.heapLimit())
                .isEqualTo(Runtime.getRuntime().maxMemory() / 100 * CrlStore.DEFAULT_HEAP_PERCENT);
    }

    /**
     * OUT-2: a list being downloaded and parsed weighs its full size and more before it can be
     * weighed, so only two are under way at once; a third waits for one of them.
     */
    @Test
    void noMoreThanTwoListsAreDownloadedAtOnce() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger inside = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        FakeSource blocking = new FakeSource(Duration.ofSeconds(30), () -> {
            most.accumulateAndGet(inside.incrementAndGet(), Math::max);
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            inside.decrementAndGet();
            return ca.emptyCrl();
        });
        CrlStore store = new CrlStore(properties, blocking, clock);
        java.util.concurrent.ExecutorService workers = java.util.concurrent.Executors.newFixedThreadPool(3);
        try {
            List<java.util.concurrent.Future<Optional<CrlStore.Fetched>>> answers = new java.util.ArrayList<>();
            for (String url : List.of("http://a.example.gov/ca.crl", "http://b.example.gov/ca.crl",
                    "http://c.example.gov/ca.crl")) {
                answers.add(workers.submit(() -> store.fetch(List.of(url), null)));
            }
            Thread.sleep(300);
            assertThat(inside.get()).as("downloading at once").isEqualTo(2);
            release.countDown();
            for (var answer : answers) {
                assertThat(answer.get(10, TimeUnit.SECONDS)).isPresent();
            }
        } finally {
            workers.shutdownNow();
        }
        assertThat(most.get()).isEqualTo(2);
        assertThat(blocking.calls()).isEqualTo(3);
    }

    /**
     * Waiting for room to download is bounded by the caller's patience, as waiting on somebody
     * else's download is; and a list not fetched for want of room is not held against its
     * distribution point - the next caller tries it.
     */
    @Test
    void aCallerWithNoRoomToDownloadGivesUpWithoutHoldingItAgainstThePoint() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        FakeSource slow = new FakeSource(Duration.ofMinutes(5), () -> {
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return ca.emptyCrl();
        });
        FakeSource impatient = new FakeSource(Duration.ofMillis(200), ca::emptyCrl);
        CrlStore store = new CrlStore(properties, slow, clock);
        java.util.concurrent.ExecutorService workers = java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            workers.submit(() -> store.fetch(List.of("http://a.example.gov/ca.crl"), null));
            workers.submit(() -> store.fetch(List.of("http://b.example.gov/ca.crl"), null));
            Thread.sleep(300);

            assertThat(store.fetch(List.of(URL), null, impatient)).isEmpty();
            assertThat(impatient.calls()).isZero();
            release.countDown();
            workers.shutdown();
            assertThat(workers.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
            assertThat(store.fetch(List.of(URL), null, impatient)).isPresent();
            assertThat(impatient.calls()).isEqualTo(1);
        } finally {
            workers.shutdownNow();
        }
    }

    /** Stands in for the network: counts what it is asked, answers what it is told to. */
    private static class FakeSource implements CrlStore.Source {

        private final Duration patience;
        private final Supplier<byte[]> answer;
        private final AtomicInteger calls = new AtomicInteger();

        FakeSource(Duration patience, Supplier<byte[]> answer) {
            this.patience = patience;
            this.answer = answer;
        }

        int calls() {
            return calls.get();
        }

        @Override
        public byte[] get(String url, String accept) throws IOException {
            calls.incrementAndGet();
            return answer == null ? null : answer.get();
        }

        @Override
        public Duration patience() {
            return patience;
        }
    }
}
