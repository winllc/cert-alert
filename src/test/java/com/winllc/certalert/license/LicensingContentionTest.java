package com.winllc.certalert.license;

import static org.assertj.core.api.Assertions.assertThat;

import com.enssolutions.license.FileLicenseStore;
import com.enssolutions.license.LicenseCheck;
import com.enssolutions.license.LicenseException;
import com.enssolutions.license.LicenseManager;
import com.enssolutions.license.LicenseStore;
import com.winllc.certalert.support.TestLicenses;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.StaticListableBeanFactory;

/**
 * A license store that is slow to answer (a database whose connection pool is busy) holds up
 * only the thread asking it: every other check is answered from the check made last.
 */
class LicensingContentionTest {

    @TempDir
    Path dir;

    @Test
    void aSlowStoreHoldsUpOnlyTheThreadAskingIt() throws Exception {
        SlowStore store = new SlowStore(new FileLicenseStore(dir.resolve("license.lic"), dir.resolve("state")));
        LicenseManager manager = new LicenseManager(TestLicenses.PRODUCT, TestLicenses.verifier(), store,
                Optional.empty(), Clock.systemUTC(), Optional.empty());
        TestLicenses.install(manager, TestLicenses.full());
        Licensing licensing = new Licensing(manager, new StaticListableBeanFactory().getBeanProvider(
                com.winllc.certalert.audit.LicenseAudit.class));
        assertThat(licensing.isFullyLicensed()).isTrue();

        store.blockNextRead();
        CompletableFuture<LicenseCheck> asking = CompletableFuture.supplyAsync(licensing::current);
        assertThat(store.reading.await(5, TimeUnit.SECONDS)).isTrue();

        // Before, this waited on the manager's lock for as long as the store took to answer.
        CompletableFuture<Boolean> other = CompletableFuture.supplyAsync(licensing::isFullyLicensed);
        assertThat(other.get(2, TimeUnit.SECONDS)).isTrue();
        assertThat(asking).isNotDone();

        store.release.countDown();
        assertThat(asking.get(5, TimeUnit.SECONDS).isFullyLicensed()).isTrue();
    }

    @Test
    void aLicenseRemovedIsSeenByTheNextCheck() throws Exception {
        LicenseManager manager = new LicenseManager(TestLicenses.PRODUCT, TestLicenses.verifier(),
                dir.resolve("license.lic"), dir.resolve("state"), Optional.empty(), Clock.systemUTC());
        TestLicenses.install(manager, TestLicenses.full());
        Licensing licensing = new Licensing(manager, new StaticListableBeanFactory().getBeanProvider(
                com.winllc.certalert.audit.LicenseAudit.class));
        assertThat(licensing.isFullyLicensed()).isTrue();

        Files.delete(dir.resolve("license.lic"));

        assertThat(licensing.isFullyLicensed()).isFalse();
    }

    /** A file store whose next license read waits until it is released. */
    private static final class SlowStore implements LicenseStore {
        private final LicenseStore inner;
        private volatile boolean block;
        final CountDownLatch reading = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);

        SlowStore(LicenseStore inner) {
            this.inner = inner;
        }

        void blockNextRead() {
            block = true;
        }

        @Override
        public Optional<Object> licenseVersion() throws IOException {
            if (block) {
                block = false;
                reading.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return inner.licenseVersion();
        }

        @Override
        public Optional<StoredLicense> readLicense() throws IOException, LicenseException {
            return inner.readLicense();
        }

        @Override
        public void writeLicense(String text) throws IOException {
            inner.writeLicense(text);
        }

        @Override
        public String installationId(String candidate) throws IOException {
            return inner.installationId(candidate);
        }

        @Override
        public int highestRevision(String licenseId) throws IOException {
            return inner.highestRevision(licenseId);
        }

        @Override
        public int raiseRevision(String licenseId, int revision) throws IOException {
            return inner.raiseRevision(licenseId, revision);
        }

        @Override
        public Optional<Instant> raiseLatestTimeSeen(Instant time) throws IOException {
            return inner.raiseLatestTimeSeen(time);
        }

        @Override
        public Duration recheckInterval() {
            return Duration.ZERO;
        }

        @Override
        public String location() {
            return inner.location();
        }
    }
}
