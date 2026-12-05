package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** Verification asked for again while it runs answers with the walk in progress, not a second one. */
class AuditVerifierOnceTest {

    @Test
    void aSecondRequestWaitsForTheWalkInProgress() throws Exception {
        AuditStore store = mock(AuditStore.class);
        CountDownLatch walking = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(store.chainState()).thenReturn(new AuditStore.ChainState(0, null, 0, null));
        when(store.after(anyLong(), anyInt())).thenAnswer(call -> {
            walking.countDown();
            release.await(10, TimeUnit.SECONDS);
            return List.of();
        });
        AuditVerifier verifier = new AuditVerifier(store);

        CompletableFuture<AuditVerifier.Result> first = CompletableFuture.supplyAsync(verifier::verifyOnce);
        assertThat(walking.await(5, TimeUnit.SECONDS)).isTrue();
        CompletableFuture<AuditVerifier.Result> second = CompletableFuture.supplyAsync(verifier::verifyOnce);
        Thread.sleep(500); // for the second request to arrive while the first is walking
        release.countDown();

        assertThat(first.get(5, TimeUnit.SECONDS).intact()).isTrue();
        assertThat(second.get(5, TimeUnit.SECONDS)).isSameAs(first.get());
        verify(store, times(1)).after(anyLong(), anyInt());

        // And once it has finished, the next request walks again.
        verifier.verifyOnce();
        verify(store, times(2)).after(anyLong(), anyInt());
    }
}
