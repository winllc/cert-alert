package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.winllc.certalert.cluster.JobLocks;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.mockito.MockedStatic;

/**
 * PQX-10: the classification walk follows a policy changed while it runs, and stops once its
 * lock is lost. An administrator's own walk for a change is refused while this one holds the
 * lock, so this one has to apply it; it used to carry on under the policy it started with,
 * stamping every row with a key already out of date for the next refresh to redo.
 */
class PqcClassificationServiceTest {

    private static final PqcStandards STANDARDS = PqcStandards.bundled();
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 3);

    private final PqcPolicyService policies = mock(PqcPolicyService.class);
    private final PqcClassificationPages pages = mock(PqcClassificationPages.class);
    private final AtomicReference<PqcPolicy> inForce = new AtomicReference<>(policy("nist-ir-8547"));

    /** The cache: each certificate's id and the key it was last classified under. */
    private final Map<Long, String> stamped = new TreeMap<>();

    /** Run after each page is written, as whatever happens meanwhile. */
    private Runnable afterPage = () -> {};

    private PqcClassificationService service;

    @BeforeEach
    void setUp() {
        for (long id = 1; id <= 6; id++) {
            stamped.put(id, null);
        }
        when(policies.current()).thenAnswer(call -> inForce.get());
        when(policies.today()).thenReturn(TODAY);
        when(pages.classifyPage(any(), any(), anyString(), anyLong(), anyInt(), any()))
                .thenAnswer(call -> page(call.getArgument(2), call.getArgument(3), call.getArgument(4)));
        PqcProperties properties = new PqcProperties();
        properties.setPageSize(2);
        service = new PqcClassificationService(policies, pages, properties, mock(JobLocks.class),
                Clock.fixed(TODAY.atStartOfDay(ZoneOffset.UTC).toInstant(), ZoneOffset.UTC));
    }

    @Test
    void aPolicyChangedDuringTheWalkStartsItAgainUnderTheNewOne() {
        PqcPolicy before = inForce.get();
        PqcPolicy after = policy("cnsa-2.0-web");
        // An administrator chooses another framework while the first page is written.
        afterPage = () -> inForce.set(after);

        PqcClassificationService.Run run = service.reclassifyStale();

        assertThat(stamped.values()).containsOnly(after.key(TODAY));
        assertThat(run.policy()).isEqualTo(after.key(TODAY));
        InOrder walked = inOrder(pages);
        walked.verify(pages).classifyPage(eq(before), eq(TODAY), eq(before.key(TODAY)), eq(0L), eq(2), any(Instant.class));
        // From the start again, since what was already walked carries the old key.
        walked.verify(pages).classifyPage(eq(after), eq(TODAY), eq(after.key(TODAY)), eq(0L), eq(2), any(Instant.class));
        verify(pages).recordSnapshot(after.framework().id(), TODAY);
    }

    @Test
    void aWalkWhoseLockIsLostStopsAtItsNextPage() {
        try (MockedStatic<JobLocks> locks = mockStatic(JobLocks.class)) {
            // Held for the first page; lost - another replica may have it now - before the second.
            locks.when(JobLocks::ensureHeld)
                    .thenAnswer(call -> null)
                    .thenThrow(new JobLocks.LockLostException(PqcBackfill.LOCK));

            assertThatThrownBy(service::reclassifyStale).isInstanceOf(JobLocks.LockLostException.class);
        }
        verify(pages, times(1)).classifyPage(any(), any(), anyString(), anyLong(), anyInt(), any());
        verify(pages, never()).recordSnapshot(any(), any());
        // The first page's two rows, and nothing after the lock went.
        assertThat(stamped.values()).filteredOn(java.util.Objects::nonNull).hasSize(2);
    }

    /** One page as the database would answer it: the next rows not under this key, now under it. */
    private PqcClassificationPages.Page page(String key, long afterId, int size) {
        List<Long> stale = stamped.entrySet().stream()
                .filter(row -> row.getKey() > afterId && !key.equals(row.getValue()))
                .map(Map.Entry::getKey)
                .limit(size)
                .toList();
        if (stale.isEmpty()) {
            return new PqcClassificationPages.Page(0, 0, afterId);
        }
        stale.forEach(id -> stamped.put(id, key));
        Runnable meanwhile = afterPage;
        afterPage = () -> {};
        meanwhile.run();
        return new PqcClassificationPages.Page(stale.size(), stale.size(), stale.getLast());
    }

    private static PqcPolicy policy(String framework) {
        return PqcPolicy.of(STANDARDS, STANDARDS.framework(framework).orElseThrow(), Map.of(), true, null, null);
    }
}
