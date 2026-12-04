package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.PqcReadiness;
import java.time.Instant;
import java.time.LocalDate;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * One page of the classification walk in its own transaction, as the expiry refresh's pages
 * are: called through the proxy, so the transaction is per page and no lock is held for the
 * whole walk.
 */
@Service
public class PqcClassificationPages {

    private final PqcReportRepository certificates;
    private final PqcSnapshotRepository snapshots;

    public PqcClassificationPages(PqcReportRepository certificates, PqcSnapshotRepository snapshots) {
        this.certificates = certificates;
        this.snapshots = snapshots;
    }

    /** @param lastId the highest id examined, where the next page starts */
    public record Page(int examined, int changed, long lastId) {}

    @Transactional
    public Page classifyPage(PqcPolicy policy, LocalDate today, String key, long afterId, int size, Instant now) {
        List<CachedCertificate> stale = certificates.findClassifiedOtherwise(key, afterId, PageRequest.of(0, size));
        if (stale.isEmpty()) {
            return new Page(0, 0, afterId);
        }
        int changed = 0;
        for (CachedCertificate certificate : stale) {
            if (PqcClassificationService.classify(certificate, policy, today, now)) {
                changed++;
            }
        }
        return new Page(stale.size(), changed, stale.getLast().getId());
    }

    @Transactional(readOnly = true)
    public long countStale(String key) {
        return certificates.countClassifiedOtherwise(key);
    }

    /** Today's counts by class, replacing any recorded earlier today. */
    @Transactional
    public void recordSnapshot(String framework, LocalDate today) {
        Map<PqcReadiness, Long> counts = new EnumMap<>(PqcReadiness.class);
        for (PqcReportRepository.ReadinessCount row : certificates.countByReadiness()) {
            if (row.getReadiness() != null) {
                counts.put(row.getReadiness(), row.getTotal());
            }
        }
        snapshots.deleteDay(today, framework);
        for (PqcReadiness readiness : PqcReadiness.values()) {
            snapshots.save(new PqcSnapshot(today, framework, readiness, counts.getOrDefault(readiness, 0L)));
        }
    }
}
