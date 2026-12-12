package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.winllc.certalert.config.CertAlertProperties;
import com.winllc.certalert.pqc.PqcClassificationService;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.orm.ObjectOptimisticLockingFailureException;

/** The hourly refresh, page by page (DB-5). */
class CertificateRefreshServiceTest {

    private final CertificateRefreshPageProcessor pages = mock(CertificateRefreshPageProcessor.class);
    private final SyncRunRecorder runs = mock(SyncRunRecorder.class);
    private final CertificateRefreshService refresh = new CertificateRefreshService(
            pages,
            new CertAlertProperties(),
            runs,
            mock(PqcClassificationService.class),
            Clock.fixed(Instant.parse("2026-12-12T03:15:00Z"), ZoneOffset.UTC));

    /**
     * An owner written by a sweep between a page's read and its commit failed the page, and
     * with it every page after it until the next hour. The page is asked again once.
     */
    @Test
    void aPageThatLostARaceWithASweepIsAskedAgainAndTheRunGoesOn() {
        // Later pages first: stubbing calls the mock, and the first page's stub throws.
        when(pages.refreshPage(any(), eq(950L), any(), anyInt()))
                .thenReturn(new CertificateRefreshPageProcessor.RefreshPage(0, 0, 950));
        when(pages.refreshPage(any(), eq(900L), any(), anyInt()))
                .thenReturn(new CertificateRefreshPageProcessor.RefreshPage(40, 1, 950));
        when(pages.refreshPage(any(), eq(0L), any(), anyInt()))
                .thenThrow(new ObjectOptimisticLockingFailureException("DirectoryUser", 7L))
                .thenReturn(new CertificateRefreshPageProcessor.RefreshPage(500, 2, 900));

        DirectorySyncResult result = refresh.refresh();

        assertThat(result.alertsRaised()).isEqualTo(3);
        verify(pages, times(2)).refreshPage(any(), eq(0L), any(), anyInt());
        verify(pages).refreshPage(any(), eq(900L), any(), anyInt());
    }
}
