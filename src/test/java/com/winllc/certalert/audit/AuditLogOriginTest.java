package com.winllc.certalert.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.enssolutions.license.LicenseManager;
import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.transaction.PlatformTransactionManager;

/** The installation id every audit event carries, where it cannot be read at first. */
class AuditLogOriginTest {

    /**
     * The license store unreachable the first time the id is asked for, at startup say. The
     * origin built without it was kept for the life of the process, and every event after,
     * long after the store was back, went without the installation id.
     */
    @Test
    @SuppressWarnings("unchecked")
    void anInstallationIdThatCouldNotBeReadIsAskedForAgain() {
        LicenseManager licenses = mock(LicenseManager.class);
        when(licenses.installationId())
                .thenThrow(new IllegalStateException("Cannot keep the installation id in /var/lib/ens: unreachable"))
                .thenReturn("inst-0123456789");
        AuditLog log = new AuditLog(mock(PlatformTransactionManager.class), mock(AuditSinks.class), licenses,
                mock(ObjectProvider.class), mock(ObjectProvider.class), mock(ObjectProvider.class), Clock.systemUTC());

        assertThat(log.origin().installationId()).isNull();
        // Not asked again on every event meanwhile.
        assertThat(log.origin().installationId()).isNull();

        log.retryOriginNow();
        assertThat(log.origin().installationId()).isEqualTo("inst-0123456789");
        assertThat(log.origin().installationId()).isEqualTo("inst-0123456789");
        org.mockito.Mockito.verify(licenses, org.mockito.Mockito.times(2)).installationId();
    }
}
