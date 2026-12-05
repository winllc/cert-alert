package com.winllc.certalert.session;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.security.ClientCertificateDetails;
import com.winllc.certalert.security.DirectoryPrincipal;
import com.winllc.certalert.security.sso.OidcDirectoryPrincipal;
import com.winllc.certalert.security.sso.SamlDirectoryPrincipal;
import java.io.ObjectStreamClass;
import java.lang.reflect.Modifier;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * This application's own classes kept in a stored session say which version of themselves
 * they are, rather than leaving the JVM to compute one from their members: otherwise any
 * change to one signs out every session holding it - after an upgrade, and back and forth
 * during a rolling one. The versions are the ones sessions were already stored with.
 */
class SessionPrincipalVersionsTest {

    @Test
    void everyClassKeptInASessionDeclaresTheVersionSessionsWereStoredWith() throws Exception {
        Map<Class<?>, Long> versions = Map.of(
                DirectoryPrincipal.class, 6390556924171909381L,
                OidcDirectoryPrincipal.class, 6614658154706621047L,
                SamlDirectoryPrincipal.class, 1436213117866563979L,
                ClientCertificateDetails.class, 7180018124435872627L);
        for (Map.Entry<Class<?>, Long> version : versions.entrySet()) {
            var declared = version.getKey().getDeclaredField("serialVersionUID");
            assertThat(Modifier.isStatic(declared.getModifiers())).as(version.getKey().getName()).isTrue();
            assertThat(ObjectStreamClass.lookup(version.getKey()).getSerialVersionUID())
                    .as(version.getKey().getName())
                    .isEqualTo(version.getValue());
        }
    }
}
