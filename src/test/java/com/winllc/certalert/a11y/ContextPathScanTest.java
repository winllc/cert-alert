package com.winllc.certalert.a11y;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

/**
 * The same scan, with the application served under a context path (FE-9): every page, every
 * request its scripts make and every link they draw has to find the application at /ca rather
 * than at the root of the host. The scan fails on a request to the host outside /ca, and on
 * any request the application answers 404, so a script that builds a URL from the root - an
 * empty table, a button answered 404, a lapsed session sent to a sign-in page that is not
 * there - fails it.
 *
 * <p>Tagged {@code a11y} and run by {@code ./gradlew a11yTest} beside {@link AccessibilityScanTest}.
 * Whichever runs first leaves its application up in the test context cache while the other
 * starts, so this one has a demo directory on a port and an in-memory database of its own.
 */
@Tag("a11y")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
            "server.servlet.context-path=/ca",
            "spring.ldap.urls=ldap://localhost:18391",
            "spring.datasource.url=jdbc:h2:mem:cert-alert-demo-context-path;DB_CLOSE_DELAY=-1",
            "cert-alert.banner.enabled=true",
            "cert-alert.banner.text=UNCLASSIFIED//FOR OFFICIAL USE ONLY",
            "ens.consent-banner.enabled=true",
            "server.ssl.enabled=false"
        })
@ActiveProfiles({"test", "demo"})
class ContextPathScanTest {

    @LocalServerPort
    private int port;

    @Test
    void everyPageFindsTheApplicationUnderAContextPath() throws Exception {
        AccessibilityScanTest.scan("http://localhost:" + port + "/ca", "build/reports/a11y-context-path");
    }
}
