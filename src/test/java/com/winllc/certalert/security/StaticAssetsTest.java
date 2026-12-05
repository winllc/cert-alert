package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * What the pages are made of: kept by the browser and answered 304 by their content's ETag,
 * served with the baseline's headers, and never signing anybody in. The pages are not cached.
 */
@SpringBootTest
@ActiveProfiles("test")
@org.springframework.test.context.event.RecordApplicationEvents
class StaticAssetsTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private org.springframework.boot.web.servlet.FilterRegistrationBean<org.springframework.web.filter.ShallowEtagHeaderFilter> etag;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        // The application registers the ETag filter itself; a mock MVC adds only what it is given.
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(etag.getFilter())
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @Test
    void anAssetIsKeptByTheBrowserAndAnsweredUnchangedByItsContent() throws Exception {
        MockHttpServletResponse page = mockMvc.perform(get("/login").accept(MediaType.TEXT_HTML))
                .andReturn().getResponse();
        assertThat(page.getHeader("Cache-Control")).contains("no-store");

        for (String asset : List.of("/js/session-timeout.js", "/css/app.css", "/webjars/jquery/jquery.min.js",
                "/img/logo.png", "/favicon.ico")) {
            MockHttpServletResponse served = mockMvc.perform(get(asset)).andReturn().getResponse();
            assertThat(served.getStatus()).as(asset).isEqualTo(200);
            assertThat(served.getHeader("Cache-Control")).as(asset).isEqualTo("no-cache");
            assertThat(served.getHeader("Last-Modified")).as(asset).isNull();
            assertThat(served.getHeader("X-Content-Type-Options")).as(asset).isEqualTo("nosniff");
            assertThat(served.getHeader("Content-Security-Policy")).as(asset).isNotNull();
            String etag = served.getHeader("ETag");
            assertThat(etag).as(asset).isNotBlank();

            MockHttpServletResponse again = mockMvc.perform(get(asset).header("If-None-Match", etag))
                    .andReturn().getResponse();
            assertThat(again.getStatus()).as(asset).isEqualTo(304);
            assertThat(again.getContentAsByteArray()).as(asset).isEmpty();
        }
    }

    /** Nothing signs anybody in there: a certificate is neither looked up nor recorded. */
    @Test
    void anAssetRequestSignsNobodyIn(@Autowired org.springframework.test.context.event.ApplicationEvents events)
            throws Exception {
        java.time.Instant now = java.time.Instant.now();
        java.security.cert.X509Certificate certificate = com.winllc.certalert.support.TestCertificates.certificateOf(
                com.winllc.certalert.support.TestCertificates.der("nobody@example.gov",
                        now.minus(java.time.Duration.ofDays(1)), now.plus(java.time.Duration.ofDays(30))));

        MockHttpServletResponse served = mockMvc.perform(get("/js/session-timeout.js")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509(certificate)))
                .andReturn().getResponse();

        assertThat(served.getStatus()).isEqualTo(200);
        assertThat(served.getCookie("JSESSIONID")).isNull();
        assertThat(events.stream(org.springframework.security.authentication.event.AbstractAuthenticationEvent.class))
                .isEmpty();
    }

    @Test
    void nothingButReadingIsServedThere() throws Exception {
        assertThat(mockMvc.perform(post("/js/session-timeout.js")).andReturn().getResponse().getStatus())
                .isEqualTo(403);
    }
}
