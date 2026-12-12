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
 * What the pages are made of: kept by the browser for a year at an address that names their
 * content, otherwise kept and answered 304 by their content's ETag; served with the baseline's
 * headers, and never signing anybody in. The pages are not cached.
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

    /**
     * The address a page links names the content: the script's own MD5, the library's version in
     * the jar. Such an address is kept by the browser for a year without asking again, and is the
     * same file as the plain address, which is still served as before.
     */
    @Test
    void anAddressThatNamesItsContentIsKeptForAYear(
            @Autowired org.springframework.web.servlet.resource.ResourceUrlProvider urls) throws Exception {
        for (String plain : List.of("/js/session-timeout.js", "/css/app.css")) {
            byte[] content = new org.springframework.core.io.ClassPathResource("static" + plain).getContentAsByteArray();
            String hash = org.springframework.util.DigestUtils.md5DigestAsHex(content);
            String linked = urls.getForLookupPath(plain);
            assertThat(linked).as(plain).isEqualTo(plain.replaceFirst("\\.(js|css)$", "-" + hash + ".$1"));
            assertKeptForAYear(linked, content);
        }

        String library = urls.getForLookupPath("/webjars/jquery/jquery.min.js");
        assertThat(library).matches("/webjars/jquery/\\d[^/]*/jquery\\.min\\.js");
        assertKeptForAYear(library, mockMvc.perform(get("/webjars/jquery/jquery.min.js"))
                .andReturn().getResponse().getContentAsByteArray());
    }

    /**
     * During a rolling update a page from one release asks a replica still on the other for its
     * addresses: the file there is served rather than nothing, but not kept, so the browser asks
     * again once every replica has the new one.
     */
    @Test
    void anAddressNamingOtherContentIsServedButNotKept() throws Exception {
        String otherHash = "0".repeat(32);
        for (String[] pair : List.of(
                new String[] {"/js/session-timeout-" + otherHash + ".js", "/js/session-timeout.js"},
                new String[] {"/css/app-" + otherHash + ".css", "/css/app.css"},
                new String[] {"/webjars/jquery/1.0.0/jquery.min.js", "/webjars/jquery/jquery.min.js"})) {
            MockHttpServletResponse served = mockMvc.perform(get(pair[0])).andReturn().getResponse();
            assertThat(served.getStatus()).as(pair[0]).isEqualTo(200);
            assertThat(served.getHeader("Cache-Control")).as(pair[0]).isEqualTo("no-cache");
            assertThat(served.getContentAsByteArray()).as(pair[0])
                    .isEqualTo(mockMvc.perform(get(pair[1])).andReturn().getResponse().getContentAsByteArray());
        }
        assertThat(mockMvc.perform(get("/js/no-such-script-" + otherHash + ".js")).andReturn().getResponse().getStatus())
                .isEqualTo(404);
        assertThat(mockMvc.perform(get("/webjars/jquery/1.0.0/no-such-file.js")).andReturn().getResponse().getStatus())
                .isEqualTo(404);
    }

    /** Every library the layout links is in the jar, at the address the pages are given for it. */
    @Test
    void everyLibraryTheLayoutLinksIsThere(
            @Autowired org.springframework.web.servlet.resource.ResourceUrlProvider urls) throws Exception {
        String layout = new org.springframework.core.io.ClassPathResource("templates/fragments/layout.html")
                .getContentAsString(java.nio.charset.StandardCharsets.UTF_8);
        java.util.regex.Matcher links = java.util.regex.Pattern.compile("@\\{(/webjars/[^}]+)}").matcher(layout);
        List<String> found = new java.util.ArrayList<>();
        while (links.find()) {
            found.add(links.group(1));
        }
        assertThat(found).contains("/webjars/datatables/js/dataTables.min.js").hasSizeGreaterThanOrEqualTo(6);
        for (String link : found) {
            assertThat(mockMvc.perform(get(link)).andReturn().getResponse().getStatus()).as(link).isEqualTo(200);
            String linked = urls.getForLookupPath(link);
            assertThat(linked).as(link).isNotEqualTo(link);
            assertThat(mockMvc.perform(get(linked)).andReturn().getResponse().getHeader("Cache-Control")).as(linked)
                    .isEqualTo("max-age=31536000, public, immutable");
        }
    }

    private void assertKeptForAYear(String address, byte[] content) throws Exception {
        MockHttpServletResponse served = mockMvc.perform(get(address)).andReturn().getResponse();
        assertThat(served.getStatus()).as(address).isEqualTo(200);
        assertThat(served.getHeader("Cache-Control")).as(address).isEqualTo("max-age=31536000, public, immutable");
        assertThat(served.getHeader("X-Content-Type-Options")).as(address).isEqualTo("nosniff");
        assertThat(served.getContentAsByteArray()).as(address).isEqualTo(content);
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
