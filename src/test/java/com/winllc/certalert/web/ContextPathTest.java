package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Served under a context path ({@code server.servlet.context-path}), every page and every
 * script asks for the application where it is, not at the root of the host (FE-9).
 *
 * <p>The server's links carry the context path through {@code @{...}}. The scripts build
 * theirs with {@code CertAlert.url(path)}, from the {@code cert-alert-base} meta every page
 * carries; a script that wrote {@code '/api/v1/...'} as it stands asked the root instead, so
 * under a context path its table stayed empty, its buttons were answered 404, and a session
 * that had lapsed was sent to a sign-in page that is not there. The first two tests hold the
 * sources to that, so a call written tomorrow cannot forget; the a11y scan runs the pages
 * under a context path ({@code ContextPathScanTest}) and fails on any request that misses.
 */
@SpringBootTest
@ActiveProfiles("test")
@WithMockUser(roles = "USER")
class ContextPathTest {

    /**
     * A string literal that is a path from the root - a quote, a slash and a letter - unless
     * it is a regular expression's quote ({@code /"/g}) or a CSS attribute selector's value
     * ({@code [action$="/login"]}), neither of which is fetched.
     */
    private static final Pattern ROOT_LITERAL = Pattern.compile("(?<![$^*~|]=)(?<!/)(['\"])/[A-Za-z]");

    /** Markup a script writes whose link starts at the root: {@code href="/users/' + id}. */
    private static final Pattern ROOT_MARKUP = Pattern.compile("\\b(?:href|src|action)=\\\\?[\"']/(?![/\"'])");

    /** Markup in a template that links from the root without {@code @{...}}. */
    private static final Pattern RAW_TEMPLATE_LINK = Pattern.compile("(?<![\\w:-])(?:href|src|action)=\"/(?!/)");

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @Test
    void everyUrlAScriptBuildsGoesThroughTheHelper() throws Exception {
        Resource[] scripts = new PathMatchingResourcePatternResolver().getResources("classpath:/static/js/*.js");
        assertThat(scripts).hasSizeGreaterThan(20);
        List<String> found = new ArrayList<>();
        for (Resource script : scripts) {
            String name = script.getFilename();
            String[] lines = script.getContentAsString(StandardCharsets.UTF_8).split("\n", -1);
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                String trimmed = line.strip();
                if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) {
                    continue;
                }
                Matcher literal = ROOT_LITERAL.matcher(line);
                while (literal.find()) {
                    String before = line.substring(0, literal.start()).stripTrailing();
                    // Passed to the helper; or appended to a URL the helper already built.
                    boolean built = before.endsWith("CertAlert.url(")
                            || (name.equals("directory-table.js") && before.matches(".*(?<![\\w$.])url\\("))
                            || before.endsWith("+");
                    if (!built) {
                        found.add(name + ":" + (i + 1) + ": " + trimmed);
                    }
                }
                if (ROOT_MARKUP.matcher(line).find()) {
                    found.add(name + ":" + (i + 1) + ": " + trimmed);
                }
            }
        }
        assertThat(found)
                .as("paths from the root that do not go through CertAlert.url(), which adds the context path")
                .isEmpty();
    }

    @Test
    void theTemplatesLinkThroughTheContextPath() throws Exception {
        Resource[] templates = new PathMatchingResourcePatternResolver().getResources("classpath:/templates/**/*.html");
        assertThat(templates).hasSizeGreaterThan(15);
        List<String> found = new ArrayList<>();
        for (Resource template : templates) {
            String[] lines = template.getContentAsString(StandardCharsets.UTF_8).split("\n", -1);
            for (int i = 0; i < lines.length; i++) {
                if (RAW_TEMPLATE_LINK.matcher(lines[i]).find()) {
                    found.add(template.getFilename() + ":" + (i + 1) + ": " + lines[i].strip());
                }
            }
        }
        assertThat(found).as("links from the root that do not go through @{...}").isEmpty();
    }

    /** What the scripts build their URLs from, and the one link that was written out, under /ca and at the root. */
    @Test
    void aPageUnderAContextPathCarriesIt() throws Exception {
        String underCa = mockMvc.perform(get("/ca/metrics").contextPath("/ca"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(underCa)
                .contains("<meta name=\"cert-alert-base\" content=\"/ca/\">")
                .contains("href=\"/ca/servers?risk=any&amp;certState=\"");

        String atRoot = mockMvc.perform(get("/metrics"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(atRoot)
                .contains("<meta name=\"cert-alert-base\" content=\"/\">")
                .contains("href=\"/servers?risk=any&amp;certState=\"");
    }
}
