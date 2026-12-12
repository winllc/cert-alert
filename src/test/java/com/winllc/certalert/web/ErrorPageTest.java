package com.winllc.certalert.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * What a failure looks like to each of the two audiences.
 *
 * <p>The same exceptions have to reach a browser as a page and a script as problem detail,
 * so every case here is asked for twice. The point being held down is that neither answer
 * leaks into the other's medium: a mistyped address in a browser used to serve JSON.
 */
@SpringBootTest
@ActiveProfiles("test")
@WithMockUser(roles = "USER")
@org.junit.jupiter.api.extension.ExtendWith(org.springframework.boot.test.system.OutputCaptureExtension.class)
class ErrorPageTest {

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
    void anAddressThatMatchesNothingIsAPageForABrowser() throws Exception {
        mockMvc.perform(get("/no-such-page").accept(MediaType.TEXT_HTML))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(view().name("error"))
                // The page picks its wording from this rather than printing the exception.
                .andExpect(model().attribute("status", 404))
                .andExpect(model().attribute("path", "/no-such-page"));
    }

    @Test
    void andIsProblemDetailForEverythingElse() throws Exception {
        mockMvc.perform(get("/no-such-page").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(404));
    }

    /**
     * The API answers JSON whatever the caller said it accepts. A browser pointed at an
     * endpoint is still a script's endpoint, and a page there would break the caller that
     * meant to parse it.
     */
    @Test
    void theApiStaysJsonEvenWhenAskedForHtml() throws Exception {
        mockMvc.perform(get("/api/v1/nope").accept(MediaType.TEXT_HTML))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
    }

    @Test
    void anEntryThatIsNotThereKeepsItsOwnPage() throws Exception {
        // Not the generic page: there is something specific to say about a missing entry,
        // which is that the directory may have stopped publishing it.
        mockMvc.perform(get("/users/99999999").accept(MediaType.TEXT_HTML))
                .andExpect(status().isNotFound())
                .andExpect(view().name("not-found"))
                .andExpect(model().attributeExists("message"));
    }

    @Test
    void andIsProblemDetailOnTheApi() throws Exception {
        mockMvc.perform(get("/api/v1/users/99999999/certificates").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.title").value("Resource not found"))
                .andExpect(jsonPath("$.detail").value("No directory user with id 99999999"));
    }

    /**
     * A caller that says nothing about what it accepts gets the page.
     *
     * <p>Only a request that names a machine format is taken to want one. Saying nothing
     * is what {@code curl} and every other bare client do, and outside the API there is
     * nothing but pages to serve them.
     */
    @Test
    void sayingNothingAboutHtmlStillGetsThePage() throws Exception {
        mockMvc.perform(get("/users/99999999"))
                .andExpect(status().isNotFound())
                .andExpect(view().name("not-found"));

        mockMvc.perform(get("/no-such-page"))
                .andExpect(status().isNotFound())
                .andExpect(view().name("error"));
    }

    /**
     * Reached by Boot's error dispatch, which is what serves a denial from the filter chain
     * - the one path no exception handler here ever sees. Before there was a template of
     * this name it was the Whitelabel page.
     */
    @Test
    void theErrorDispatchRendersTheSamePage() throws Exception {
        mockMvc.perform(get("/error").accept(MediaType.TEXT_HTML))
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(view().name("error"));
    }
    /**
     * WEB-1: a body that will not parse, or a parameter of the wrong type, is the caller's
     * mistake - 400, as the API documents - not a 500 logged at ERROR with a stack trace.
     */
    @Test
    void anUnreadableRequestIsABadRequest() throws Exception {
        mockMvc.perform(get("/api/v1/users/abc/audit").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Invalid request"));
        mockMvc.perform(get("/api/v1/certificates").param("page", "x").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/datatables/users")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{"))
                .andExpect(status().isBadRequest());
    }

    /**
     * What a rejected request is logged with stays on one line: a parameter is decoded before
     * it is converted, so the conversion's message carries any line break the caller encoded,
     * and on the plain console pattern that break started a log line of the caller's own.
     */
    @Test
    void aRejectedRequestCannotForgeALogLine(org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        ch.qos.logback.classic.Logger logger = (ch.qos.logback.classic.Logger)
                org.slf4j.LoggerFactory.getLogger(GlobalExceptionHandler.class);
        ch.qos.logback.classic.Level was = logger.getLevel();
        logger.setLevel(ch.qos.logback.classic.Level.DEBUG);
        try {
            // A number is stripped of whitespace before it is parsed, but not of a terminal escape.
            mockMvc.perform(get("/api/v1/certificates")
                            .param("page", "1\u001b[31m")
                            .accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isBadRequest());
            // A date is not stripped at all.
            mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/datatables/users")
                            .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf())
                            .param("latestExpiryFrom", "2026-01-01\r\nFORGED-LINE level=ERROR")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"draw\":1,\"start\":0,\"length\":10,\"search\":{\"value\":\"\",\"regex\":false},"
                                    + "\"order\":[],\"columns\":[{\"data\":\"uid\",\"name\":\"\",\"searchable\":true,"
                                    + "\"orderable\":true,\"search\":{\"value\":\"\",\"regex\":false}}]}")
                            .accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isBadRequest());
        } finally {
            logger.setLevel(was);
        }
        org.assertj.core.api.Assertions.assertThat(output.getOut())
                .contains("Unreadable request to /api/v1/certificates")
                .contains("Unreadable request to /api/v1/datatables/users");
        org.assertj.core.api.Assertions.assertThat(output.getOut().lines())
                .noneMatch(line -> line.startsWith("FORGED-LINE"))
                .noneMatch(line -> line.contains("\u001b"));
    }

    /** WEB-10: a page whose first row does not fit an offset failed in the data layer as a 500. */
    @Test
    void aPagePastAnyOffsetIsABadRequest() throws Exception {
        mockMvc.perform(get("/api/v1/certificates")
                        .param("page", "2147483647")
                        .param("size", "500")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/v1/servers").param("page", "2147483647").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }
}
