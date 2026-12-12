package com.winllc.certalert.web;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.repository.DirectoryUserRepository;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Who is offered the controls for the addresses a person answers to, where the deployment lets
 * anybody signed in edit them (contact-editors AUTHENTICATED): everybody but an auditor, whose
 * change ReadOnlyRoleFilter would refuse whatever the page offered (WEB-14).
 */
@SpringBootTest(properties = "cert-alert.security.contact-editors=AUTHENTICATED")
@ActiveProfiles("test")
class UserAddressEditorsTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private DirectoryUserRepository users;

    private MockMvc mockMvc;
    private Long aliceId;

    @BeforeEach
    void seed() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        DirectoryUser alice = new DirectoryUser("uid=alice-addresses,ou=people");
        alice.setUid("alice-addresses");
        alice.refreshIdentifiers("alice-addresses@example.gov");
        alice.markSynced(Instant.now());
        aliceId = users.save(alice).getId();
    }

    @AfterEach
    void clearWhatWasSeeded() {
        users.deleteById(aliceId);
    }

    @Test
    void anAuditorIsNotOfferedWhatWouldBeRefused() throws Exception {
        mockMvc.perform(get("/api/v1/users/" + aliceId + "/addresses").with(auditor()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.editable").value(false));
        // Which is what the server would say to the change.
        mockMvc.perform(post("/api/v1/users/" + aliceId + "/addresses").with(auditor()).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"address\":\"old@example.gov\",\"kind\":\"PERSONAL\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void anybodyElseSignedInIsOfferedThem() throws Exception {
        for (RequestPostProcessor who : new RequestPostProcessor[] {reader(), administratorAndAuditor()}) {
            mockMvc.perform(get("/api/v1/users/" + aliceId + "/addresses").with(who))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.editable").value(true));
        }
    }

    private static RequestPostProcessor auditor() {
        return SecurityMockMvcRequestPostProcessors.user("auditor").roles("USER", "AUDITOR");
    }

    private static RequestPostProcessor reader() {
        return SecurityMockMvcRequestPostProcessors.user("reader").roles("USER");
    }

    /** Both roles: the administrator's wins, as ReadOnlyRoleFilter has it. */
    private static RequestPostProcessor administratorAndAuditor() {
        return SecurityMockMvcRequestPostProcessors.user("root").roles("USER", "ADMIN", "AUDITOR");
    }
}
