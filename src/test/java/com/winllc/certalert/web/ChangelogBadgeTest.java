package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * The header's changelog badge is there when the connector is switched on (and licensed), so its
 * script asks where the connector has got to; LayoutTest checks it is left out, and the question
 * not asked, while the connector is off.
 */
@SpringBootTest(properties = {
    "cert-alert.ldap.changelog.enabled=true",
    "cert-alert.ldap.changelog.auto-start=false"
})
@ActiveProfiles("test")
class ChangelogBadgeTest {

    @Test
    void theBadgeIsThereWhileTheConnectorIsOn(@Autowired WebApplicationContext context) throws Exception {
        String page = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity()).build()
                .perform(get("/users").with(SecurityMockMvcRequestPostProcessors.user("reader").roles("USER")))
                .andReturn().getResponse().getContentAsString();
        assertThat(page).contains("id=\"changelog-status\"");
    }
}
