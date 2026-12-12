package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.winllc.certalert.audit.AuditStore;
import com.winllc.certalert.domain.AuditEvent;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * A download that fails once its first rows are sent is not finished off as though it were
 * whole: the failure is thrown on to the server, which closes the connection rather than
 * ending the response, instead of an error being appended to a 200.
 */
@SpringBootTest
@ActiveProfiles("test")
class FailedDownloadTest {

    @Autowired
    private WebApplicationContext context;

    @MockitoSpyBean
    private AuditStore store;

    @Test
    void anExportThatFailsPartWayIsNotEndedAsIfComplete() throws Exception {
        doAnswer(invocation -> {
            Consumer<AuditEvent> consumer = invocation.getArgument(3);
            // Enough to commit the response, as a real export's first batch does.
            AuditEvent some = store.search(new com.winllc.certalert.audit.AuditQuery(
                    null, null, null, null, null, null, null, null, null, null), 0, 1).getContent().getFirst();
            for (int i = 0; i < 2_000; i++) {
                consumer.accept(some);
            }
            throw new DataAccessResourceFailureException("The database went away");
        }).when(store).forEach(any(), anyLong(), anyInt(), any());
        MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        assertThatThrownBy(() -> mockMvc.perform(post("/api/v1/admin/audit/export").with(csrf())
                        .with(SecurityMockMvcRequestPostProcessors.user("root").roles("USER", "ADMIN"))))
                .rootCause()
                .isInstanceOf(DataAccessResourceFailureException.class);
    }
}
