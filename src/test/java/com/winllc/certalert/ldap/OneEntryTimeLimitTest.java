package com.winllc.certalert.ldap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.naming.directory.SearchControls;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.ldap.autoconfigure.LdapConnectionDetails;
import org.springframework.ldap.core.ContextMapper;
import org.springframework.ldap.core.LdapTemplate;

/**
 * Every read of a single entry asks the directory to give up after a few seconds, rather
 * than leaving the person waiting on it to the connection's minute-long read timeout.
 */
class OneEntryTimeLimitTest {

    private final LdapTemplate template = mock(LdapTemplate.class);
    private final List<SearchControls> asked = new ArrayList<>();
    private final LdapProperties properties = new LdapProperties();
    private final DirectoryEntryMapper mapper = new DirectoryEntryMapper(properties);

    @BeforeEach
    @SuppressWarnings("unchecked")
    void recordTheControls() {
        when(template.search(anyString(), anyString(), any(SearchControls.class), any(ContextMapper.class)))
                .thenAnswer(call -> {
                    asked.add(call.getArgument(2));
                    return List.of();
                });
        // Entries are read by Name now: a String DN is parsed as a composite name (SYNC-1).
        when(template.search(any(javax.naming.Name.class), anyString(), any(SearchControls.class),
                        any(ContextMapper.class)))
                .thenAnswer(call -> {
                    asked.add(call.getArgument(2));
                    return List.of();
                });
    }

    @Test
    void theServerPagesReadsAndTheCertificateStoreAskForATimeLimit() {
        DirectoryEntryConnection connection = mock(DirectoryEntryConnection.class);
        when(connection.template()).thenReturn(template);
        LdapServerAttributes attributes = new LdapServerAttributes(connection, mapper, properties);
        LdapCertificateStore store = new LdapCertificateStore(connection, properties);

        attributes.read("cn=web,ou=servers,dc=example", Set.of("lifeCycleStatus"));
        attributes.reread("cn=web,ou=servers,dc=example");
        store.read("cn=web,ou=servers,dc=example", "userCertificate");

        assertThat(asked).hasSize(3).allSatisfy(OneEntryTimeLimitTest::oneEntryWithinTheLimit);
    }

    @Test
    void theChangelogsReadsDoToo() {
        ChangelogConnection connection = mock(ChangelogConnection.class);
        when(connection.template()).thenReturn(template);
        LdapConnectionDetails details = mock(LdapConnectionDetails.class);
        when(details.getBase()).thenReturn("dc=example");
        LdapEntryReader reader = new LdapEntryReader(connection, properties, mapper, details);

        reader.readUser("uid=alice,dc=example");
        reader.readServer("cn=web,dc=example");

        assertThat(asked).hasSize(2).allSatisfy(OneEntryTimeLimitTest::oneEntryWithinTheLimit);
    }

    private static void oneEntryWithinTheLimit(SearchControls controls) {
        assertThat(controls.getSearchScope()).isEqualTo(SearchControls.OBJECT_SCOPE);
        assertThat(controls.getCountLimit()).isEqualTo(1);
        assertThat(controls.getTimeLimit()).isPositive().isLessThanOrEqualTo(10_000);
    }
}
