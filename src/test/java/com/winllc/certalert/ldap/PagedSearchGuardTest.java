package com.winllc.certalert.ldap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.unboundid.asn1.ASN1OctetString;
import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSearchRequest;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSearchResult;
import com.unboundid.ldap.listener.interceptor.InMemoryOperationInterceptor;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Control;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.LDAPResult;
import com.unboundid.ldap.sdk.SearchRequest;
import com.unboundid.ldap.sdk.controls.SimplePagedResultsControl;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.ldap.core.support.LdapContextSource;

/**
 * A directory, or a proxy in front of one, that breaks the paged results conversation. The
 * paging processor only stops when a response control says the search is finished, so a
 * server that drops the control would have the sweep start again from the first page for
 * ever, and one that hands back a stale cookie would have it read one page for ever. Both
 * fail the sweep instead - while a server that simply keeps one cookie for a whole search,
 * as 389 Directory Server does, is still read through.
 *
 * <p>The misbehaviour is put on an in-memory directory by an interceptor, and stops after
 * {@value #TAMPERED_PAGES} pages, so that code without the guard ends (having read the same
 * people over and over) instead of hanging the build.
 */
class PagedSearchGuardTest {

    private static final String BASE = "dc=example,dc=test";
    private static final String PEOPLE = "ou=people," + BASE;
    private static final int PEOPLE_COUNT = 12;
    private static final int PAGE_SIZE = 2;
    private static final int TAMPERED_PAGES = 40;

    private InMemoryDirectoryServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.shutDown(true);
        }
    }

    @Test
    void aServerThatDropsTheResponseControlFailsTheSweep() throws Exception {
        LdapDirectoryClient client = client(new DropResponseControl());

        assertThatThrownBy(() -> client.forEachUser(entry -> {}))
                .isInstanceOf(DirectoryReadException.class)
                .hasMessageContaining("without a paged results response control");
    }

    @Test
    void aServerThatKeepsHandingBackTheFirstCookieFailsTheSweep() throws Exception {
        LdapDirectoryClient client = client(new RepeatFirstCookie());

        assertThatThrownBy(() -> client.forEachUser(entry -> {}))
                .isInstanceOf(DirectoryReadException.class)
                .hasMessageContaining("same page twice");
    }

    /** One cookie for the whole search is how 389 Directory Server pages, and is no fault. */
    @Test
    void aServerThatKeepsOneCookieForTheWholeSearchIsReadThrough() throws Exception {
        List<LdapUserEntry> read = new ArrayList<>();

        int count = client(new OneCookiePerSearch()).forEachUser(read::add);

        assertThat(count).isEqualTo(PEOPLE_COUNT);
        assertThat(read).extracting(LdapUserEntry::dn).doesNotHaveDuplicates().hasSize(PEOPLE_COUNT);
    }

    @Test
    void anHonestServerIsReadThrough() throws Exception {
        List<LdapUserEntry> read = new ArrayList<>();

        int count = client(null).forEachUser(read::add);

        assertThat(count).isEqualTo(PEOPLE_COUNT);
        assertThat(read).extracting(LdapUserEntry::dn).doesNotHaveDuplicates().hasSize(PEOPLE_COUNT);
    }

    private LdapDirectoryClient client(InMemoryOperationInterceptor interceptor) throws Exception {
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(BASE);
        config.setSchema(null);
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("test", 0));
        if (interceptor != null) {
            config.addInMemoryOperationInterceptor(interceptor);
        }
        server = new InMemoryDirectoryServer(config);
        server.startListening();
        server.add(new Entry(BASE, new Attribute("objectClass", "top", "domain"), new Attribute("dc", "example")));
        server.add(new Entry(PEOPLE, new Attribute("objectClass", "top", "organizationalUnit"),
                new Attribute("ou", "people")));
        for (int i = 0; i < PEOPLE_COUNT; i++) {
            server.add(new Entry("uid=person" + i + "," + PEOPLE,
                    new Attribute("objectClass", "top", "icOrgPerson"),
                    new Attribute("uid", "person" + i),
                    new Attribute("mail", "person" + i + "@example.gov")));
        }

        LdapContextSource contextSource = new LdapContextSource();
        contextSource.setUrl("ldap://localhost:" + server.getListenPort());
        contextSource.afterPropertiesSet();

        LdapProperties properties = new LdapProperties();
        properties.setPaged(true);
        properties.setPageSize(PAGE_SIZE);
        properties.getUser().setSearchBase(PEOPLE);
        return new LdapDirectoryClient(contextSource, properties, new DirectoryEntryMapper(properties));
    }

    private static SimplePagedResultsControl pagedControl(Control[] controls) throws LDAPException {
        for (Control control : controls) {
            if (SimplePagedResultsControl.PAGED_RESULTS_OID.equals(control.getOID())) {
                return new SimplePagedResultsControl(control.getOID(), control.isCritical(), control.getValue());
            }
        }
        return null;
    }

    /** The search's result, with its response controls swapped for {@code controls}. */
    private static LDAPResult withControls(LDAPResult result, Control... controls) {
        return new LDAPResult(result.getMessageID(), result.getResultCode(), result.getDiagnosticMessage(),
                result.getMatchedDN(), result.getReferralURLs(), controls);
    }

    /** A proxy that strips the paged results response control off every result. */
    private static final class DropResponseControl extends InMemoryOperationInterceptor {
        private int pages;

        @Override
        public void processSearchResult(InMemoryInterceptedSearchResult result) {
            if (++pages <= TAMPERED_PAGES) {
                result.setResult(withControls(result.getResult()));
            }
        }
    }

    /** A server that answers every page with the cookie it gave for the first one. */
    private static final class RepeatFirstCookie extends InMemoryOperationInterceptor {
        private int pages;
        private ASN1OctetString first;

        @Override
        public void processSearchResult(InMemoryInterceptedSearchResult result) {
            try {
                SimplePagedResultsControl paged = pagedControl(result.getResult().getResponseControls());
                if (paged == null || ++pages > TAMPERED_PAGES) {
                    return;
                }
                if (first == null) {
                    first = paged.getCookie();
                    return;
                }
                result.setResult(withControls(result.getResult(), new SimplePagedResultsControl(paged.getSize(), first)));
            } catch (LDAPException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /**
     * A server that keeps a search's place itself and hands back the same cookie for every
     * page, as 389 Directory Server does. The in-memory directory keeps its place in the
     * cookie, so the interceptor holds the real one and swaps it in and out.
     */
    private static final class OneCookiePerSearch extends InMemoryOperationInterceptor {
        private static final ASN1OctetString SAME = new ASN1OctetString("0");
        private ASN1OctetString real;

        @Override
        public void processSearchRequest(InMemoryInterceptedSearchRequest request) throws LDAPException {
            SimplePagedResultsControl paged = pagedControl(request.getRequest().getControls());
            if (paged != null && paged.getCookie().getValueLength() > 0) {
                SearchRequest copy = request.getRequest().duplicate();
                copy.replaceControl(new SimplePagedResultsControl(paged.getSize(), real, paged.isCritical()));
                request.setRequest(copy);
            }
        }

        @Override
        public void processSearchResult(InMemoryInterceptedSearchResult result) {
            try {
                SimplePagedResultsControl paged = pagedControl(result.getResult().getResponseControls());
                if (paged != null && paged.getCookie().getValueLength() > 0) {
                    real = paged.getCookie();
                    result.setResult(withControls(result.getResult(), new SimplePagedResultsControl(paged.getSize(), SAME)));
                }
            } catch (LDAPException e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
