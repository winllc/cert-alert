package com.winllc.certalert.ldap;

import java.util.List;
import java.util.function.Consumer;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ldap.control.PagedResultsCookie;
import org.springframework.ldap.control.PagedResultsDirContextProcessor;
import org.springframework.ldap.core.ContextMapper;
import org.springframework.ldap.core.ContextSource;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.core.support.SingleContextSource;
import org.springframework.stereotype.Component;

/**
 * Reads IC Persons and IC Non-Person Entities out of the directory.
 *
 * <p>Results are handed to a consumer a page at a time and never collected into a list.
 * On a directory of 100,000+ entries, each carrying certificates of a kilobyte or two,
 * materialising the whole result set would cost hundreds of megabytes before a single row
 * reached the database; this way only one page is ever live.
 *
 * <p>Searches are paged for the same reason they are streamed: every directory enforces an
 * administrative size limit, and an unpaged search silently stops there, which here would
 * mean quietly forgetting certificates.
 *
 * <p>A search the directory cuts short at its size limit fails, rather than ending as if it
 * had read everything: some servers count that limit across all the pages of a search, not
 * per page, and a sweep that believed a truncated result would stop alerting on everybody
 * past the limit. Only where {@code count-limit} asks for fewer entries on purpose is the
 * limit an expected end.
 */
@Component
public class LdapDirectoryClient {

    private static final Logger log = LoggerFactory.getLogger(LdapDirectoryClient.class);

    private final ContextSource contextSource;
    private final LdapProperties properties;
    private final DirectoryEntryMapper mapper;

    public LdapDirectoryClient(
            ContextSource contextSource, LdapProperties properties, DirectoryEntryMapper mapper) {
        this.contextSource = contextSource;
        this.properties = properties;
        this.mapper = mapper;
    }

    /**
     * Streams every IC Person to {@code consumer}.
     *
     * @return how many entries were read
     */
    public int forEachUser(Consumer<LdapUserEntry> consumer) {
        LdapProperties.User mapping = properties.getUser();
        return search(
                mapping.getSearchBase(),
                mapping.getSearchFilter(),
                List.of(mapper.userAttributes()),
                consumer,
                mapper::toUser);
    }

    /**
     * Streams every IC Non-Person Entity to {@code consumer}.
     *
     * @return how many entries were read
     */
    public int forEachServer(Consumer<LdapServerEntry> consumer) {
        LdapProperties.Server mapping = properties.getServer();
        return search(
                mapping.getSearchBase(),
                mapping.getSearchFilter(),
                List.of(mapper.serverAttributes()),
                consumer,
                mapper::toServer);
    }

    private <T> int search(
            String base, String filter, List<String> attributes, Consumer<T> consumer, ThrowingMapper<T> mapper) {

        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        controls.setReturningAttributes(attributes.toArray(String[]::new));
        controls.setCountLimit(properties.getCountLimit());
        controls.setTimeLimit((int) properties.getSearchTimeout().toMillis());

        // The mapper runs per entry; handing each result straight to the consumer is what
        // keeps a single page, rather than the whole directory, in memory.
        ContextMapper<Void> contextMapper = ctx -> {
            try {
                consumer.accept(mapper.map((DirContextOperations) ctx));
            } catch (NamingException e) {
                throw new DirectoryReadException("Failed to read entry from the directory", e);
            }
            return null;
        };

        int count = properties.isPaged()
                ? searchPaged(base, filter, controls, contextMapper)
                : template(contextSource).search(base, filter, controls, contextMapper).size();
        log.debug("Directory search base='{}' filter='{}' returned {} entries", base, filter, count);
        return count;
    }

    /**
     * Runs the search across pages on a single connection. The paged results control is
     * stateful on the server side, so every page has to travel down the same connection -
     * which is what {@code SingleContextSource} guarantees.
     */
    private int searchPaged(String base, String filter, SearchControls controls, ContextMapper<Void> mapper) {
        // What SingleContextSource.doWithSingleContext does, but on a template that reports a
        // size limit rather than ignoring it.
        DirContext context = contextSource.getReadWriteContext();
        SingleContextSource single = new SingleContextSource(context);
        try {
            LdapTemplate operations = template(single);
            PagedResultsDirContextProcessor processor = new PagedResultsDirContextProcessor(properties.getPageSize());
            // The first entry of each page, kept to tell a search that moves on from one that
            // is being handed the same page again.
            String[] firstOfPage = new String[1];
            ContextMapper<Void> recording = ctx -> {
                if (firstOfPage[0] == null) {
                    firstOfPage[0] = ((DirContextOperations) ctx).getNameInNamespace();
                }
                return mapper.mapFromContext(ctx);
            };
            int total = 0;
            int page = 0;
            PagedResultsCookie cookie = null;
            String firstOfLastPage = null;
            do {
                firstOfPage[0] = null;
                // The returned list holds one null per entry; the consumer already has the
                // data, so nothing accumulates here beyond the page's own row count.
                total += operations.search(base, filter, controls, recording, processor).size();
                if (++page % 20 == 0) {
                    log.info("Directory search in progress: {} entries read from '{}'", total, base);
                }
                if (processor.hasMore()) {
                    cookie = nextCookie(processor, cookie, base);
                    if (firstOfPage[0] != null && firstOfPage[0].equals(firstOfLastPage)) {
                        throw new DirectoryReadException("The directory answered a paged search of '" + base
                                + "' with the same page twice, so the search would read it for ever", null);
                    }
                }
                firstOfLastPage = firstOfPage[0];
            } while (processor.hasMore());
            return total;
        } finally {
            single.destroy();
        }
    }

    /**
     * The cookie the next page will be asked for with, after checking that the directory sent
     * one.
     *
     * <p>The processor only learns that a search is finished from a response control with an
     * empty cookie. Where no response control comes back at all - some proxies and virtual
     * directories strip it - it still says there is more, and the next request goes out with
     * the cookie it already had, or with none, which starts the search again from the first
     * page. The sweep would read the same entries for ever, so it fails instead, and the
     * directory's operator can turn {@code paged} off or fix the proxy.
     *
     * <p>An unchanged cookie is not a fault in itself: 389 Directory Server, for one, keeps a
     * search's position on the connection and hands back the same cookie for every page. A
     * server that is really stuck shows it by sending the same page again, which
     * {@link #searchPaged} checks.
     */
    private static PagedResultsCookie nextCookie(
            PagedResultsDirContextProcessor processor, PagedResultsCookie previous, String base) {
        // The processor replaces its cookie object only when a response control arrives, so
        // the same object as last time means this page came back without one.
        PagedResultsCookie current = processor.getCookie();
        byte[] value = current == null || current == previous ? null : current.getCookie();
        if (value == null || value.length == 0) {
            throw new DirectoryReadException("The directory answered a paged search of '" + base
                    + "' without a paged results response control, so the search cannot move past this page", null);
        }
        return current;
    }

    /**
     * A template that throws {@code SizeLimitExceededException} where the directory stopped
     * early - unless {@code count-limit} set that limit, when stopping there is the point.
     */
    private LdapTemplate template(ContextSource source) {
        LdapTemplate template = new LdapTemplate(source);
        template.setIgnoreSizeLimitExceededException(properties.getCountLimit() > 0);
        return template;
    }

    /** Maps one entry, allowed to fail the way JNDI does. */
    @FunctionalInterface
    private interface ThrowingMapper<T> {
        T map(DirContextOperations ctx) throws NamingException;
    }
}
