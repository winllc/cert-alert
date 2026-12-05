package com.winllc.certalert.ldap;

import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.SearchControls;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.ldap.core.ContextMapper;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.stereotype.Component;

/**
 * Reads the directory's changelog.
 *
 * <p>Runs on its own base-less connection, because the changelog suffix and the root DSE
 * both sit outside the data tree the rest of the application works in.
 */
@Component
@ConditionalOnProperty(prefix = "cert-alert.ldap.changelog", name = "enabled", havingValue = "true")
public class LdapChangelogClient {

    private static final Logger log = LoggerFactory.getLogger(LdapChangelogClient.class);

    private final LdapTemplate ldapTemplate;
    private final ChangelogProperties properties;

    /** Said once: a directory that compares change numbers as text does so on every poll. */
    private volatile boolean textOrderingNoted;

    public LdapChangelogClient(ChangelogConnection connection, ChangelogProperties properties) {
        this.ldapTemplate = connection.template();
        this.properties = properties;
    }

    /**
     * The range of change numbers the directory still holds, read from the root DSE.
     *
     * <p>Returns {@link ChangelogBounds#UNKNOWN} rather than failing when the directory
     * publishes nothing: the bounds inform gap detection and lag reporting, and neither is
     * worth stopping the connector over.
     */
    public ChangelogBounds readBounds() {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.OBJECT_SCOPE);
        controls.setReturningAttributes(new String[] {
            properties.getFirstChangeNumberAttribute(), properties.getLastChangeNumberAttribute()
        });

        try {
            List<ChangelogBounds> found = ldapTemplate.search("", "(objectClass=*)", controls,
                    (ContextMapper<ChangelogBounds>) ctx -> {
                        Attributes attributes = ((DirContextOperations) ctx).getAttributes();
                        return new ChangelogBounds(
                                readLong(attributes, properties.getFirstChangeNumberAttribute()),
                                readLong(attributes, properties.getLastChangeNumberAttribute()));
                    });
            return found.isEmpty() ? ChangelogBounds.UNKNOWN : found.getFirst();
        } catch (RuntimeException e) {
            log.debug("Directory published no change number bounds on the root DSE", e);
            return ChangelogBounds.UNKNOWN;
        }
    }

    /**
     * What one read found: the changes, in order, and how far it has read for certain.
     *
     * @param readThrough every change up to and including this number that the filter
     *     selects is in {@code changes}; past the last of them, the cursor may move here
     *     without anything being missed. Never beyond what the directory had recorded when
     *     the read began.
     */
    public record Batch(List<ChangelogEntry> changes, long readThrough) {}

    /**
     * The next batch of changes after {@code afterChangeNumber}, in order.
     *
     * <p>The read asks for a window, {@code afterChangeNumber+1} to
     * {@code afterChangeNumber+batchSize} ({@code {0}} and {@code {1}} in the filter), so that
     * every change it selects fits under the count limit. Unbounded above, a directory free to
     * return any {@code batchSize} of the matching entries - no sort is requested - could
     * return later changes and leave out earlier ones, which the cursor would then move past
     * for good.
     *
     * <p>Every entry's number is re-checked here rather than trusted from the filter. The
     * filter's matching rule depends on the directory having {@code changeNumber} indexed
     * with an integer ordering rule, and where it does not the comparison quietly becomes a
     * string one: {@code "95" >= "100"}, and {@code "100" <= "95"}. A window that crosses from
     * two digits to three can then select some of its changes and not others, or none, and a
     * cursor that relied on it would skip the rest, or stop for good. So where the directory
     * says how far it has got, the read is checked against it: a window that did not come back
     * with every number up to there is read again by equality ({@code changeNumber=96},
     * {@code =97}, ...), which no ordering rule can get wrong, and whatever that finds is the
     * window - numbers it does not find, trimmed or never written, are stepped over. A
     * directory whose changelog numbers run without holes, read through a filter that selects
     * every change, needs that second read only when it gets the ordering wrong.
     *
     * @param lastAvailable the directory's newest change number when the poll began, where
     *     it publishes one
     */
    public Batch readChanges(long afterChangeNumber, int batchSize, Long lastAvailable) {
        long from = afterChangeNumber + 1;
        long to = afterChangeNumber + batchSize;
        if (lastAvailable != null && lastAvailable <= afterChangeNumber) {
            return new Batch(List.of(), afterChangeNumber);
        }
        String filter = MessageFormat.format(properties.getFilter(), String.valueOf(from), String.valueOf(to));
        List<ChangelogEntry> raw = search(filter, batchSize);

        if (lastAvailable == null) {
            // Nothing to check the read against: take what it found.
            List<ChangelogEntry> window = within(raw, afterChangeNumber, to);
            if (raw.size() > window.size()) {
                noteTextOrdering(raw.size() - window.size());
            }
            return new Batch(window, window.isEmpty() ? afterChangeNumber : window.getLast().changeNumber());
        }
        // Only what the directory had recorded when the poll began: a change numbered after
        // that may still be being written, and is read next time.
        long end = Math.min(to, lastAvailable);
        List<ChangelogEntry> window = within(raw, afterChangeNumber, end);
        if (window.size() == end - afterChangeNumber) {
            return new Batch(window, end);
        }
        if (raw.size() > within(raw, afterChangeNumber, to).size()) {
            noteTextOrdering(raw.size() - window.size());
        }
        window = within(search(byEquality(from, end), batchSize), afterChangeNumber, end);
        log.debug("Read changes {} to {} again by number: {} found", from, end, window.size());
        return new Batch(window, end);
    }

    private List<ChangelogEntry> search(String filter, int limit) {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.ONELEVEL_SCOPE);
        controls.setCountLimit(limit);
        controls.setReturningAttributes(new String[] {
            properties.getChangeNumberAttribute(),
            properties.getTargetDnAttribute(),
            properties.getChangeTypeAttribute(),
            properties.getNewRdnAttribute(),
            properties.getNewSuperiorAttribute()
        });
        List<ChangelogEntry> entries = ldapTemplate.search(
                properties.getBaseDn(), filter, controls, (ContextMapper<ChangelogEntry>) ctx -> {
                    try {
                        return toEntry(((DirContextOperations) ctx).getAttributes());
                    } catch (NamingException e) {
                        throw new DirectoryReadException("Failed to read a changelog entry", e);
                    }
                });
        List<ChangelogEntry> found = new ArrayList<>(entries.size());
        for (ChangelogEntry entry : entries) {
            if (entry != null) {
                found.add(entry);
            }
        }
        return found;
    }

    private static List<ChangelogEntry> within(List<ChangelogEntry> entries, long after, long to) {
        List<ChangelogEntry> ordered = new ArrayList<>(entries.size());
        for (ChangelogEntry entry : entries) {
            if (entry.changeNumber() > after && entry.changeNumber() <= to) {
                ordered.add(entry);
            }
        }
        ordered.sort(Comparator.comparingLong(ChangelogEntry::changeNumber));
        return ordered;
    }

    /** {@code (|(changeNumber=from)...(changeNumber=to))}: exact, whatever the ordering rule. */
    private String byEquality(long from, long to) {
        StringBuilder filter = new StringBuilder("(|");
        for (long number = from; number <= to; number++) {
            filter.append('(').append(properties.getChangeNumberAttribute()).append('=').append(number).append(')');
        }
        return filter.append(')').toString();
    }

    private void noteTextOrdering(int outside) {
        if (!textOrderingNoted) {
            textOrderingNoted = true;
            log.warn("The changelog filter selected {} change(s) outside the window it asked for: the directory is "
                    + "comparing '{}' as text. Index it with an integer ordering rule; until then windows it gets "
                    + "wrong are read again by equality.", outside, properties.getChangeNumberAttribute());
        }
    }

    private ChangelogEntry toEntry(Attributes attributes) throws NamingException {
        Long changeNumber = readLong(attributes, properties.getChangeNumberAttribute());
        String targetDn = LdapAttributes.string(attributes, properties.getTargetDnAttribute());
        if (changeNumber == null || targetDn == null) {
            // Not a change we can act on; the connector counts and steps over it.
            return null;
        }
        return new ChangelogEntry(
                changeNumber,
                targetDn,
                ChangelogEntry.ChangeType.parse(
                        LdapAttributes.string(attributes, properties.getChangeTypeAttribute())),
                LdapAttributes.string(attributes, properties.getNewRdnAttribute()),
                LdapAttributes.string(attributes, properties.getNewSuperiorAttribute()));
    }

    private Long readLong(Attributes attributes, String name) {
        try {
            String value = LdapAttributes.string(attributes, name);
            return value == null ? null : Long.parseLong(value.trim());
        } catch (NamingException | NumberFormatException e) {
            log.debug("Attribute '{}' was not a change number", name, e);
            return null;
        }
    }
}
