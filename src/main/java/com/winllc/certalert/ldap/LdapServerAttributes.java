package com.winllc.certalert.ldap;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.DirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.directory.SearchControls;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ldap.core.ContextMapper;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.support.LdapUtils;
import org.springframework.stereotype.Component;

/**
 * Reads and writes attributes on one directory entry, by its distinguished name.
 *
 * <p>The managed attributes are the directory's own, so this is where they live: read when
 * a page asks for them and written straight back when somebody changes one. Nothing is
 * cached in between, because a copy of an attribute that can be edited in two places is a
 * copy that will disagree with itself.
 *
 * <p>Works through {@link DirectoryEntryConnection}, which is rooted at nothing: a cached
 * entry carries the absolute name the directory gave it, and the application's own context
 * source would resolve that again under {@code spring.ldap.base}.
 */
@Component
public class LdapServerAttributes {

    private static final Logger log = LoggerFactory.getLogger(LdapServerAttributes.class);

    private final LdapTemplate template;
    private final DirectoryEntryMapper mapper;
    private final LdapProperties properties;
    private final boolean credentialled;

    public LdapServerAttributes(
            DirectoryEntryConnection connection, DirectoryEntryMapper mapper, LdapProperties properties) {

        this.template = connection.template();
        this.credentialled = connection.isCredentialled();
        this.mapper = mapper;
        this.properties = properties;
    }

    /**
     * What the entry holds for each of these attributes, in the directory's own order.
     *
     * @return a value list per attribute asked for; an attribute the entry does not carry
     *     is absent rather than empty, which is the same thing to every caller here
     */
    public Map<String, List<String>> read(String dn, Collection<String> attributes) {
        if (attributes.isEmpty()) {
            return Map.of();
        }
        SearchControls controls = OneEntry.controls(attributes.toArray(String[]::new));

        // An LdapName, not the String: as a String the DN is parsed as a JNDI composite name,
        // where "/" separates components and "\\" escapes - so cn=HTTP/web01,... was never found (SYNC-1).
        List<Map<String, List<String>>> found = template.search(
                LdapUtils.newLdapName(dn), "(objectClass=*)", controls, (ContextMapper<Map<String, List<String>>>) ctx -> {
                    try {
                        Attributes source = ((DirContextOperations) ctx).getAttributes();
                        Map<String, List<String>> held = new LinkedHashMap<>();
                        for (String attribute : attributes) {
                            List<String> values = List.copyOf(LdapAttributes.strings(source, attribute));
                            if (!values.isEmpty()) {
                                held.put(attribute, values);
                            }
                        }
                        return held;
                    } catch (NamingException e) {
                        throw new DirectoryReadException("Failed to read " + dn, e);
                    }
                });
        return found.isEmpty() ? Map.of() : found.getFirst();
    }

    /**
     * Makes the entry hold exactly these values for this attribute.
     *
     * <p>One replace rather than adds and removes: the page edits an attribute as a whole,
     * and a replace is atomic where a sequence is not. An empty list takes the attribute off
     * the entry, which is what "no value" means in a directory - there is no such thing as
     * an attribute present and empty.
     */
    public void replace(String dn, String attribute, List<String> values) {
        BasicAttribute replacement = new BasicAttribute(attribute);
        values.forEach(replacement::add);
        template.modifyAttributes(LdapUtils.newLdapName(dn), new ModificationItem[] {
            new ModificationItem(DirContext.REPLACE_ATTRIBUTE, replacement)
        });
        log.info("Set {} on {} to {}", attribute, dn, values.isEmpty() ? "nothing" : values);
    }

    /** The entry as the sweep would read it, so a cached copy can be brought back in step. */
    public LdapServerEntry reread(String dn) {
        SearchControls controls = OneEntry.controls(mapper.serverAttributes());

        List<LdapServerEntry> found = template.search(
                LdapUtils.newLdapName(dn), properties.getServer().getSearchFilter(), controls, (ContextMapper<LdapServerEntry>) ctx -> {
                    try {
                        return mapper.toServer((DirContextOperations) ctx);
                    } catch (NamingException e) {
                        throw new DirectoryReadException("Failed to read " + dn, e);
                    }
                });
        return found.isEmpty() ? null : found.getFirst();
    }

    /**
     * Whether this application binds as anybody. An anonymous connection can read a public
     * directory and will not be writing to it, so the pages say so rather than offering an
     * edit that the directory will refuse.
     */
    public boolean canWrite() {
        return credentialled;
    }

    /** Attribute names, deduplicated and in a stable order. */
    public static List<String> namesOf(Collection<String> attributes) {
        List<String> names = new ArrayList<>();
        attributes.stream()
                .filter(name -> name != null && !name.isBlank())
                .map(String::trim)
                .forEach(name -> {
                    if (names.stream().noneMatch(seen -> seen.equalsIgnoreCase(name))) {
                        names.add(name);
                    }
                });
        return names;
    }
}
