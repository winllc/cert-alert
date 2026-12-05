package com.winllc.certalert.service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import javax.naming.InvalidNameException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/**
 * Whether one distinguished name is the same as, or under, another.
 *
 * <p>A DN is a path read from the right, one relative name at a time, and that is how it is
 * compared here: {@code cn=web01,ou=Servers,dc=example,dc=com} is under
 * {@code ou=servers, dc=example,dc=com} because its last three components are those three,
 * whatever the case and the spaces around the separators. Comparing the strings instead gets
 * both directions wrong. The spellings differ, so a real match is missed; and
 * {@code cn=x,ou=OtherServers,dc=example,dc=com} ends with the text
 * {@code Servers,dc=example,dc=com} without being anywhere under {@code ou=Servers}. An escaped
 * comma is part of a value, not a separator, so {@code cn=a\,ou=servers,dc=example,dc=com} is
 * an entry directly under {@code dc=example,dc=com} whose name happens to contain a comma.
 *
 * <p>Each component is compared in a canonical spelling: the attribute type and value in
 * lower case, the value unescaped and escaped again one way, the spaces around it dropped,
 * and the parts of a multi-valued component in a fixed order. Attribute types are compared by
 * name as written, so {@code cn} and {@code commonName} are not taken to be the same.
 */
public final class DistinguishedNames {

    /** As long as a directory entry's DN may be here; a base longer than that matches nothing. */
    public static final int MAX_LENGTH = 512;

    private DistinguishedNames() {}

    /**
     * A DN somebody typed, checked and turned into its components.
     *
     * @return the components, rightmost first
     * @throws IllegalArgumentException with a sentence to show them, where it is empty, too
     *     long or not a DN
     */
    public static List<String> parse(String dn) {
        if (dn == null || dn.isBlank()) {
            throw new IllegalArgumentException("A base DN is required, for example ou=servers,dc=example,dc=com");
        }
        String trimmed = dn.strip();
        if (trimmed.length() > MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "A base DN can be at most " + MAX_LENGTH + " characters long; this one is " + trimmed.length());
        }
        Optional<List<String>> components = components(trimmed);
        if (components.isEmpty() || components.get().isEmpty()) {
            throw new IllegalArgumentException("\"" + abbreviate(trimmed)
                    + "\" is not a distinguished name. Write it as attribute=value pairs separated by commas, "
                    + "for example ou=servers,dc=example,dc=com");
        }
        return components.get();
    }

    /**
     * The one spelling every way of writing this DN shares, which is what makes two of them
     * the same base.
     *
     * @throws IllegalArgumentException as {@link #parse} does
     */
    public static String normalise(String dn) {
        return join(parse(dn));
    }

    /**
     * A directory entry's DN in components, rightmost first, or empty where it does not
     * parse. A DN the directory published that cannot be read is not under anything.
     */
    public static Optional<List<String>> components(String dn) {
        if (dn == null) {
            return Optional.empty();
        }
        try {
            LdapName name = new LdapName(dn);
            List<String> components = new ArrayList<>(name.size());
            for (Rdn rdn : name.getRdns()) {
                components.add(component(rdn));
            }
            return Optional.of(List.copyOf(components));
        } catch (InvalidNameException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** Whether {@code dn} is {@code base} or somewhere beneath it. */
    public static boolean isWithin(String dn, String base) {
        Optional<List<String>> baseComponents = components(base);
        return baseComponents.isPresent() && !baseComponents.get().isEmpty()
                && isWithin(components(dn).orElse(null), baseComponents.get());
    }

    /**
     * The same question of components already worked out, which is how a round-up asks it of
     * thousands of entries against a handful of bases.
     *
     * @param entry the entry's components, rightmost first, or null where its DN did not parse
     * @param base the base's components, rightmost first
     */
    public static boolean isWithin(List<String> entry, List<String> base) {
        if (entry == null || base.isEmpty() || entry.size() < base.size()) {
            return false;
        }
        for (int i = 0; i < base.size(); i++) {
            if (!entry.get(i).equals(base.get(i))) {
                return false;
            }
        }
        return true;
    }

    /** Components, rightmost first, written back out as a DN in the usual order. */
    static String join(List<String> components) {
        List<String> leftmostFirst = new ArrayList<>(components);
        Collections.reverse(leftmostFirst);
        return String.join(",", leftmostFirst);
    }

    /** One component, canonical: {@code type=value}, and {@code +} between the parts of a multi-valued one. */
    private static String component(Rdn rdn) {
        List<String> parts = new ArrayList<>();
        try {
            NamingEnumeration<? extends Attribute> attributes = rdn.toAttributes().getAll();
            while (attributes.hasMore()) {
                Attribute attribute = attributes.next();
                String type = attribute.getID().strip().toLowerCase(Locale.ROOT);
                NamingEnumeration<?> values = attribute.getAll();
                while (values.hasMore()) {
                    parts.add(type + "=" + value(values.next()));
                }
            }
        } catch (NamingException e) {
            // Attributes built from a parsed name are held in memory; there is nothing to fail.
            throw new IllegalStateException(e);
        }
        Collections.sort(parts);
        return String.join("+", parts);
    }

    private static String value(Object value) {
        if (value instanceof byte[] bytes) {
            return Rdn.escapeValue(bytes).toLowerCase(Locale.ROOT);
        }
        return Rdn.escapeValue(String.valueOf(value).strip().toLowerCase(Locale.ROOT));
    }

    private static String abbreviate(String text) {
        return text.length() <= 80 ? text : text.substring(0, 77) + "...";
    }
}
