package com.winllc.certalert.repository;

import java.util.Locale;

/**
 * LIKE patterns made from what somebody typed, with the term's own wildcards taken literally.
 *
 * <p>A term goes into a pattern as text to find: an {@code _} or a {@code %} in it is that
 * character, not "any one" or "any run". They are escaped with {@link #ESCAPE}, and every
 * {@code like} given one of these patterns names it. A backslash stays an ordinary character,
 * so a DN as LDAP writes it, {@code cn=Smith\, John}, is found as written; with backslash as
 * the escape, every backslash in a term would have to be doubled for that.
 */
public final class LikePatterns {

    /** The escape character these patterns use; pass it to the {@code like} that matches them. */
    public static final char ESCAPE = '!';

    private LikePatterns() {}

    /** The text as a pattern matching exactly it: the escape character, {@code %} and {@code _} escaped. */
    public static String literal(String text) {
        return text.replace("!", "!!").replace("%", "!%").replace("_", "!_");
    }

    /**
     * A pattern for anything containing the term, trimmed and lowercased, for a {@code like}
     * over the lowercased column.
     */
    public static String contains(String term) {
        return "%" + literal(term.trim().toLowerCase(Locale.ROOT)) + "%";
    }
}
