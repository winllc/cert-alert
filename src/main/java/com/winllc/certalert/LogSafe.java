package com.winllc.certalert;

import java.util.Collection;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Values from outside - an identity provider's claims, a presented certificate's names, a
 * receiver's error text - made safe to put in a log line: on one line, so nothing a value holds
 * can start a forged log line of its own on the plain console pattern, and with no other
 * control characters (terminal escapes). The ECS JSON format escapes them anyway; this is for
 * the default pattern.
 */
public final class LogSafe {

    private LogSafe() {}

    /**
     * Every control character left once the line breaks are spaces: the C0 set and DEL, which
     * is all {@code \p{Cntrl}} means in Java, and the C1 set (U+0080 to U+009F), which it does
     * not - and which holds CSI (U+009B), the single-character form of the ESC [ that starts a
     * terminal escape sequence.
     */
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}\\x{80}-\\x{9F}]");

    /** The value's text, its line breaks and tabs as spaces and any other control character as {@code ?}; null stays null. */
    public static String oneLine(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Collection<?> values) {
            return values.stream().map(LogSafe::oneLine).collect(Collectors.joining(", ", "[", "]"));
        }
        // \R first: every line break, CR LF as one, including the Unicode ones (NEL, LS, PS).
        String spaced = value.toString().replaceAll("\\R", " ").replace('\t', ' ');
        return CONTROL.matcher(spaced).replaceAll("?");
    }
}
