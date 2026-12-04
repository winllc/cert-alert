package com.winllc.certalert.mailtemplate;

import java.util.Collection;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * {@code #strings} in an email template: the few things a template has a use for, and
 * nothing else.
 *
 * <p>Not Thymeleaf's own {@code #strings}, which is a door to the rest of its expression
 * objects and to whatever a {@code toString()} does. These take what they are given, turn
 * it into text and give text back. The packaged templates use {@code listJoin}, for a
 * pair's two serial numbers; the others are there because a deployment writing its own
 * wording will reach for them.
 *
 * <p>Every method here is one a template may call: the sandbox resolves calls on this
 * class and on nothing else but a collection's {@code size()} and {@code isEmpty()}.
 */
public final class SandboxStrings {

    static final SandboxStrings INSTANCE = new SandboxStrings();

    private SandboxStrings() {}

    /** The items as text, with the separator between them. */
    public String listJoin(Object items, Object separator) {
        if (items == null) {
            return "";
        }
        String between = separator == null ? "" : separator.toString();
        if (items instanceof Collection<?> collection) {
            return collection.stream().map(SandboxStrings::text).collect(Collectors.joining(between));
        }
        return text(items);
    }

    /** Whether there is no text: null, empty or blank. */
    public boolean isEmpty(Object value) {
        return value == null || value.toString().isBlank();
    }

    /** At most this many characters, the last of them "..." where it had to be cut. */
    public String abbreviate(Object value, Object maxSize) {
        String text = text(value);
        int max = maxSize instanceof Number number ? Math.max(4, number.intValue()) : 4;
        return text.length() <= max ? text : text.substring(0, max - 3) + "...";
    }

    public String toUpperCase(Object value) {
        return text(value).toUpperCase(Locale.ROOT);
    }

    public String toLowerCase(Object value) {
        return text(value).toLowerCase(Locale.ROOT);
    }

    private static String text(Object value) {
        return value == null ? "" : value.toString();
    }
}
