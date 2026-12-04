package com.winllc.certalert.mailtemplate;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Something a template would have to reach outside the sandbox to touch: constructing it, or
 * calling it, says so. The sandbox tests aim every escape at this rather than at a real
 * {@code Runtime}, and then look at whether it went off.
 */
public class Tripwire {

    static final AtomicBoolean TRIPPED = new AtomicBoolean();

    public Tripwire() {
        TRIPPED.set(true);
    }

    public static String trip() {
        TRIPPED.set(true);
        return "tripped";
    }

    public String fire() {
        return trip();
    }
}
