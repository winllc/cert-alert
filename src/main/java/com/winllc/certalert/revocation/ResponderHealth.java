package com.winllc.certalert.revocation;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Which OCSP responders have stopped answering, so the scheduled check stops waiting on them.
 *
 * <p>The list side has this already: {@link CrlStore} leaves a distribution point that did not
 * answer alone for a while. A responder needs it more. It is one request per certificate, so a
 * responder that has gone quiet - the documented case of an internal CA reached through
 * {@code default-ocsp-url}, behind a firewall that drops the packets - costs a full connect
 * timeout per certificate. At ten seconds each across eight workers, a hundred thousand
 * entries is days of waiting, and the nightly run never finishes.
 *
 * <p>So: after {@link #FAILURES_BEFORE_REST} failures in a row, a responder is not asked for
 * {@link #REST}, and every certificate that would have asked it is answered UNKNOWN at once,
 * saying why. When the rest is over one request is let through to see whether it is back;
 * the others keep getting the rest's answer until that one comes back. A responder that
 * answered anything at all - good, revoked, or an answer that did not check out - is
 * answering, and starts again from nothing.
 */
final class ResponderHealth {

    /** Failures in a row before a responder is left alone. */
    static final int FAILURES_BEFORE_REST = 5;

    /** How long it is left alone. */
    static final Duration REST = Duration.ofMinutes(5);

    private final Map<String, State> states = new ConcurrentHashMap<>();
    private final Clock clock;

    ResponderHealth(Clock clock) {
        this.clock = clock;
    }

    /**
     * Until when this responder is being left alone, or null where it may be asked. Once its
     * rest is over, the first caller to ask is let through to try it, and the rest are told to
     * wait until that one has an answer.
     */
    Instant restingUntil(String responder) {
        State state = states.get(responder);
        if (state == null) {
            return null;
        }
        synchronized (state) {
            if (state.restingUntil == null) {
                return null;
            }
            Instant now = clock.instant();
            if (now.isBefore(state.restingUntil) || state.trying) {
                return state.restingUntil.isAfter(now) ? state.restingUntil : now.plus(REST);
            }
            state.trying = true;
            return null;
        }
    }

    /** It answered: whatever it said, it is there. */
    void answered(String responder) {
        states.remove(responder);
    }

    /**
     * Nothing was asked of it after all - the request could not be built, or the address is
     * refused - which says nothing about whether it is there. Lets the next caller try it.
     */
    void notAsked(String responder) {
        State state = states.get(responder);
        if (state != null) {
            synchronized (state) {
                state.trying = false;
            }
        }
    }

    /** It could not be asked: no connection, no answer in time, or an HTTP error. */
    void failed(String responder) {
        State state = states.computeIfAbsent(responder, key -> new State());
        synchronized (state) {
            state.failures++;
            state.trying = false;
            if (state.failures >= FAILURES_BEFORE_REST) {
                state.restingUntil = clock.instant().plus(REST);
            }
        }
    }

    private static final class State {
        private int failures;
        private Instant restingUntil;
        private boolean trying;
    }
}
