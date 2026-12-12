package com.winllc.certalert.audit;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * {@code access.denied}: every 403 the application answers - a role refused, the license
 * ({@code license_required}, {@code license_read_only}, {@code feature_not_licensed}), a CSRF
 * failure - with the method, the path and the reason code.
 *
 * <p>Identical denials (same actor, path and reason) are collapsed so a page polling an
 * endpoint it may not use cannot flood the trail: the first is recorded at once with
 * {@code details.count} 1; repeats within the next 60 seconds are only counted, and recorded
 * as one event with {@code details.count} and {@code details.collapsed} when the window
 * closes - by the background flush every few seconds, or at shutdown.
 *
 * <p>At most {@value #MAX_WINDOWS} windows are open. Beyond that a new denial is collapsed per
 * actor and reason whatever its path ({@code details.anyPath}), so a client walking distinct
 * forbidden paths cannot grow the map without bound. The same collapsing records a wrong pull-API
 * token as a failed sign-in ({@link #collapse}).
 *
 * <p>Callers nobody has signed in as are collapsed by where they come from, not by path, in
 * windows of their own: at most {@value #MAX_ANONYMOUS_WINDOWS}, and past that one per reason.
 * Keyed by path, a client with no session varying the path of a POST opened a window - and a
 * write through the audit chain's lock - per request (AUD-5). A repeat on another path is
 * marked {@code details.anyPath}. Failed password and single sign-on sign-ins are collapsed
 * the same way, per name, address and reason ({@link #signInFailed}).
 */
@Component
public class AccessDenials {

    public static final Duration WINDOW = Duration.ofSeconds(60);
    /** Most windows open at once. */
    static final int MAX_WINDOWS = 10_000;
    /** Most windows open at once for callers nobody has signed in as. */
    static final int MAX_ANONYMOUS_WINDOWS = 1_000;

    private final AuditLog audit;
    private final Clock clock;
    private final Map<String, Window> open = new ConcurrentHashMap<>();
    private final Map<String, Window> anonymous = new ConcurrentHashMap<>();
    int maxWindows = MAX_WINDOWS;
    int maxAnonymousWindows = MAX_ANONYMOUS_WINDOWS;

    public AccessDenials(AuditLog audit, Clock clock) {
        this.audit = audit;
        this.clock = clock;
    }

    /** Notes a 403 being sent for this request. */
    public void denied(HttpServletRequest request, String reason, String message) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        AuditRecord event = AuditRecord.of(AuditRecord.Category.AUTHORIZATION, "access.denied")
                .outcome(AuditRecord.Outcome.DENIED)
                .reason(reason)
                .target("path", path, null)
                .detail("method", request.getMethod())
                .detail("path", path)
                .detail("reasonCode", reason)
                .detail("message", message);
        AuditContext.capture(event);
        if (event.actor().type() == AuditRecord.ActorType.ANONYMOUS) {
            collapse(anonymous, maxAnonymousWindows,
                    "access.denied|" + request.getRemoteAddr() + "|" + reason, "access.denied|*|" + reason,
                    event, request.getMethod() + " " + path);
            return;
        }
        String actor = event.actor().type().id() + "|" + event.actor().id();
        collapse(actor + "|" + request.getMethod() + " " + path + "|" + reason, actor + "|*|" + reason, event);
    }

    /**
     * A failed sign-in other than by certificate: recorded at once the first time for this
     * name, method, address and reason in a minute, and the repeats counted. One raised as an
     * alert for repeated failures starts a window of its own, so the alert is written at once.
     */
    public void signInFailed(AuditRecord event) {
        AuditContext.capture(event);
        HttpServletRequest request = AuditContext.request();
        String from = request == null ? "" : request.getRemoteAddr();
        // The actor's id is the attempted name, already cleaned and clipped (AUD-1).
        String name = event.actor() == null || event.actor().id() == null
                ? "" : event.actor().id().toLowerCase(java.util.Locale.ROOT);
        String reason = event.reason() + (event.severity() == AuditRecord.Severity.ALERT ? "|alert" : "");
        String method = String.valueOf(event.details().get("method"));
        collapse(anonymous, maxAnonymousWindows,
                "auth.login|" + method + "|" + name + "|" + from + "|" + reason, "auth.login|*|" + reason,
                event, null);
    }

    /**
     * A wrong or revoked token on the SIEM pull API: a failed sign-in (method {@code api-token}),
     * collapsed per source address. The token itself is never recorded.
     */
    public void tokenRefused(HttpServletRequest request) {
        AuditRecord event = AuditRecord.of(AuditRecord.Category.AUTHENTICATION, "auth.login")
                .outcome(AuditRecord.Outcome.FAILURE)
                .actor(AuditRecord.Actor.anonymous(null))
                .source(AuditContext.sourceOf(request))
                .reason("invalid or revoked token")
                .detail("method", "api-token")
                .detail("path", request.getRequestURI().substring(request.getContextPath().length()));
        collapse(anonymous, maxAnonymousWindows,
                "auth.login|api-token|" + request.getRemoteAddr(), "auth.login|api-token", event, null);
    }

    /**
     * Records {@code event} now, unless one with the same key was recorded in the last 60 seconds,
     * which then counts it. While {@link #MAX_WINDOWS} windows are open, a new one takes
     * {@code whenFull} as its key instead. The event's request context is captured first.
     */
    public void collapse(String key, String whenFull, AuditRecord event) {
        collapse(open, maxWindows, key, whenFull, event, null);
    }

    /**
     * Collapses into {@code windows}, holding at most {@code cap} of them. {@code variant} is
     * what one window may see more than one of - the method and path of an anonymous denial -
     * and a repeat with another is marked {@code details.anyPath} when the window is written.
     */
    private void collapse(
            Map<String, Window> windows, int cap, String key, String whenFull, AuditRecord event, String variant) {
        AuditContext.capture(event);
        Instant now = Instant.now(clock);
        event.time(now);
        String k = windows.size() >= cap && !windows.containsKey(key) ? whenFull : key;
        if (!k.equals(key) && "access.denied".equals(event.action())) {
            event.detail("anyPath", true);
        }
        boolean[] first = {false};
        windows.compute(k, (ignored, window) -> {
            if (window == null) {
                first[0] = true;
                return new Window(event, variant);
            }
            window.repeats++;
            if (variant != null && !variant.equals(window.variant)) {
                window.varied = true;
            }
            return window;
        });
        if (first[0]) {
            audit.recordQuietly(event.detail("count", 1));
        }
    }

    /** Records the repeats of every window that has closed. */
    public void flushExpired() {
        Instant now = Instant.now(clock);
        List<Window> due = new ArrayList<>();
        for (Map<String, Window> windows : List.of(open, anonymous)) {
            for (Iterator<Window> it = windows.values().iterator(); it.hasNext(); ) {
                Window window = it.next();
                if (Duration.between(window.first.time(), now).compareTo(WINDOW) >= 0) {
                    it.remove();
                    due.add(window);
                }
            }
        }
        due.forEach(this::writeRepeats);
    }

    /** Records the repeats of every window now, closed or not: at shutdown, and in tests. */
    public void flush() {
        List<Window> due = new ArrayList<>();
        for (Map<String, Window> windows : List.of(open, anonymous)) {
            for (Iterator<Window> it = windows.values().iterator(); it.hasNext(); ) {
                due.add(it.next());
                it.remove();
            }
        }
        due.forEach(this::writeRepeats);
    }

    /** How many windows are open for signed-in callers (tests). */
    int openWindows() {
        return open.size();
    }

    /** How many windows are open for callers nobody has signed in as (tests). */
    int anonymousWindows() {
        return anonymous.size();
    }

    private void writeRepeats(Window window) {
        if (window.repeats == 0) {
            return;
        }
        AuditRecord first = window.first;
        AuditRecord repeat = AuditRecord.of(first.category(), first.action())
                .outcome(first.outcome())
                .severity(first.severity())
                .reason(first.reason())
                .actor(first.actor())
                .source(first.source())
                .time(first.time());
        if (first.target() != null) {
            repeat.target(first.target().type(), first.target().id(), first.target().name());
        }
        first.details().forEach(repeat::detail);
        if (window.varied) {
            repeat.detail("anyPath", true);
        }
        repeat.detail("count", window.repeats).detail("collapsed", true).markContextCaptured();
        audit.recordQuietly(repeat);
    }

    private static final class Window {
        final AuditRecord first;
        final String variant;
        int repeats;
        boolean varied;

        Window(AuditRecord first, String variant) {
            this.first = first;
            this.variant = variant;
        }
    }
}
