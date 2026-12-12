package com.winllc.certalert.audit;

import com.winllc.certalert.security.DirectoryPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.List;
import java.util.UUID;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Who is acting and from where, read from the current request and security context.
 *
 * <p>The client address is the request's remote address as the servlet container reports
 * it - which is where the application's own proxy handling ({@code server.forward-headers-strategy})
 * already applies. A client-supplied {@code X-Forwarded-For} is never read here.
 */
public final class AuditContext {

    /** The request attribute holding this request's id, so every event it causes shares one. */
    public static final String REQUEST_ID = AuditContext.class.getName() + ".requestId";

    private static final int MAX_USER_AGENT = 512;

    /** Where work handed to another thread came from; see {@link #carry()}. */
    private static final ThreadLocal<Carried> CARRIED = new ThreadLocal<>();

    private AuditContext() {}

    /**
     * The request and signed-in user of the thread that handed some work on, so that what the
     * work records on another thread says who asked for it and from where, as it would have
     * on the first one. The request itself is not kept: it is recycled once it has been
     * answered.
     */
    public record Carried(Authentication authentication, AuditRecord.Source source, String requestId, String session) {}

    /** This thread's request and signed-in user, to hand on with work for another thread. */
    public static Carried carry() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        HttpServletRequest request = request();
        if (request == null) {
            Carried outer = CARRIED.get();
            return outer != null ? outer : new Carried(authentication, null, null, null);
        }
        return new Carried(authentication, sourceOf(request), requestId(request), sessionOf(request));
    }

    /** Runs work as though on the thread {@code carried} was taken from, then forgets it. */
    public static void runCarried(Carried carried, Runnable work) {
        Carried previous = CARRIED.get();
        SecurityContext previousContext = SecurityContextHolder.getContext();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(carried.authentication());
        CARRIED.set(carried);
        SecurityContextHolder.setContext(context);
        try {
            work.run();
        } finally {
            SecurityContextHolder.setContext(previousContext);
            if (previous == null) {
                CARRIED.remove();
            } else {
                CARRIED.set(previous);
            }
        }
    }

    /** The current request, if this thread is serving one. */
    public static HttpServletRequest request() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        return attributes instanceof ServletRequestAttributes servlet ? servlet.getRequest() : null;
    }

    /** Fills in whatever the record leaves unset from the request and the signed-in user. */
    static void capture(AuditRecord record) {
        if (record.contextCaptured()) {
            return;
        }
        record.markContextCaptured();
        HttpServletRequest request = request();
        if (!record.hasActor()) {
            record.actor(currentActor());
        }
        if (request != null) {
            if (record.source() == null) {
                record.source(sourceOf(request));
            }
            record.requestId(requestId(request));
            record.session(sessionOf(request));
            return;
        }
        Carried carried = CARRIED.get();
        if (carried != null && carried.requestId() != null) {
            if (record.source() == null) {
                record.source(carried.source());
            }
            record.requestId(carried.requestId());
            record.session(carried.session());
        }
    }

    /**
     * The signed-in person or service; somebody anonymous where an HTTP request came from
     * nobody signed in; or the system where there is no request at all - a job, a startup.
     */
    public static AuditRecord.Actor currentActor() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return actorOf(authentication);
    }

    public static AuditRecord.Actor actorOf(Authentication authentication) {
        if (authentication == null
                || authentication instanceof AnonymousAuthenticationToken
                || !authentication.isAuthenticated()) {
            // Not the system: a denial for an anonymous caller filed as the system's own work
            // was mixed with the jobs and missed by a filter on anonymous actors (AUD-12).
            return authentication instanceof AnonymousAuthenticationToken
                            || RequestContextHolder.getRequestAttributes() != null
                            || (CARRIED.get() != null && CARRIED.get().requestId() != null)
                    ? AuditRecord.Actor.anonymous(null)
                    : AuditRecord.Actor.system(null);
        }
        List<String> roles = rolesOf(authentication);
        if (authentication instanceof AuditTokenAuthentication token) {
            return new AuditRecord.Actor(AuditRecord.ActorType.SERVICE, token.getName(), token.tokenName(), roles);
        }
        // An API token acts for the administrator who made it, and says so.
        if (authentication instanceof com.winllc.certalert.api.ApiTokenAuthentication token) {
            return new AuditRecord.Actor(
                    AuditRecord.ActorType.SERVICE,
                    token.getName(),
                    token.tokenName() + " (API token of " + token.createdBy() + ")",
                    roles);
        }
        if (authentication.getPrincipal() instanceof DirectoryPrincipal principal) {
            return new AuditRecord.Actor(
                    AuditRecord.ActorType.USER, principal.getUsername(), principal.getDisplayName(), roles);
        }
        return new AuditRecord.Actor(AuditRecord.ActorType.USER, authentication.getName(), null, roles);
    }

    public static List<String> rolesOf(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a != null && a.startsWith("ROLE_"))
                .map(a -> a.substring("ROLE_".length()))
                .distinct()
                .sorted()
                .toList();
    }

    public static AuditRecord.Source sourceOf(HttpServletRequest request) {
        String agent = request.getHeader("User-Agent");
        if (agent != null && agent.length() > MAX_USER_AGENT) {
            agent = agent.substring(0, MAX_USER_AGENT);
        }
        return new AuditRecord.Source(request.getRemoteAddr(), agent);
    }

    static String requestId(HttpServletRequest request) {
        Object id = request.getAttribute(REQUEST_ID);
        if (id == null) {
            id = UUID.randomUUID().toString();
            request.setAttribute(REQUEST_ID, id);
        }
        return id.toString();
    }

    /** The first 16 hex characters of the SHA-256 of the session id; never the id itself. */
    static String sessionOf(HttpServletRequest request) {
        try {
            HttpSession session = request.getSession(false);
            return session == null ? null : AuditFormat.sha256Hex(session.getId()).substring(0, 16);
        } catch (IllegalStateException e) {
            return null;
        }
    }
}
