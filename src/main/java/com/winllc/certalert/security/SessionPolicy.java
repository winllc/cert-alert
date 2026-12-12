package com.winllc.certalert.security;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.audit.SessionAudit;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionIdListener;
import jakarta.servlet.http.HttpSessionListener;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Component;

/**
 * How long a signed-in session lasts, and how many one person may hold (the ENS baseline's
 * {@code ENS_SESSION_*}).
 *
 * <ul>
 *   <li><b>Idle.</b> Each session is given its idle timeout when somebody signs in to it -
 *       the administrators' shorter one where they hold the role - and the container ends it
 *       when it has gone unused that long. Seen here as the session is destroyed, and
 *       recorded as {@code idle} where the time since it was last used says that is why.
 *   <li><b>Absolute.</b> A session ends {@code ENS_SESSION_ABSOLUTE_TIMEOUT} after sign-in
 *       however busy it is, on its first request after that ({@code absolute}).
 *   <li><b>Concurrent.</b> Beyond {@code ENS_SESSION_MAX_PER_USER}, signing in ends the
 *       person's <em>oldest</em> session - the earliest sign-in, not the least recently used
 *       ({@code concurrent}). It is recorded then, and the session is refused on its next
 *       request.
 * </ul>
 *
 * <p>Every way of signing in arrives here the same way - see {@link SessionPolicyFilter},
 * which notices a session's first signed-in request - so a client certificate is held to the
 * same limits as a password. A certificate is checked on every request rather than kept in
 * the session, so for its holder an ended session means a new one on the next request - and,
 * with the consent banner on, agreeing to it again.
 *
 * <p><b>Session ids.</b> A password, OpenID Connect or SAML sign-in is given a new session id
 * by Spring Security as it signs in, so an id somebody fixed on the browser beforehand is not
 * the one that ends up signed in; the session is taken on in that same request
 * ({@link #signedInBy}). A certificate's session keeps its id: the certificate is never read
 * back from the session (its sign-in is kept for the request only), so whoever holds a fixed
 * id without the certificate holds nothing signed in. Giving it a new id was not only
 * pointless but harmful: its first signed-in requests are a page's requests at once, each
 * gave the session a new id, and whichever was written last left its own on the session -
 * Spring Session writes back the id each request holds - so the browser, keeping whichever
 * cookie came back last, was signed out. Its session is taken on by the request that made it
 * where it can be ({@link SessionPolicyFilter}), otherwise by its first signed-in request.
 *
 * <p>Ended sessions go to the sign-in page ({@code /login?expired}); an API call gets a 401.
 *
 * <p><b>Where the sessions are kept.</b> With the in-memory store (the default outside the
 * postgres profile) the register of who holds which sessions is in memory too, and the
 * container says when a session idles out. With sessions in the database
 * ({@code cert-alert.session.store=jdbc}) neither would work across replicas, so both come
 * from the database instead: a person's sessions are found by an index on who holds them,
 * a session pushed out is marked so in the database for whichever replica serves its next
 * request, and the idle limit is checked here, on the session's next request, against when
 * it was last used - its stored expiry is set a little beyond that, and
 * {@code SessionSweeper} records and clears the ones that never come back.
 */
@Component
public class SessionPolicy implements HttpSessionListener, HttpSessionIdListener {

    private static final Logger log = LoggerFactory.getLogger(SessionPolicy.class);

    /** When this session was signed in to; absent until it has been. */
    public static final String SIGNED_IN_AT = SessionPolicy.class.getName() + ".signedInAt";

    /**
     * Who signed in to it. Kept here as well as wherever the sign-in keeps it: a client
     * certificate is checked afresh on every request and never stored in the session, so
     * without this an idle session's record would have nobody to name.
     */
    public static final String SIGNED_IN_AS = SessionPolicy.class.getName() + ".signedInAs";

    /** Why the application ended this session, so its destruction is not mistaken for idling. */
    public static final String ENDED = SessionPolicy.class.getName() + ".ended";

    /** The container's expiry runs on a timer, so a session can be a little past its time. */
    private static final Duration IDLE_SLACK = Duration.ofSeconds(5);

    /** When this session was last used, with sessions in the database. */
    static final String LAST_SEEN = SessionPolicy.class.getName() + ".lastSeen";

    /** Its idle limit, with sessions in the database: its stored expiry is a little later. */
    public static final String IDLE_LIMIT = SessionPolicy.class.getName() + ".idleLimit";

    /**
     * How far beyond its idle limit a stored session's expiry is put, with sessions in the
     * database: long enough that the session is still there to be refused - and recorded as
     * idle - on its next request, rather than having vanished under it.
     */
    public static final Duration STORED_SLACK = Duration.ofMinutes(5);

    /**
     * How stale {@link #LAST_SEEN} may be before a request writes it again. Every request
     * wrote it: one more row written per request, by each of a page's requests at once. The
     * idle limit is enforced against it, so it may end a session up to this much later.
     */
    static final Duration LAST_SEEN_GRANULARITY = Duration.ofSeconds(30);

    private final EnsSecurityProperties properties;
    private final SessionAudit audit;
    private final Clock clock;
    @SuppressWarnings("rawtypes")
    private final ObjectProvider<FindByIndexNameSessionRepository> stored;
    private final ObjectProvider<org.springframework.jdbc.core.JdbcOperations> jdbc;

    /**
     * Each person's signed-in sessions, by who they are. A list is only read or changed inside
     * this map's compute for its person, so taking a session on and trimming to the limit is
     * one step, and a list is dropped in the same step that empties it - never while a
     * sign-in is about to add to it.
     */
    private final Map<String, List<Held>> byUser = new ConcurrentHashMap<>();
    /**
     * The person holding each session in {@link #byUser}, so a session's end or new id touches
     * that person's list alone rather than every person's. Kept until the session is
     * destroyed, also after it has been pushed out of its list.
     */
    private final Map<String, String> holders = new ConcurrentHashMap<>();
    /** Sessions ended for being one too many, refused on their next request. */
    private final Set<String> pushedOut = ConcurrentHashMap.newKeySet();

    private record Held(String sessionId, Instant signedInAt) {}

    @SuppressWarnings("rawtypes")
    public SessionPolicy(
            EnsSecurityProperties properties,
            SessionAudit audit,
            Clock clock,
            ObjectProvider<FindByIndexNameSessionRepository> stored,
            ObjectProvider<org.springframework.jdbc.core.JdbcOperations> jdbc) {
        this.properties = properties;
        this.audit = audit;
        this.clock = clock;
        this.stored = stored;
        this.jdbc = jdbc;
    }

    /** The database's sessions, where they are kept there; null where they are in memory. */
    @SuppressWarnings("unchecked")
    private FindByIndexNameSessionRepository<Session> stored() {
        return stored.getIfAvailable();
    }

    /**
     * Applies the policy to a signed-in request.
     *
     * @return why its session has ended, or null where it carries on
     */
    String check(HttpServletRequest request, HttpSession session, Authentication authentication) {
        Object signedIn = session.getAttribute(SIGNED_IN_AT);
        if (!(signedIn instanceof Instant at)) {
            signedIn(request, authentication, needsNewId(authentication));
            return null;
        }
        if (session.getAttribute(SIGNED_IN_AS) instanceof Authentication previous
                && !keyOf(previous).equals(keyOf(authentication))) {
            // Somebody else has signed in on this session - a password typed in over it, or
            // another certificate with its cookie. It is theirs now: their idle limit, their
            // count of sessions, their name on its expiry.
            log.info("A session held by {} was signed in to by {}; it is now theirs",
                    LogSafe.oneLine(previous.getName()), LogSafe.oneLine(authentication.getName()));
            handOver(session);
            signedIn(request, authentication, needsNewId(authentication));
            return null;
        }
        if (pushedOut.contains(session.getId()) || "concurrent".equals(session.getAttribute(ENDED))) {
            return "concurrent";
        }
        Instant now = Instant.now(clock);
        Duration absolute = properties.getSession().getAbsoluteTimeout();
        if (absolute != null && !absolute.isZero() && !now.isBefore(at.plus(absolute))) {
            return "absolute";
        }
        if (stored() != null) {
            // The container is not watching a stored session's idle time; this is.
            if (session.getAttribute(LAST_SEEN) instanceof Instant last
                    && session.getAttribute(IDLE_LIMIT) instanceof Duration limit
                    && !limit.isZero()
                    && !now.isBefore(last.plus(limit))) {
                return "idle";
            }
            if (!(session.getAttribute(LAST_SEEN) instanceof Instant last)
                    || !now.isBefore(last.plus(LAST_SEEN_GRANULARITY))) {
                session.setAttribute(LAST_SEEN, now);
            }
        }
        return null;
    }

    /** A sign-out: not an expiry, whatever the session's clock says. */
    public void loggingOut(
            HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response, Authentication who) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            try {
                session.setAttribute(ENDED, "logout");
            } catch (IllegalStateException alreadyGone) {
                // nothing to mark
            }
        }
    }

    /**
     * Ends a session this policy has ruled on - marked first, so its destruction is not read
     * as idling - and records why: an absolute or idle limit here, once; one pushed out was
     * recorded when it was.
     *
     * <p>Once however many requests found it over its limit together - a page's requests, all
     * at once - and on whichever replicas: only the request that actually removes it records
     * it, rather than each of them.
     */
    void end(HttpServletRequest request, HttpSession session, Authentication authentication, String reason) {
        String id = session.getId();
        boolean ours = claimEnd(id);
        try {
            session.setAttribute(ENDED, reason);
            session.invalidate();
        } catch (IllegalStateException alreadyGone) {
            // invalidated by somebody else in the meantime
        }
        if (ours && !"concurrent".equals(reason)) {
            audit.expired(authentication, id, reason, request.getRemoteAddr());
        }
    }

    /** Sessions in memory this replica has ended lately, so each is recorded once here. */
    private final com.winllc.certalert.RecentlySeen<String, Boolean> endedHere =
            new com.winllc.certalert.RecentlySeen<>(10_000);

    /**
     * Whether this request is the one that ends the session. With sessions in the database,
     * the one whose delete removed its row: every request that finds the session over its
     * limit tries, here or on another replica, and exactly one removes it. In memory, the
     * first here to try.
     *
     * <p>Not gated here first when the session is stored: a second request on this replica,
     * told it was not first, went on to invalidate the session - which deletes the row too -
     * and could do so before the first request's delete ran, which then removed nothing, and
     * nobody recorded the expiry.
     */
    private boolean claimEnd(String sessionId) {
        org.springframework.jdbc.core.JdbcOperations database = stored() == null ? null : jdbc.getIfAvailable();
        if (database != null) {
            try {
                return database.update("DELETE FROM SPRING_SESSION WHERE SESSION_ID = ?", sessionId) > 0;
            } catch (org.springframework.dao.DataAccessException e) {
                log.warn("Could not end a stored session: {}", e.toString());
                return true;
            }
        }
        boolean[] first = new boolean[1];
        endedHere.compute(sessionId, (key, held) -> {
            first[0] = held == null;
            return Boolean.TRUE;
        });
        return first[0];
    }

    /** Forgets who held this session before, so it can be signed in to afresh. */
    private void handOver(HttpSession session) {
        pushedOut.remove(session.getId());
        forget(session.getId());
        for (String attribute : List.of(ENDED, LAST_SEEN, IDLE_LIMIT,
                FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME)) {
            session.removeAttribute(attribute);
        }
    }

    /**
     * A sign-in by password, OpenID Connect or SAML, in the request that signed in (see
     * {@link SignInSuccessHandler}): the session is taken on here, once, rather than by the
     * first request after it - which, for a page, is several requests at once. Requests on
     * one session that ran at the same time each took it on: each gave it a new id, and each
     * wrote the same new attributes. With sessions in the database the second of those
     * writes failed on the attributes' primary key, and whichever request wrote last left
     * its own id on the session, signing out a browser that kept another's cookie.
     *
     * <p>No new id here: Spring Security has just given the session one, for the sign-in.
     * A client certificate is still taken on by its first request (see {@link #check}).
     */
    public void signedInBy(HttpServletRequest request, Authentication authentication) {
        HttpSession session = request.getSession(false);
        if (session == null || authentication == null) {
            return;
        }
        try {
            if (session.getAttribute(SIGNED_IN_AS) instanceof Authentication previous
                    && !keyOf(previous).equals(keyOf(authentication))) {
                handOver(session);
            }
            signedIn(request, authentication, false);
        } catch (IllegalStateException invalidated) {
            // ended in the meantime: its next request starts afresh
        }
    }

    /**
     * A session made by a signed-in request - a certificate holder's first page, making it
     * for its CSRF token - taken on in that request, before its cookie has been handed out:
     * the page's own requests, which follow all at once, find it taken on rather than each
     * taking it on. Its id is the one just made for it, so it needs no other.
     */
    void madeBy(HttpServletRequest request, Authentication authentication) {
        signedInBy(request, authentication);
    }

    /**
     * Whether taking a session on should give it a new id: not for a client certificate (see
     * the class comment), which is what reaches here. Anything else was given one as it
     * signed in, and is taken on there; one that somehow was not gets one here.
     */
    private static boolean needsNewId(Authentication authentication) {
        return !(authentication instanceof org.springframework.security.web.authentication.preauth
                .PreAuthenticatedAuthenticationToken);
    }

    /** A session's first signed-in request: a new id, its timeouts, and its place in the register. */
    private void signedIn(HttpServletRequest request, Authentication authentication, boolean newId) {
        if (request.getAttribute(com.winllc.certalert.audit.AuthenticationAudit.PENDING_SIGN_IN)
                instanceof Runnable pending) {
            // A certificate sign-in not recorded for having no session: it has one now.
            request.removeAttribute(com.winllc.certalert.audit.AuthenticationAudit.PENDING_SIGN_IN);
            pending.run();
        }
        if (newId) {
            request.changeSessionId();
        }
        HttpSession session = request.getSession(false);
        Instant now = Instant.now(clock);
        session.setAttribute(SIGNED_IN_AT, now);
        session.setAttribute(SIGNED_IN_AS, storable(authentication));
        Duration idle = SignedInDirectoryUser.isAdmin(authentication)
                ? properties.getSession().effectiveAdminIdleTimeout()
                : properties.getSession().getIdleTimeout();
        FindByIndexNameSessionRepository<Session> sessions = stored();
        if (sessions != null) {
            signedInStored(sessions, session, authentication, idle, now);
            return;
        }
        if (idle != null && !idle.isZero()) {
            session.setMaxInactiveInterval((int) Math.min(Integer.MAX_VALUE, idle.toSeconds()));
        }

        String user = keyOf(authentication);
        String id = session.getId();
        int max = properties.getSession().getMaxPerUser();
        List<Held> ended = new ArrayList<>();
        // A session that signs in again as somebody else is no longer theirs to count.
        String previous = holders.get(id);
        if (previous != null && !previous.equals(user)) {
            forget(id);
        }
        // Added and trimmed in one step. Taking the list out of the map first and adding to it
        // after let a session ending at the same moment drop the still-empty list from the
        // map in between, and this session went into a list nobody counted.
        byUser.compute(user, (key, current) -> {
            List<Held> held = current == null ? new ArrayList<>() : current;
            // Signing in again in the same session is still one session.
            held.removeIf(entry -> entry.sessionId().equals(id));
            held.add(new Held(id, now));
            holders.put(id, user);
            if (max > 0) {
                held.sort(Comparator.comparing(Held::signedInAt));
                while (held.size() > max) {
                    ended.add(held.removeFirst());
                }
            }
            return held;
        });
        for (Held oldest : ended) {
            pushedOut.add(oldest.sessionId());
            log.info("Ending the oldest session of {}: over ENS_SESSION_MAX_PER_USER ({})",
                    LogSafe.oneLine(authentication.getName()), properties.getSession().getMaxPerUser());
            audit.expired(authentication, oldest.sessionId(), "concurrent", null);
        }
    }

    /**
     * The same, with sessions in the database: the person's other sessions are found there,
     * by the index on who holds them, and those beyond the limit marked as pushed out for
     * whichever replica serves their next request.
     */
    private void signedInStored(
            FindByIndexNameSessionRepository<Session> sessions,
            HttpSession session,
            Authentication authentication,
            Duration idle,
            Instant now) {
        String holder = holderOf(authentication);
        session.setAttribute(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME, holder);
        session.setAttribute(LAST_SEEN, now);
        if (idle != null && !idle.isZero()) {
            session.setAttribute(IDLE_LIMIT, idle);
            session.setMaxInactiveInterval(
                    (int) Math.min(Integer.MAX_VALUE, idle.plus(STORED_SLACK).toSeconds()));
        }
        int max = properties.getSession().getMaxPerUser();
        if (max <= 0) {
            return;
        }
        // This session is not written until the request ends, so it is not among these. Nor is
        // one signing in at the same moment on another replica, or in another tab: two such
        // sign-ins each see the other's session not yet stored, and both are kept. The limit
        // is not exceeded for long - the person's next sign-in finds both stored and pushes
        // out the oldest - and closing the gap would take a recount after the session is
        // written, at the end of the request, which nothing here runs.
        List<Session> others = new ArrayList<>();
        for (Session other : sessions.findByPrincipalName(holder).values()) {
            if (!other.getId().equals(session.getId())
                    && other.getAttribute(SIGNED_IN_AT) instanceof Instant
                    && other.getAttribute(ENDED) == null) {
                others.add(other);
            }
        }
        others.sort(Comparator.comparing(other -> (Instant) other.getAttribute(SIGNED_IN_AT)));
        int over = others.size() + 1 - max;
        for (int i = 0; i < over; i++) {
            Session oldest = others.get(i);
            oldest.setAttribute(ENDED, "concurrent");
            sessions.save(oldest);
            log.info("Ending the oldest session of {}: over ENS_SESSION_MAX_PER_USER ({})",
                    LogSafe.oneLine(authentication.getName()), max);
            audit.expired(authentication, oldest.getId(), "concurrent", null);
        }
    }

    /**
     * Who holds a stored session, as its index has it: {@link #keyOf}, hashed, because a DN
     * can be longer than the column and need not be readable there.
     */
    static String holderOf(Authentication authentication) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(keyOf(authentication).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return "sha256:" + java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void sessionIdChanged(HttpSessionEvent event, String oldSessionId) {
        String newId = event.getSession().getId();
        String user = holders.remove(oldSessionId);
        if (user != null) {
            holders.put(newId, user);
            byUser.computeIfPresent(user, (key, held) -> {
                held.replaceAll(entry -> entry.sessionId().equals(oldSessionId)
                        ? new Held(newId, entry.signedInAt())
                        : entry);
                return held;
            });
        }
        if (pushedOut.remove(oldSessionId)) {
            pushedOut.add(newId);
        }
    }

    /**
     * Forgets a session, and records it as idle where nothing else ended it and it had gone
     * unused for its whole timeout. A sign-out, a shutdown or a session this policy ended are
     * none of those.
     */
    @Override
    public void sessionDestroyed(HttpSessionEvent event) {
        HttpSession session = event.getSession();
        String id = session.getId();
        boolean wasPushedOut = pushedOut.remove(id);
        forget(id);
        try {
            if (session.getAttribute(SIGNED_IN_AT) == null || session.getAttribute(ENDED) != null || wasPushedOut) {
                return;
            }
            Authentication who = authenticationIn(session);
            if (who == null || session.getMaxInactiveInterval() <= 0) {
                return;
            }
            long unusedMillis = clock.millis() - session.getLastAccessedTime();
            long timeoutMillis = session.getMaxInactiveInterval() * 1000L;
            if (unusedMillis >= timeoutMillis - IDLE_SLACK.toMillis()) {
                audit.expired(who, id, "idle", null);
            }
        } catch (IllegalStateException alreadyGone) {
            // a container that will not answer questions about a session it is destroying
        }
    }

    /** Takes a session out of its holder's list, and the list out of the map once it is empty. */
    private void forget(String sessionId) {
        String user = holders.remove(sessionId);
        if (user == null) {
            return;
        }
        byUser.computeIfPresent(user, (key, held) -> {
            held.removeIf(entry -> entry.sessionId().equals(sessionId));
            return held.isEmpty() ? null : held;
        });
    }

    private static Authentication authenticationIn(HttpSession session) {
        if (session.getAttribute(SIGNED_IN_AS) instanceof Authentication who) {
            return who;
        }
        Object context = session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        return context instanceof SecurityContext security ? security.getAuthentication() : null;
    }

    /**
     * Who signed in, as a session keeps it: a client certificate's authentication without the
     * certificate itself, which nothing here reads back and which a stored session's
     * allow-list does not admit (the JDK's certificate implementation class).
     */
    public static Authentication storable(Authentication authentication) {
        if (authentication instanceof org.springframework.security.web.authentication.preauth
                        .PreAuthenticatedAuthenticationToken token
                && token.getCredentials() != null) {
            var copy = new org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken(
                    token.getPrincipal(), null, token.getAuthorities());
            copy.setDetails(token.getDetails());
            return copy;
        }
        return authentication;
    }

    /** One person, however they signed in: their entry where they have one, else their name. */
    static String keyOf(Authentication authentication) {
        if (authentication.getPrincipal() instanceof DirectoryPrincipal principal
                && principal.getDirectoryDn() != null) {
            return "dn:" + principal.getDirectoryDn().trim().toLowerCase(Locale.ROOT);
        }
        return "name:" + String.valueOf(authentication.getName()).trim().toLowerCase(Locale.ROOT);
    }
}
