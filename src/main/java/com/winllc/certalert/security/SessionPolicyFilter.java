package com.winllc.certalert.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.OnCommittedResponseWrapper;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Holds every signed-in request to the {@link SessionPolicy}: after the sign-in filters, so
 * whichever of them signed the request in, and before anything is authorised.
 *
 * <p>A session the policy has ended is invalidated and the request sent to the sign-in page
 * ({@code /login?expired}), or answered 401 under {@code /api}. Not a bean, for the same
 * reason as {@link ConsentFilter}.
 */
public final class SessionPolicyFilter extends OncePerRequestFilter {

    /** What a page is made of: requested in parallel, and never the request somebody signs in on. */
    private static final RequestMatcher ASSETS = new OrRequestMatcher(List.of(
            PathPatternRequestMatcher.withDefaults().matcher("/css/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/js/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/img/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/webjars/**"),
            PathPatternRequestMatcher.withDefaults().matcher("/favicon.ico")));

    private static final RequestMatcher API = PathPatternRequestMatcher.withDefaults().matcher("/api/**");

    private final SessionPolicy policy;

    public SessionPolicyFilter(SessionPolicy policy) {
        this.policy = policy;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // The path first: looking for a session reads it from the store, and with sessions in
        // the database marks it used, which writes it back at the end of the request.
        if (ASSETS.matches(request)) {
            chain.doFilter(request, response);
            return;
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            chain.doFilter(request, response);
            return;
        }
        HttpSession session = request.getSession(false);
        if (session == null) {
            // A session this request makes - a certificate holder's page, for its CSRF token -
            // is taken on here rather than by the requests that page then makes all at once:
            // as the response is committed, which is when it is written and its cookie
            // handed out, or at the end where nothing committed it sooner.
            TakesOnAMadeSession takingOn = new TakesOnAMadeSession(request, response, authentication);
            chain.doFilter(request, takingOn);
            takingOn.takeOn();
            return;
        }
        String ended = policy.check(request, session, authentication);
        if (ended == null) {
            chain.doFilter(request, response);
            return;
        }
        policy.end(request, session, authentication, ended);
        SecurityContextHolder.clearContext();
        if (API.matches(request)) {
            response.sendError(HttpStatus.UNAUTHORIZED.value());
            return;
        }
        response.sendRedirect(request.getContextPath() + "/login?expired");
    }

    /** Takes on the session its request made, once, no later than when the response is committed. */
    private final class TakesOnAMadeSession extends OnCommittedResponseWrapper {
        private final HttpServletRequest request;
        private final Authentication authentication;
        private boolean done;

        TakesOnAMadeSession(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
            super(response);
            this.request = request;
            this.authentication = authentication;
        }

        @Override
        protected void onResponseCommitted() {
            takeOn();
        }

        void takeOn() {
            if (done) {
                return;
            }
            done = true;
            if (request.getSession(false) != null) {
                policy.madeBy(request, authentication);
            }
        }
    }
}
