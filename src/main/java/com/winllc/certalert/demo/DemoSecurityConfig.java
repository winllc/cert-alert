package com.winllc.certalert.demo;

import com.winllc.certalert.mailtemplate.web.EmailTemplateAdminController;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.util.List;
import java.nio.charset.StandardCharsets;
import org.springframework.http.ProblemDetail;
import tools.jackson.databind.ObjectMapper;
import com.winllc.certalert.audit.AccessDenials;
import com.winllc.certalert.audit.AuditingAccessDeniedHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationProvider;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.observability.ManagementEndpoints;
import com.winllc.certalert.security.ConsentBanner;
import com.winllc.certalert.security.ConsentFilter;
import com.winllc.certalert.security.EnsSecurityProperties;
import com.winllc.certalert.security.SessionPolicy;
import com.winllc.certalert.security.SessionPolicyFilter;
import com.winllc.certalert.security.SecurityHeaders;
import com.winllc.certalert.security.SignedInDirectoryUser;
import com.winllc.certalert.security.SignInSuccessHandler;
import org.springframework.security.core.Authentication;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.WebInvocationPrivilegeEvaluator;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The demo's idea of security: sign in as anybody, change nothing.
 *
 * <p>Replaces the ordinary configuration rather than relaxing it, so the two policies are
 * never half-applied. Authentication is the ordinary one - a bind against the directory,
 * which here is the demo's own - because what this application shows somebody depends on
 * who they are, and a demo that signed everybody in as one administrator could only ever
 * demonstrate one answer. The sign-in page lists the accounts and what each one will see,
 * so being each of them in turn is the demonstration.
 *
 * <p><strong>Read-only is a rule about the request, not about the buttons.</strong> A
 * demo whose safety depended on the UI not offering something would be one page of
 * somebody's curiosity away from a directory being resynced. So anything that is not a
 * plain read is refused here, before any controller sees it, and the buttons that provoke
 * it stay exactly where they are - for every role, the administrator included.
 *
 * <p>That makes the write rules the ordinary configuration carries redundant here: an
 * endpoint only an administrator may post to is refused for them too. What is left to
 * decide is who may <em>read</em> what, which is a much shorter list, and signing in is
 * what decides it.
 *
 * <p>The exception is the endpoints the search tables read through. They are POSTs
 * because DataTables sends its paging, ordering and filters as a body, and they write
 * nothing; without them the demo has no tables.
 */
@Configuration
@EnableWebSecurity
@Conditional(DemoMode.On.class)
public class DemoSecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(DemoSecurityConfig.class);

    /** Served before anybody signs in - the sign-in page itself, and what it is made of. */
    private static final String[] PUBLIC_PATHS = {
        "/login", ConsentFilter.PATH, "/css/**", "/js/**", "/img/**", "/webjars/**", "/favicon.ico", "/error",
        // The API's OpenAPI document: it describes the product, not anybody's data.
        com.winllc.certalert.api.OpenApiController.PATH
    };

    /**
     * The round-up, which is a write unless it is asked to rehearse.
     *
     * <p>Named on its own rather than added to {@link #READ_ONLY_POSTS}, because whether it
     * writes depends on how it is called: without {@code dryRun=true} this is the real
     * round-up, and it stays refused like everything else.
     */
    private static final String DIGEST = "/api/v1/notifications/digest";

    /**
     * Reads that arrive as POSTs: the search tables, because that is how DataTables asks, and
     * the inventory export, because it is audited - the audit record of the export is all it
     * writes, as it is anywhere else.
     */
    /** What only an administrator may read, and nobody may write. */
    private static final String[] ADMIN_READS = {
        "/admin", "/api/v1/audit/summary", "/actuator/**", "/api/v1/jobs", "/api/v1/jobs/**"
    };

    private static final String[] READ_ONLY_POSTS = {
        "/api/v1/datatables/users", "/api/v1/datatables/servers", "/api/v1/datatables/audit",
        com.winllc.certalert.export.CertificateExportController.PATH,
        // The Post-quantum page's drill-down table and its exports.
        "/api/v1/datatables/pqc/certificates",
        com.winllc.certalert.pqc.web.PqcExportController.INVENTORY,
        com.winllc.certalert.pqc.web.PqcExportController.ENTITIES,
        com.winllc.certalert.pqc.web.PqcExportController.REPORT
    };

    /**
     * What a visitor is told when they press something.
     *
     * <p>Said in the response rather than only in the page's script, so that pressing a
     * button and calling the endpoint directly get the same answer. A bare 403 reads like
     * something is broken; this reads like the demo working as intended.
     */
    public static final String REFUSAL = "This is a read-only demo: nothing here can be changed.";

    /**
     * What somebody is told when the page itself is not theirs to read.
     *
     * <p>A different sentence from {@link #REFUSAL}, because it is a different refusal: not
     * "nothing can be changed" but "this role does not see this". Telling a reader that the
     * administration page is read-only would leave them wondering why they cannot read it.
     */
    public static final String DENIED =
            "This demo account does not have the role that page is for. Sign out and pick another.";

    @Bean
    public SecurityFilterChain demoFilterChain(
            HttpSecurity http,
            List<AuthenticationProvider> authenticationProviders,
            ObjectMapper json,
            Licensing licensing,
            AccessDenials denials,
            EnsSecurityProperties ens,
            ConsentBanner consentBanner,
            SessionPolicy sessionPolicy,
            ObjectProvider<WebInvocationPrivilegeEvaluator> privileges,
            org.springframework.core.env.Environment environment)
            throws Exception {
        log.warn("DEMO MODE: every account in this directory is published on the sign-in page with "
                + "its password. Nothing can be changed, but everything the directory holds can be "
                + "read by anyone who can reach this application.");

        SecurityHeaders.apply(http, ens.getCsp().isReportOnly());
        http.addFilterBefore(new ConsentFilter(consentBanner), UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(new SessionPolicyFilter(sessionPolicy), ExceptionTranslationFilter.class);

        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(PUBLIC_PATHS)
                        .permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/info", "/livez", "/readyz")
                        .permitAll()
                        // The reads that are an administrator's, and the only place the
                        // roles differ once every write is refused anyway.
                        .requestMatchers(ManagementEndpoints.prometheusScrape(environment))
                        .permitAll()
                        // Reads only (PQX-2): with no method this let the published
                        // administrator POST to /actuator/loggers and change log levels.
                        // Anything else on these paths falls to the last rule and is refused.
                        .requestMatchers(HttpMethod.GET, ADMIN_READS)
                        .hasRole("ADMIN")
                        .requestMatchers(HttpMethod.HEAD, ADMIN_READS)
                        .hasRole("ADMIN")
                        .requestMatchers(HttpMethod.OPTIONS, ADMIN_READS)
                        .hasRole("ADMIN")
                        // The audit log page and its reads, and verifying the trail - which
                        // writes nothing but its own audit record.
                        .requestMatchers(HttpMethod.POST, "/api/v1/admin/audit/verify", "/api/v1/admin/audit/export")
                        .hasRole("ADMIN")
                        .requestMatchers(HttpMethod.GET, "/admin/audit", "/api/v1/admin/audit/**")
                        .hasRole("ADMIN")
                        // A demo needs a license like any installation. Its administrator
                        // may install one while it has none in full effect - the one write a
                        // demo allows, and only then: once licensed, the license screen is
                        // as read-only as everything else, so a visitor cannot swap it.
                        .requestMatchers(HttpMethod.POST, "/admin/license")
                        .access((authentication, context) -> new AuthorizationDecision(
                                SignedInDirectoryUser.isAdmin(authentication.get())
                                        && !licensing.isFullyLicensed()))
                        .requestMatchers("/admin/license", "/admin/license/**")
                        .hasRole("ADMIN")
                        // The email templates: read and previewed by those who read them
                        // anywhere else - a preview renders a draft and keeps nothing - and
                        // never saved, reverted, reset or sent, which fall to the last rule.
                        .requestMatchers(HttpMethod.GET, "/admin/email-templates", "/api/v1/admin/email-templates",
                                "/api/v1/admin/email-templates/**")
                        .hasAnyRole("ADMIN", "AUDITOR")
                        .requestMatchers(HttpMethod.POST, EmailTemplateAdminController.PREVIEW)
                        .hasAnyRole("ADMIN", "AUDITOR")
                        // The search tables and the export, which ask by POST and change nothing.
                        .requestMatchers(HttpMethod.POST, READ_ONLY_POSTS)
                        .authenticated()
                        // A rehearsal of the round-up: the other POST that writes nothing.
                        // It builds every message, reports what would have been sent, saves
                        // no notification and sends no mail - which is exactly what a demo
                        // of the round-up wants, and the only way to show it without
                        // writing to anybody. Administrators only, as in the ordinary
                        // configuration: who would be written to is their business. Asked
                        // for in the background, as the page asks, it leaves the run it
                        // answers through (job_run) and nothing else, as an export leaves
                        // its audit record.
                        .requestMatchers(HttpMethod.POST, DIGEST)
                        .access((authentication, context) -> new AuthorizationDecision(
                                isRehearsal(context.getRequest())
                                        && SignedInDirectoryUser.isAdmin(authentication.get())))
                        // Everything else: signed in, and only looking.
                        .anyRequest()
                        .access((authentication, context) -> new AuthorizationDecision(
                                signedIn(authentication.get()) && isRead(context.getRequest()))))
                // Not back to the page the last account was on when this one may not read it.
                .formLogin(form -> form.loginPage("/login")
                        .successHandler(new SignInSuccessHandler(privileges, sessionPolicy))
                        .permitAll())
                .logout(logout -> logout
                        .addLogoutHandler(sessionPolicy::loggingOut)
                        .logoutSuccessUrl("/login?logout")
                        .permitAll())
                // A denial from the authorization filter never reaches the controller
                // advice - it is translated further down the chain - so the wording has to
                // be put on the response here.
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(SignInSuccessHandler.signInPage())
                        .accessDeniedHandler(new AuditingAccessDeniedHandler(refuse(json), denials)));

        // The same providers the ordinary configuration uses, so a demo password is checked
        // by binding to the directory exactly as a real one is.
        authenticationProviders.forEach(http::authenticationProvider);

        return http.build();
    }

    /**
     * Answers a refusal with the reason - as problem detail to a script, as a page to a
     * browser.
     *
     * <p>Both, because there are now two ways to be refused. Pressing a button is a
     * script's fetch and wants the wording in a body it can show. Following a link to a
     * page this role may not read is a navigation, and answering that with JSON puts raw
     * problem detail in somebody's browser window - which is what happened when every read
     * was open to everybody and a refusal could only ever have been a fetch.
     */
    private static AccessDeniedHandler refuse(ObjectMapper json) {
        return (request, response, denied) -> {
            if (response.isCommitted()) {
                return;
            }
            if (wantsHtml(request)) {
                // Forwarded by hand rather than through AccessDeniedHandlerImpl, which
                // forwards without setting the error attributes the error controller reads
                // - so the page came back as a 500 describing itself as a server fault,
                // when what happened is that this role may not read that page.
                response.setStatus(HttpStatus.FORBIDDEN.value());
                request.setAttribute(RequestDispatcher.ERROR_STATUS_CODE, HttpStatus.FORBIDDEN.value());
                request.setAttribute(RequestDispatcher.ERROR_MESSAGE, DENIED);
                request.setAttribute(RequestDispatcher.ERROR_REQUEST_URI, request.getRequestURI());
                request.getRequestDispatcher("/error").forward(request, response);
                return;
            }
            ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, REFUSAL);
            problem.setTitle("Read-only demo");
            problem.setInstance(URI.create(request.getRequestURI()));

            response.setStatus(HttpStatus.FORBIDDEN.value());
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            json.writeValue(response.getWriter(), problem);
        };
    }

    /**
     * Whether this is somebody's browser rather than a script.
     *
     * <p>The same test the controller advice makes, for the same reason: one failure has
     * two audiences.
     */
    private static boolean wantsHtml(HttpServletRequest request) {
        String path = request.getRequestURI();
        if (path.startsWith("/api/") || path.startsWith("/actuator/")) {
            return false;
        }
        String accept = request.getHeader("Accept");
        if (accept == null || accept.isBlank() || accept.contains("text/html")) {
            return true;
        }
        return !accept.contains("json") && !accept.contains("xml");
    }

    /**
     * Whether somebody actually signed in.
     *
     * <p>Not {@code isAuthenticated()}, which answers true for the anonymous token every
     * request carries when nobody has signed in - the trap that let a demo serve every page
     * to a visitor who had not been near the sign-in form.
     *
     * <p>Denying an anonymous request here is what sends a browser to the sign-in page:
     * Spring's exception translation turns a refusal into the entry point for somebody
     * anonymous, and into the read-only refusal below for somebody already signed in. Two
     * answers to the same status, and each is the right one for who asked.
     */
    private static boolean signedIn(Authentication authentication) {
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    /**
     * Whether this round-up is a rehearsal.
     *
     * <p>Read from the query string, which is where the page puts it and where the
     * controller reads it from. Anything other than an explicit {@code true} - the
     * parameter missing, empty, or any other value - is the real round-up, so the default
     * on an unreadable request is to refuse.
     */
    private static boolean isRehearsal(HttpServletRequest request) {
        return Boolean.parseBoolean(request.getParameter("dryRun"));
    }

    /**
     * Whether this request only looks.
     *
     * <p>By method rather than by path: a list of everything that writes is a list somebody
     * has to remember to add to, and the one that gets forgotten is the one that matters.
     * The safe methods are the ones HTTP already says are safe.
     */
    private static boolean isRead(HttpServletRequest request) {
        String method = request.getMethod();
        return HttpMethod.GET.matches(method)
                || HttpMethod.HEAD.matches(method)
                || HttpMethod.OPTIONS.matches(method);
    }

}
