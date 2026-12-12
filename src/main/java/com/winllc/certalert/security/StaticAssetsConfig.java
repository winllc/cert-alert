package com.winllc.certalert.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;

/**
 * What the pages are made of - stylesheets, scripts, images and the libraries - on a filter
 * chain of their own, ahead of the ordinary one: open to anybody, with the baseline's headers,
 * and with nothing that reads the session.
 *
 * <p>On the ordinary chain every one of a page's dozen or so asset requests read the browser's
 * session: the certificate filter asks whether the request is signed in already, which loads
 * it, and the consent banner and the session policy looked too. With sessions in the database
 * that is a read of the session and its attributes, and - because reading marks it used - a
 * write of its row at the end of the request: a dozen writes to one row per page view, all at
 * once, each writing back the session id it read. Here nothing signs anybody in and nothing is
 * kept, so an asset request never touches the session store.
 *
 * <p>Nor does Spring Security's {@code Cache-Control: no-cache, no-store} go on them, which had
 * every page view download every asset again. The pages link scripts, stylesheets and libraries
 * at addresses that name their content, kept for a year (see {@code StaticAssetHandlers});
 * anything else is served {@code no-cache} (set under {@code spring.web.resources}) with an ETag
 * made from its content: a browser keeps it and asks each time whether it has changed, and is
 * answered 304 without the body until a release changes it. Not by their modification time: the jar is built reproducibly, so every
 * file in every release has the same one, and a browser asking "changed since?" would be told
 * no after an upgrade. The pages themselves keep {@code no-store}. With sessions in the
 * database the session filter passes these requests by too (see {@code SessionStoreConfig}):
 * Spring MVC looks in the session for flash attributes on every request it serves.
 */
@Configuration(proxyBeanMethods = false)
public class StaticAssetsConfig {

    /** What a page is made of. */
    public static final String[] PATHS = {"/css/**", "/js/**", "/img/**", "/webjars/**", "/favicon.ico"};

    /** Whether a request is for one of them; for filters outside Spring Security, which cannot use its matchers. */
    public static boolean isAsset(jakarta.servlet.http.HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return path.startsWith("/css/") || path.startsWith("/js/") || path.startsWith("/img/")
                || path.startsWith("/webjars/") || path.equals("/favicon.ico");
    }

    /**
     * An ETag from each asset's content, and a 304 where the browser already has it. A weak one:
     * the same content goes out gzipped or not (server.compression), which a strong ETag would
     * have to tell apart - and Tomcat leaves a response with a strong ETag uncompressed.
     */
    @Bean
    public org.springframework.boot.web.servlet.FilterRegistrationBean<org.springframework.web.filter.ShallowEtagHeaderFilter>
            staticAssetsEtag() {
        var filter = new org.springframework.web.filter.ShallowEtagHeaderFilter();
        filter.setWriteWeakETag(true);
        var registration = new org.springframework.boot.web.servlet.FilterRegistrationBean<>(filter);
        registration.addUrlPatterns("/css/*", "/js/*", "/img/*", "/webjars/*", "/favicon.ico");
        return registration;
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 20)
    public SecurityFilterChain staticAssetsFilterChain(HttpSecurity http, EnsSecurityProperties ens) throws Exception {
        SecurityHeaders.apply(http, ens.getCsp().isReportOnly());
        http.securityMatcher(PATHS)
                .headers(headers -> headers.cacheControl(cache -> cache.disable()))
                // CSRF protection stays on: only GET and HEAD are allowed here, which it never
                // checks, and its token is loaded only when something asks for it, so these reads
                // still never touch the session.
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(context -> context.securityContextRepository(new RequestAttributeSecurityContextRepository()))
                .requestCache(cache -> cache.disable())
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PATHS).permitAll()
                        .requestMatchers(HttpMethod.HEAD, PATHS).permitAll()
                        .anyRequest().denyAll());
        return http.build();
    }
}
