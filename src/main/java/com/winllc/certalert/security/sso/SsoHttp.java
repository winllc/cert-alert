package com.winllc.certalert.security.sso;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestOperations;
import org.springframework.web.client.RestTemplate;

/**
 * Every request made to the identity provider, with time limits.
 *
 * <p>Spring's own clients for these - the OpenID Connect discovery document, the token, user
 * info and key set endpoints, and SAML metadata read from a URL - set none, so a provider
 * that accepts the connection and never answers held the request that asked for ever: a
 * sign-in, or, while the first read of the metadata held its lock, every SAML request
 * behind it. Here each connection is given {@link #CONNECT_TIMEOUT} to open and
 * {@link #READ_TIMEOUT} between reads. The system proxy settings apply as before: these are
 * the same {@code HttpURLConnection}s Spring's defaults use.
 */
final class SsoHttp {

    /** To open a connection to the provider. */
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);

    /** For each read from it, once connected. */
    static final Duration READ_TIMEOUT = Duration.ofSeconds(10);

    private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() {};

    private SsoHttp() {}

    static SimpleClientHttpRequestFactory requests(Duration connect, Duration read) {
        SimpleClientHttpRequestFactory requests = new SimpleClientHttpRequestFactory();
        requests.setConnectTimeout(connect);
        requests.setReadTimeout(read);
        return requests;
    }

    /** For the user info and key set endpoints: Spring's default, with time limits. */
    static RestTemplate rest() {
        RestTemplate rest = new RestTemplate(requests(CONNECT_TIMEOUT, READ_TIMEOUT));
        rest.setErrorHandler(new OAuth2ErrorResponseErrorHandler());
        return rest;
    }

    /** For the token endpoint: as the default token client builds its own, with time limits. */
    static RestClient tokenClient() {
        return RestClient.builder()
                .requestFactory(requests(CONNECT_TIMEOUT, READ_TIMEOUT))
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
                .build();
    }

    /**
     * The provider's OpenID Connect discovery document, held to the issuer it was asked for,
     * as {@code ClientRegistrations.fromOidcIssuerLocation} holds it.
     */
    static Map<String, Object> discovery(String issuer, RestOperations rest) {
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        Map<String, Object> configuration = rest.exchange(
                org.springframework.http.RequestEntity.get(URI.create(base + "/.well-known/openid-configuration")).build(),
                JSON).getBody();
        if (configuration == null) {
            throw new IllegalStateException("The OpenID Connect provider at " + issuer + " sent an empty configuration");
        }
        Object said = configuration.get("issuer");
        if (!Objects.equals(issuer, said)) {
            throw new IllegalStateException("The Issuer \"" + said + "\" provided in the configuration metadata did not "
                    + "match the requested issuer \"" + issuer + "\"");
        }
        return configuration;
    }

    /**
     * SAML metadata: from a URL with the time limits, from anywhere else ({@code file:},
     * {@code classpath:}) as Spring reads it.
     */
    static InputStream metadata(String location, Duration connect, Duration read) throws java.io.IOException {
        String scheme = URI.create(location.trim()).getScheme();
        if ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) {
            byte[] body = new RestTemplate(requests(connect, read)).getForObject(URI.create(location.trim()), byte[].class);
            return new ByteArrayInputStream(body == null ? new byte[0] : body);
        }
        return new DefaultResourceLoader().getResource(location).getInputStream();
    }
}
