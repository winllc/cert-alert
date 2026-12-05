package com.winllc.certalert.security.sso;

import com.winllc.certalert.security.ConsentBanner;
import com.winllc.certalert.security.DirectoryPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.security.authentication.AuthenticationEventPublisher;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.saml2.core.Saml2Error;
import org.springframework.security.saml2.core.Saml2ErrorCodes;
import org.springframework.security.saml2.core.Saml2ResponseValidatorResult;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.LogoutConfigurer;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.authentication.logout.OpenSaml5LogoutRequestValidator;
import org.springframework.security.saml2.provider.service.authentication.logout.OpenSaml5LogoutResponseValidator;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutRequestValidatorParametersResolver;
import org.springframework.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutResponseResolver;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2LogoutRequestFilter;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2LogoutResponseFilter;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2LogoutResponseResolver;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutResponse;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2RelyingPartyInitiatedLogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrations;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.util.function.SingletonSupplier;

/**
 * Single sign-on, added to the sign-in chain where it is configured (see {@link SsoProperties}).
 *
 * <p>Nothing here runs unless {@code cert-alert.sso.oidc.enabled} or
 * {@code cert-alert.sso.saml.enabled} is set: no endpoints, no buttons, no providers. The
 * other ways in are unchanged either way.
 *
 * <p><b>OpenID Connect.</b> The authorization code flow, always with PKCE, from the
 * provider's discovery document (read when first needed, so a provider that is down does not
 * stop the application starting). The ID token's signature (by the provider's published
 * keys, with the configured algorithm), issuer, audience, authorized party, expiry and nonce
 * are checked, with {@code clock-skew} allowed. No tokens are kept once the person is
 * matched.
 *
 * <p><b>SAML 2.0.</b> The response or its assertion must be signed by a key in the identity
 * provider's metadata; its issuer must be that provider; it must answer a request this
 * application made and has not seen answered (InResponseTo, see
 * {@link JdbcSaml2AuthenticationRequests}), for this service provider (audience and
 * destination), and be in date within {@code clock-skew}. Unsolicited responses are refused.
 * With {@code cert-alert.sso.saml.single-logout} and a signing key, single logout as well (see
 * {@link SsoProperties.Saml#isSingleLogout()}).
 *
 * <p>Either way the person is matched to a directory entry by {@link SsoIdentityResolver},
 * and refused when there is none. Sign-ins and refusals are recorded as {@code auth.login}
 * with method {@code oidc} or {@code saml}, like any other.
 */
@Component
public class SsoSignIn {

    private static final Logger log = LoggerFactory.getLogger(SsoSignIn.class);

    /** Where a refused single sign-on is sent, so the page can say which kind of refusal. */
    public static final String FAILURE_URL = "/login?sso_error";

    /** Where Microsoft Entra ID points instead of listing groups, when there are too many for a token. */
    static final String CLAIM_NAMES = "_claim_names";

    /** The error a group overage is refused with; the sign-in page says what it means. */
    static final String GROUPS_OVERAGE = "groups_overage";

    /** Where a sign-in refused for a group overage is sent. */
    public static final String GROUPS_OVERAGE_URL = "/login?sso_error=groups";

    /** Where signing out lands, here or - by way of the provider - back here. */
    public static final String SIGNED_OUT_URL = "/login?logout";

    /**
     * This service provider's SAML single logout service: requests and responses from the
     * identity provider, HTTP-Redirect binding.
     */
    public static final String SAML_LOGOUT_PATH = "/logout/saml2/slo";

    private final SsoProperties properties;
    private final SsoIdentityResolver identities;
    /** The OpenID Connect registration, once {@link #apply} has added it. */
    private ClientRegistrationRepository oidcRegistrations;
    /** The SAML relying party, once {@link #apply} has added it with single logout on. */
    private RelyingPartyRegistrationRepository samlLogoutRegistrations;

    public SsoSignIn(SsoProperties properties, SsoIdentityResolver identities) {
        this.properties = properties;
        this.identities = identities;
    }

    /**
     * Where SAML authentication requests wait for their answer: a bean, because that is
     * where Spring Security's SAML support looks for one - for sending them and for reading
     * the answer alike.
     */
    @org.springframework.context.annotation.Configuration(proxyBeanMethods = false)
    @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
            prefix = "cert-alert.sso.saml", name = "enabled", havingValue = "true")
    static class SamlRequests {

        @org.springframework.context.annotation.Bean
        JdbcSaml2AuthenticationRequests samlAuthenticationRequests(DataSource dataSource, Clock clock) {
            return new JdbcSaml2AuthenticationRequests(dataSource, clock);
        }
    }

    /** A button on the sign-in page. */
    public record Option(String label, String url) {}

    /** The buttons the sign-in page shows: one per provider configured. */
    public List<Option> options() {
        List<Option> options = new ArrayList<>();
        if (properties.getOidc().isEnabled()) {
            options.add(new Option(properties.getOidc().getDisplayName(),
                    "/oauth2/authorization/" + SsoProperties.Oidc.REGISTRATION_ID));
        }
        if (properties.getSaml().isEnabled()) {
            options.add(new Option(properties.getSaml().getDisplayName(),
                    "/saml2/authenticate/" + SsoProperties.Saml.REGISTRATION_ID));
        }
        return options;
    }

    /** The paths single sign-on needs open before anybody has signed in. */
    public static final String[] PUBLIC_PATHS = {
        "/oauth2/authorization/**", "/login/oauth2/code/**", "/saml2/authenticate/**", "/login/saml2/sso/**",
        "/saml2/service-provider-metadata/**"
    };

    /**
     * Adds whichever providers are configured to the chain.
     *
     * @param success where a sign-in lands: the same handler as the password sign-in's, so
     *     nobody is returned to a saved page they may not read whichever way they signed in
     */
    public void apply(HttpSecurity http, AuthenticationEventPublisher events, AuthenticationSuccessHandler success)
            throws Exception {
        if (properties.getOidc().isEnabled() || properties.getSaml().isEnabled()) {
            // At startup, not at the first sign-in: a deployment without its public address
            // configured does not start with single sign-on half working.
            String publicUrl = properties.requirePublicUrl();
            if (properties.getSaml().isEnabled()) {
                entityIdOf(properties.getSaml(), publicUrl);
            }
        }
        if (properties.getOidc().isEnabled()) {
            applyOidc(http, success);
            log.info("Single sign-on: OpenID Connect from {}", properties.getOidc().getIssuerUri());
            if (!properties.getOidc().isProviderLogout()) {
                log.warn("Signing out of CertAlert does not sign out at the OpenID Connect provider: set "
                        + "CERT_ALERT_SSO_OIDC_PROVIDER_LOGOUT=true (cert-alert.sso.oidc.provider-logout), and register {}"
                        + " with the provider as a post-logout redirect URI", properties.requirePublicUrl() + SIGNED_OUT_URL);
            }
        }
        if (properties.getSaml().isEnabled()) {
            applySaml(http, events, success);
            log.info("Single sign-on: SAML 2.0 from {}", properties.getSaml().getMetadataLocation());
            SsoProperties.Saml saml = properties.getSaml();
            if (saml.singleLogoutConfigured()) {
                log.info("SAML single logout at {}{} (HTTP-Redirect), with an identity provider whose metadata "
                        + "names a SingleLogoutService", properties.requirePublicUrl(), SAML_LOGOUT_PATH);
            } else if (saml.isSingleLogout()) {
                log.warn("cert-alert.sso.saml.single-logout is on, but SAML single logout needs a key to sign with: set "
                        + "CERT_ALERT_SSO_SAML_SIGNING_KEY_LOCATION and CERT_ALERT_SSO_SAML_SIGNING_CERTIFICATE_LOCATION."
                        + " Signing out ends the session here only");
            } else {
                log.warn("Signing out of CertAlert does not sign out at the SAML identity provider, nor the reverse: set "
                        + "CERT_ALERT_SSO_SAML_SINGLE_LOGOUT=true (cert-alert.sso.saml.single-logout) with a signing key, "
                        + "and give the provider this service provider's metadata again (it then names {}{})",
                        properties.requirePublicUrl(), SAML_LOGOUT_PATH);
            }
        }
    }

    // --- OpenID Connect ------------------------------------------------------------------

    private void applyOidc(HttpSecurity http, AuthenticationSuccessHandler success) throws Exception {
        SsoProperties.Oidc oidc = properties.getOidc();
        require(oidc.getIssuerUri(), "cert-alert.sso.oidc.issuer-uri");
        require(oidc.getClientId(), "cert-alert.sso.oidc.client-id");
        ClientRegistrationRepository registrations = lazyRegistrations(oidc);

        // As OidcIdTokenDecoderFactory builds its decoders, but reading the key set with the
        // time limits every request to the provider has (SsoHttp); one decoder, as it keeps one.
        java.util.Map<String, org.springframework.security.oauth2.jwt.JwtDecoder> built = new java.util.concurrent.ConcurrentHashMap<>();
        org.springframework.security.oauth2.jwt.JwtDecoderFactory<ClientRegistration> decoders = registration ->
                built.computeIfAbsent(registration.getRegistrationId(), id -> {
                    org.springframework.security.oauth2.jwt.NimbusJwtDecoder decoder = org.springframework.security.oauth2.jwt.NimbusJwtDecoder
                            .withJwkSetUri(registration.getProviderDetails().getJwkSetUri())
                            .jwsAlgorithm(SignatureAlgorithm.from(oidc.getJwsAlgorithm()))
                            .restOperations(SsoHttp.rest())
                            .build();
                    OidcIdTokenValidator idToken = new OidcIdTokenValidator(registration);
                    idToken.setClockSkew(oidc.getClockSkew());
                    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(oidc.getClockSkew()), idToken));
                    decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
                    return decoder;
                });
        org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient tokens =
                new org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient();
        tokens.setRestClient(SsoHttp.tokenClient());

        oidcRegistrations = registrations;
        SimpleUrlAuthenticationFailureHandler refused =
                new SimpleUrlAuthenticationFailureHandler(FAILURE_URL);
        SimpleUrlAuthenticationFailureHandler overage =
                new SimpleUrlAuthenticationFailureHandler(GROUPS_OVERAGE_URL);
        http.oauth2Login(login -> login
                .loginPage("/login")
                // A group overage gets a page of its own, saying what to change at the provider.
                .failureHandler((request, response, exception) -> {
                    if (exception instanceof OAuth2AuthenticationException oauth
                            && GROUPS_OVERAGE.equals(oauth.getError().getErrorCode())) {
                        overage.onAuthenticationFailure(request, response, exception);
                    } else {
                        refused.onAuthenticationFailure(request, response, exception);
                    }
                })
                .successHandler(success)
                .clientRegistrationRepository(registrations)
                .authorizedClientRepository(new NothingKept())
                .tokenEndpoint(token -> token.accessTokenResponseClient(tokens))
                .userInfoEndpoint(userInfo -> userInfo.oidcUserService(oidcUsers(oidc)))
                .withObjectPostProcessor(new org.springframework.security.config.ObjectPostProcessor<Object>() {
                    @Override
                    public <O> O postProcess(O object) {
                        if (object instanceof org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider provider) {
                            provider.setJwtDecoderFactory(decoders);
                        }
                        return object;
                    }
                }));
    }

    /** The registration, from the provider's discovery document, read the first time it is wanted. */
    private ClientRegistrationRepository lazyRegistrations(SsoProperties.Oidc oidc) {
        String publicUrl = properties.requirePublicUrl();
        Supplier<ClientRegistration> registration = SingletonSupplier.of(() -> {
            ClientRegistration.Builder builder = ClientRegistrations
                    .fromOidcConfiguration(SsoHttp.discovery(oidc.getIssuerUri(), new org.springframework.web.client.RestTemplate(
                            SsoHttp.requests(SsoHttp.CONNECT_TIMEOUT, SsoHttp.READ_TIMEOUT))))
                    .registrationId(SsoProperties.Oidc.REGISTRATION_ID)
                    .clientId(oidc.getClientId())
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    // Pinned, not built from the request's Host or Forwarded headers.
                    .redirectUri(publicUrl + "/login/oauth2/code/" + SsoProperties.Oidc.REGISTRATION_ID)
                    .scope(oidc.getScopes())
                    // Always present; the claim naming the person is read separately, so a
                    // token without it is refused as a sign-in rather than failing as an error.
                    .userNameAttributeName("sub")
                    // PKCE whether or not there is a client secret.
                    .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build());
            if (StringUtils.hasText(oidc.getClientSecret())) {
                builder.clientSecret(oidc.getClientSecret())
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            } else {
                builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
            }
            return builder.build();
        });
        return registrationId -> {
            if (!SsoProperties.Oidc.REGISTRATION_ID.equals(registrationId)) {
                return null;
            }
            try {
                return registration.get();
            } catch (RuntimeException e) {
                log.error("Could not read the OpenID Connect provider's configuration from {}: {}",
                        oidc.getIssuerUri(), e.toString());
                return null;
            }
        };
    }

    private OAuth2UserService<OidcUserRequest, OidcUser> oidcUsers(SsoProperties.Oidc oidc) {
        OidcUserService provider = new OidcUserService();
        org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService userInfo =
                new org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService();
        userInfo.setRestOperations(SsoHttp.rest());
        provider.setOauth2UserService(userInfo);
        return request -> {
            OidcUser user = provider.loadUser(request);
            Map<String, Object> claims = user.getClaims();
            Object name = claims.get(oidc.getUsernameClaim());
            refuseGroupOverage(claims, oidc, name);
            Collection<String> groups = listOf(StringUtils.hasText(oidc.getGroupsClaim()) ? claims.get(oidc.getGroupsClaim()) : null);
            DirectoryPrincipal person = identities
                    .resolve(name == null ? null : name.toString(), oidc.getMatch(), groups, oidc,
                            DirectoryPrincipal.AuthenticationMethod.OIDC)
                    .orElseThrow(() -> {
                        String message = "The identity provider signed in " + describe(oidc.getUsernameClaim(), name)
                                + ", whom the directory does not hold";
                        return new OAuth2AuthenticationException(
                                new OAuth2Error("directory_entry_not_found", message, null), message);
                    });
            return new OidcDirectoryPrincipal(person, user.getIdToken(), user.getUserInfo());
        };
    }

    /**
     * Microsoft Entra ID leaves the groups claim out of a token for somebody in more groups than
     * fit (200 in a JWT), and names a Graph query in {@code _claim_names} instead. Signing them
     * in without it would quietly leave out the administrator or auditor role a group grants, so
     * the sign-in is refused, saying why (audited as a failed {@code auth.login}).
     */
    private static void refuseGroupOverage(Map<String, Object> claims, SsoProperties.Oidc oidc, Object name) {
        String groupsClaim = oidc.getGroupsClaim();
        if (!StringUtils.hasText(groupsClaim) || claims.get(groupsClaim) != null) {
            return;
        }
        if (claims.get(CLAIM_NAMES) instanceof Map<?, ?> pointers && pointers.containsKey(groupsClaim)) {
            String message = "The identity provider left the '" + groupsClaim + "' claim out of the token for "
                    + describe(oidc.getUsernameClaim(), name) + " - more groups than fit in a token (group overage) - "
                    + "so the roles their groups grant cannot be known. Have the provider send only the groups "
                    + "assigned to this application (Entra ID: groupMembershipClaims ApplicationGroup), or fewer";
            throw new OAuth2AuthenticationException(new OAuth2Error(GROUPS_OVERAGE, message, null), message);
        }
    }

    /**
     * What signing out does: back to the sign-in page - by way of the provider's
     * {@code end_session_endpoint} for somebody signed in with OpenID Connect, where
     * {@code cert-alert.sso.oidc.provider-logout} is on and the provider names one (the ID token
     * as {@code id_token_hint}, {@code <public-url>/login?logout} as the
     * {@code post_logout_redirect_uri}).
     */
    public LogoutSuccessHandler logoutSuccessHandler() {
        SimpleUrlLogoutSuccessHandler here =
                new SimpleUrlLogoutSuccessHandler();
        here.setDefaultTargetUrl(SIGNED_OUT_URL);
        LogoutSuccessHandler local = samlLogoutRegistrations == null ? here : samlLogout(here);
        if (oidcRegistrations == null) {
            return local;
        }
        OidcClientInitiatedLogoutSuccessHandler atProvider =
                new OidcClientInitiatedLogoutSuccessHandler(
                        oidcRegistrations);
        // Pinned, like the redirect URI: never built from the request's Host or Forwarded headers.
        atProvider.setPostLogoutRedirectUri(properties.requirePublicUrl() + SIGNED_OUT_URL);
        atProvider.setDefaultTargetUrl(SIGNED_OUT_URL);
        // Read at each sign-out, so it follows the setting.
        return (request, response, authentication) -> {
            if (properties.getOidc().isProviderLogout()) {
                atProvider.onLogoutSuccess(request, response, authentication);
            } else {
                local.onLogoutSuccess(request, response, authentication);
            }
        };
    }

    /**
     * Somebody signed in by SAML, with single logout on, is sent on to the identity provider's
     * {@code SingleLogoutService} with a signed {@code LogoutRequest} naming their NameID and
     * session; the provider's {@code LogoutResponse} comes back to {@link #SAML_LOGOUT_PATH} and
     * lands on the sign-in page. Anybody else - and everybody where the provider's metadata names
     * no such service - lands there straight away.
     */
    private LogoutSuccessHandler samlLogout(LogoutSuccessHandler here) {
        RelyingPartyRegistrationRepository registrations = samlLogoutRegistrations;
        Saml2RelyingPartyInitiatedLogoutSuccessHandler atProvider =
                new Saml2RelyingPartyInitiatedLogoutSuccessHandler(new OpenSaml5LogoutRequestResolver(registrations));
        return (request, response, authentication) -> {
            if (authentication instanceof Saml2AssertionAuthentication saml
                    && providerLogsOut(registrations.findByRegistrationId(saml.getRelyingPartyRegistrationId()))) {
                atProvider.onLogoutSuccess(request, response, authentication);
            } else {
                here.onLogoutSuccess(request, response, authentication);
            }
        };
    }

    /**
     * Our {@code LogoutResponse} by HTTP-Redirect, signed over its parameters in the order the
     * binding prescribes - SAMLResponse, RelayState, SigAlg. Spring Security 7.1 signs them in a
     * hash map's order, which puts RelayState first, so a provider that sent a RelayState (most
     * do) would find the signature bad. Re-signed here, with the same key and algorithm; anything
     * without a RelayState, or by POST, is left as it is.
     */
    static final class SignedInBindingOrder implements Saml2LogoutResponseResolver {

        private static final Map<String, String> JCA = Map.of(
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "SHA256withRSA",
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384withRSA",
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512withRSA");

        private final Saml2LogoutResponseResolver delegate;
        private final RelyingPartyRegistrationRepository registrations;

        SignedInBindingOrder(Saml2LogoutResponseResolver delegate, RelyingPartyRegistrationRepository registrations) {
            this.delegate = delegate;
            this.registrations = registrations;
        }

        @Override
        public Saml2LogoutResponse resolve(HttpServletRequest request, Authentication authentication) {
            return inOrder(delegate.resolve(request, authentication));
        }

        @Override
        public Saml2LogoutResponse resolve(HttpServletRequest request, Authentication authentication,
                Saml2AuthenticationException failure) {
            return inOrder(delegate.resolve(request, authentication, failure));
        }

        private Saml2LogoutResponse inOrder(Saml2LogoutResponse response) {
            if (response == null || response.getBinding() != Saml2MessageBinding.REDIRECT
                    || response.getRelayState() == null) {
                return response;
            }
            String algorithm = response.getParameter("SigAlg");
            RelyingPartyRegistration registration = registrations.findByRegistrationId(SsoProperties.Saml.REGISTRATION_ID);
            if (algorithm == null || !JCA.containsKey(algorithm) || registration == null
                    || registration.getSigningX509Credentials().isEmpty()) {
                return response;
            }
            Map<String, String> ordered = new java.util.LinkedHashMap<>();
            ordered.put("SAMLResponse", response.getSamlResponse());
            ordered.put("RelayState", response.getRelayState());
            ordered.put("SigAlg", algorithm);
            StringBuilder content = new StringBuilder();
            ordered.forEach((name, value) -> content.append(content.isEmpty() ? "" : "&").append(name).append('=')
                    .append(org.springframework.web.util.UriUtils.encode(value, java.nio.charset.StandardCharsets.ISO_8859_1)));
            try {
                java.security.Signature signer = java.security.Signature.getInstance(JCA.get(algorithm));
                signer.initSign(registration.getSigningX509Credentials().iterator().next().getPrivateKey());
                signer.update(content.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                ordered.put("Signature", java.util.Base64.getEncoder().encodeToString(signer.sign()));
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException("Could not sign the SAML LogoutResponse", e);
            }
            return Saml2LogoutResponse.withRelyingPartyRegistration(registration)
                    .location(response.getResponseLocation())
                    .binding(Saml2MessageBinding.REDIRECT)
                    .parameters(parameters -> {
                        parameters.clear();
                        parameters.putAll(ordered);
                    })
                    .build();
        }
    }

    private static boolean providerLogsOut(RelyingPartyRegistration registration) {
        return registration != null && registration.getAssertingPartyMetadata().getSingleLogoutServiceLocation() != null;
    }

    /** No access or refresh token is kept: the sign-in is all this application wants of the provider. */
    private static final class NothingKept implements OAuth2AuthorizedClientRepository {
        @Override
        @SuppressWarnings("unchecked")
        public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(
                String clientRegistrationId, Authentication principal, HttpServletRequest request) {
            return null;
        }

        @Override
        public void saveAuthorizedClient(
                OAuth2AuthorizedClient authorizedClient,
                Authentication principal,
                HttpServletRequest request,
                HttpServletResponse response) {
            // kept nowhere
        }

        @Override
        public void removeAuthorizedClient(
                String clientRegistrationId, Authentication principal, HttpServletRequest request,
                HttpServletResponse response) {
            // nothing to remove
        }
    }

    // --- SAML 2.0 ------------------------------------------------------------------------

    private void applySaml(HttpSecurity http, AuthenticationEventPublisher events, AuthenticationSuccessHandler success)
            throws Exception {
        SsoProperties.Saml saml = properties.getSaml();
        require(saml.getMetadataLocation(), "cert-alert.sso.saml.metadata-location");
        RefreshingRegistration registration = relyingParty(saml);
        RelyingPartyRegistrationRepository registrations = repositoryOf(registration, saml);

        OpenSaml5AuthenticationProvider provider = new OpenSaml5AuthenticationProvider();
        provider.setAssertionValidator(
                OpenSaml5AuthenticationProvider.AssertionValidator.builder().clockSkew(saml.getClockSkew()).build());
        // The defaults (status, destination, issuer, InResponseTo where present), and an
        // answer to a request of this application's is required, not just allowed.
        provider.setResponseValidator(OpenSaml5AuthenticationProvider.ResponseValidator.withDefaults(token ->
                StringUtils.hasText(token.getResponse().getInResponseTo())
                        ? Saml2ResponseValidatorResult.success()
                        : Saml2ResponseValidatorResult.failure(new Saml2Error(Saml2ErrorCodes.INVALID_IN_RESPONSE_TO,
                                "The response answers no request of this application's (unsolicited responses are refused)"))));
        var standard = OpenSaml5AuthenticationProvider.createDefaultResponseAuthenticationConverter();
        provider.setResponseAuthenticationConverter(token -> toPerson(standard.convert(token), saml));

        // Its own manager, holding nothing else: a refusal here is final, not a cue to try
        // another way of signing the same response in. The one exception is a signature that
        // does not verify, which a provider that has just rolled its key produces: the
        // metadata is read again, and the same response checked once more against it.
        ProviderManager manager = new ProviderManager(new AuthenticationProvider() {
            @Override
            public Authentication authenticate(Authentication authentication) {
                try {
                    return provider.authenticate(authentication);
                } catch (Saml2AuthenticationException e) {
                    if (!Saml2ErrorCodes.INVALID_SIGNATURE.equals(e.getSaml2Error().getErrorCode())
                            || !(authentication instanceof Saml2AuthenticationToken token)) {
                        throw e;
                    }
                    RelyingPartyRegistration fresh = registration.readAgainAfterSignatureFailure();
                    if (fresh == null) {
                        throw e;
                    }
                    log.info("A SAML response's signature did not verify; read the identity provider's metadata"
                            + " again and checking the response once more");
                    return provider.authenticate(new Saml2AuthenticationToken(
                            fresh, token.getSaml2Response(), token.getAuthenticationRequest()));
                }
            }

            @Override
            public boolean supports(Class<?> authentication) {
                return provider.supports(authentication);
            }
        });
        manager.setAuthenticationEventPublisher(events);

        http.saml2Login(login -> login
                .loginPage("/login")
                .failureUrl(FAILURE_URL)
                .relyingPartyRegistrationRepository(registrations)
                .authenticationManager(manager)
                .successHandler((request, response, authentication) -> {
                    carryConsent(request);
                    success.onAuthenticationSuccess(request, response, authentication);
                }));
        http.saml2Metadata(metadata -> metadata.metadataUrl("/saml2/service-provider-metadata/{registrationId}"));
        if (saml.singleLogoutConfigured()) {
            samlLogoutRegistrations = registrations;
            http.with(new SamlSingleLogout(registrations), configurer -> { });
        }
    }

    /**
     * The identity provider's side of single logout, at {@link #SAML_LOGOUT_PATH}: its
     * {@code LogoutRequest} - signed by a key in its metadata, addressed here, naming the NameID
     * the person signed in with - ends their session with the same handlers as signing out here,
     * and is answered with a signed {@code LogoutResponse}; its {@code LogoutResponse} to a
     * request of ours - checked against the request kept in the session - lands on the sign-in
     * page. Both ahead of the CSRF filter: the provider's messages are authenticated by their
     * signatures, and arrive by redirect.
     *
     * <p>Spring Security's own {@code saml2Logout()} is not used because, signed in by a provider
     * whose metadata names no {@code SingleLogoutService}, it answers signing out with a 401.
     */
    private static final class SamlSingleLogout extends AbstractHttpConfigurer<SamlSingleLogout, HttpSecurity> {

        private final RelyingPartyRegistrationRepository registrations;

        SamlSingleLogout(RelyingPartyRegistrationRepository registrations) {
            this.registrations = registrations;
        }

        @Override
        @SuppressWarnings("unchecked")
        public void configure(HttpSecurity http) {
            LogoutConfigurer<HttpSecurity> logout = http.getConfigurer(LogoutConfigurer.class);
            LogoutHandler[] handlers = logout.getLogoutHandlers().toArray(new LogoutHandler[0]);
            RequestMatcher path = PathPatternRequestMatcher.withDefaults().matcher(SAML_LOGOUT_PATH);
            RequestMatcher requests = request -> path.matches(request) && request.getParameter("SAMLRequest") != null;
            RequestMatcher responses = request -> path.matches(request) && request.getParameter("SAMLResponse") != null;

            OpenSaml5LogoutRequestValidatorParametersResolver parameters =
                    new OpenSaml5LogoutRequestValidatorParametersResolver(registrations);
            parameters.setRequestMatcher(requests);
            Saml2LogoutRequestFilter fromProvider = new Saml2LogoutRequestFilter(parameters,
                    new OpenSaml5LogoutRequestValidator(),
                    new SignedInBindingOrder(new OpenSaml5LogoutResponseResolver(registrations), registrations), handlers);

            SimpleUrlLogoutSuccessHandler signedOut = new SimpleUrlLogoutSuccessHandler();
            signedOut.setDefaultTargetUrl(SIGNED_OUT_URL);
            Saml2LogoutResponseFilter answered =
                    new Saml2LogoutResponseFilter(registrations, new OpenSaml5LogoutResponseValidator(), signedOut);
            answered.setLogoutRequestMatcher(responses);

            http.addFilterBefore(fromProvider, CsrfFilter.class);
            http.addFilterBefore(answered, CsrfFilter.class);
        }
    }

    /**
     * The browser agreed to the banner before it was sent to the identity provider; the
     * session the answer has just created should say so (see
     * {@link JdbcSaml2AuthenticationRequests}).
     */
    private static void carryConsent(HttpServletRequest request) {
        if (Boolean.TRUE.equals(request.getAttribute(JdbcSaml2AuthenticationRequests.CONSENTED))) {
            request.getSession(true).setAttribute(ConsentBanner.ACKNOWLEDGED, Boolean.TRUE);
        }
    }

    private Saml2Authentication toPerson(Saml2Authentication standard, SsoProperties.Saml saml) {
        Saml2AuthenticatedPrincipal asserted = (Saml2AuthenticatedPrincipal) standard.getPrincipal();
        Object name = StringUtils.hasText(saml.getUsernameAttribute())
                ? asserted.getFirstAttribute(saml.getUsernameAttribute())
                : asserted.getName();
        Collection<String> groups = StringUtils.hasText(saml.getGroupsAttribute())
                ? listOf(asserted.getAttribute(saml.getGroupsAttribute()))
                : List.of();
        DirectoryPrincipal person = identities
                .resolve(name == null ? null : name.toString(), saml.getMatch(), groups, saml,
                        DirectoryPrincipal.AuthenticationMethod.SAML)
                .orElseThrow(() -> new Saml2AuthenticationException(new Saml2Error(Saml2ErrorCodes.USERNAME_NOT_FOUND,
                        "The identity provider signed in "
                                + describe(StringUtils.hasText(saml.getUsernameAttribute()) ? saml.getUsernameAttribute() : "NameID", name)
                                + ", whom the directory does not hold")));
        SamlDirectoryPrincipal principal = new SamlDirectoryPrincipal(person, asserted.getName());
        if (saml.singleLogoutConfigured()) {
            // What a LogoutRequest names, either way: the NameID and the provider's session.
            Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue(standard.getSaml2Response())
                    .nameId(asserted.getName())
                    .sessionIndexes(List.copyOf(asserted.getSessionIndexes()))
                    .build();
            return new Saml2AssertionAuthentication(principal, assertion, principal.getAuthorities(),
                    SsoProperties.Saml.REGISTRATION_ID);
        }
        return new Saml2Authentication(principal, standard.getSaml2Response(), principal.getAuthorities());
    }

    /**
     * The relying party, from the identity provider's metadata: read the first time it is
     * wanted, and again every {@code metadata-refresh} (see {@link RefreshingRegistration}).
     */
    private RefreshingRegistration relyingParty(SsoProperties.Saml saml) {
        String publicUrl = properties.requirePublicUrl();
        String entityId = entityIdOf(saml, publicUrl);
        Supplier<RelyingPartyRegistration> read = () -> {
            RelyingPartyRegistration.Builder builder;
            try (java.io.InputStream metadata =
                    SsoHttp.metadata(saml.getMetadataLocation(), SsoHttp.CONNECT_TIMEOUT, SsoHttp.READ_TIMEOUT)) {
                builder = RelyingPartyRegistrations.fromMetadata(metadata);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(
                        "Could not read the SAML identity provider's metadata from " + saml.getMetadataLocation(), e);
            }
            builder
                    .registrationId(SsoProperties.Saml.REGISTRATION_ID)
                    // Both pinned: the audience and destination a response must carry are this
                    // deployment's, whatever Host or Forwarded header the request came with.
                    .entityId(entityId)
                    .assertionConsumerServiceLocation(publicUrl + "/login/saml2/sso/" + SsoProperties.Saml.REGISTRATION_ID);
            if (StringUtils.hasText(saml.getSigningKeyLocation())) {
                Saml2X509Credential signing = signingCredential(saml);
                builder.signingX509Credentials(credentials -> credentials.add(signing));
            }
            if (saml.singleLogoutConfigured()) {
                // Pinned like the assertion consumer. Redirect only: the provider's redirect is a
                // top-level navigation, which brings the session cookie (SameSite=Lax) with it.
                builder.singleLogoutServiceLocation(publicUrl + SAML_LOGOUT_PATH)
                        .singleLogoutServiceResponseLocation(publicUrl + SAML_LOGOUT_PATH)
                        .singleLogoutServiceBinding(Saml2MessageBinding.REDIRECT);
            }
            RelyingPartyRegistration built = builder.build();
            if (saml.singleLogoutConfigured() && !providerLogsOut(built)) {
                log.warn("SAML single logout is on, but the identity provider's metadata ({}) names no "
                        + "SingleLogoutService: signing out ends the session here only", saml.getMetadataLocation());
            }
            return built;
        };
        return new RefreshingRegistration(read, saml.getMetadataRefresh(), saml.getMetadataLocation(), Clock.systemUTC());
    }

    private static RelyingPartyRegistrationRepository repositoryOf(
            Supplier<RelyingPartyRegistration> registration, SsoProperties.Saml saml) {
        return new RelyingPartyRegistrationRepository() {
            @Override
            public RelyingPartyRegistration findByRegistrationId(String registrationId) {
                if (!SsoProperties.Saml.REGISTRATION_ID.equals(registrationId)) {
                    return null;
                }
                try {
                    return registration.get();
                } catch (RuntimeException e) {
                    log.error("Could not read the SAML identity provider's metadata from {}: {}",
                            saml.getMetadataLocation(), e.toString());
                    return null;
                }
            }

            /** The provider's own logout request, arriving with no session to name the registration. */
            @Override
            public RelyingPartyRegistration findUniqueByAssertingPartyEntityId(String entityId) {
                RelyingPartyRegistration found = findByRegistrationId(SsoProperties.Saml.REGISTRATION_ID);
                return found != null && found.getAssertingPartyMetadata().getEntityId().equals(entityId) ? found : null;
            }
        };
    }

    private static Saml2X509Credential signingCredential(SsoProperties.Saml saml) {
        require(saml.getSigningCertificateLocation(), "cert-alert.sso.saml.signing-certificate-location");
        DefaultResourceLoader resources = new DefaultResourceLoader();
        try (var key = resources.getResource(saml.getSigningKeyLocation()).getInputStream();
                var certificate = resources.getResource(saml.getSigningCertificateLocation()).getInputStream()) {
            java.security.interfaces.RSAPrivateKey privateKey = RsaKeyConverters.pkcs8().convert(key);
            java.security.cert.X509Certificate x509 = (java.security.cert.X509Certificate)
                    java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(certificate);
            return Saml2X509Credential.signing(privateKey, x509);
        } catch (IOException | java.security.cert.CertificateException e) {
            throw new IllegalStateException("Could not read the SAML signing key or certificate", e);
        }
    }

    /**
     * The entity id: as configured - an absolute URI, never a template the request fills in -
     * or {@code <public-url>/saml2/service-provider-metadata/saml}.
     */
    static String entityIdOf(SsoProperties.Saml saml, String publicUrl) {
        String configured = saml.getEntityId() == null ? "" : saml.getEntityId().trim();
        if (configured.isEmpty()) {
            return publicUrl + "/saml2/service-provider-metadata/" + SsoProperties.Saml.REGISTRATION_ID;
        }
        java.net.URI uri;
        try {
            uri = new java.net.URI(configured);
        } catch (java.net.URISyntaxException e) {
            uri = null;
        }
        if (configured.contains("{") || uri == null || !uri.isAbsolute()) {
            throw new IllegalStateException("cert-alert.sso.saml.entity-id must be an absolute URI (it is '" + configured
                    + "'); a template such as {baseUrl} would let the request's Host header decide it");
        }
        return configured;
    }

    // --- shared --------------------------------------------------------------------------

    private static Collection<String> listOf(Object claim) {
        List<String> values = new ArrayList<>();
        if (claim instanceof Collection<?> many) {
            many.stream().filter(java.util.Objects::nonNull).map(Object::toString).forEach(values::add);
        } else if (claim != null) {
            values.add(claim.toString());
        }
        return values;
    }

    private static String describe(String claim, Object value) {
        return value == null ? "nobody named by " + claim : claim + " '" + value + "'";
    }

    private static void require(String value, String property) {
        if (!StringUtils.hasText(value)) {
            throw new IllegalStateException(property + " is required when single sign-on through it is enabled");
        }
    }
}
