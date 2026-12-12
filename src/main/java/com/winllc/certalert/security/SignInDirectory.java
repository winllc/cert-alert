package com.winllc.certalert.security;

import java.util.HashMap;
import java.util.Map;
import org.springframework.boot.ldap.autoconfigure.LdapConnectionDetails;
import org.springframework.boot.ldap.autoconfigure.LdapProperties;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.core.support.BaseLdapPathContextSource;
import org.springframework.ldap.core.support.LdapContextSource;
import org.springframework.stereotype.Component;

/**
 * The directory as a sign-in reads it: the application's own connection - the same URLs,
 * service account, {@code spring.ldap.base} and {@code spring.ldap.base-environment} - but
 * waiting no longer than {@code cert-alert.security.sign-in.directory-timeout} for each answer.
 *
 * <p>The sweep's read timeout is a minute, sized for a page of a large search. A sign-in
 * waiting that long on a directory that has stopped answering holds a request thread for each
 * person signing in, and the directory's groups, standing and single sign-on lookups are on
 * every such request (SEC-2).
 *
 * <p>Built here rather than published as a bean, as {@code DirectoryEntryConnection} is:
 * Spring Boot creates the application's own context source only when no other one exists.
 */
@Component
public class SignInDirectory {

    static final String READ_TIMEOUT = "com.sun.jndi.ldap.read.timeout";
    static final String CONNECT_TIMEOUT = "com.sun.jndi.ldap.connect.timeout";

    private final LdapContextSource contextSource;
    private final LdapTemplate template;

    public SignInDirectory(
            LdapConnectionDetails connectionDetails, LdapProperties ldap, SecurityProperties security) {
        LdapContextSource source = new LdapContextSource();
        source.setUrls(connectionDetails.getUrls());
        source.setBase(connectionDetails.getBase() == null ? "" : connectionDetails.getBase());
        if (connectionDetails.getUsername() != null && !connectionDetails.getUsername().isBlank()) {
            source.setUserDn(connectionDetails.getUsername());
            source.setPassword(connectionDetails.getPassword());
        }
        if (ldap.getAnonymousReadOnly() != null) {
            source.setAnonymousReadOnly(ldap.getAnonymousReadOnly());
        }
        if (ldap.getReferral() != null) {
            source.setReferral(ldap.getReferral().name().toLowerCase(java.util.Locale.ROOT));
        }
        source.setBaseEnvironmentProperties(environment(ldap.getBaseEnvironment(),
                security.getSignIn().getDirectoryTimeout().toMillis()));
        source.afterPropertiesSet();
        this.contextSource = source;
        this.template = new LdapTemplate(source);
    }

    /** The configured environment, with each timeout no longer than a sign-in's. */
    static Map<String, Object> environment(Map<String, String> configured, long limitMillis) {
        Map<String, Object> environment = new HashMap<>(configured);
        if (limitMillis > 0) {
            for (String timeout : new String[] {READ_TIMEOUT, CONNECT_TIMEOUT}) {
                environment.put(timeout, String.valueOf(shorter(configured.get(timeout), limitMillis)));
            }
        }
        return environment;
    }

    private static long shorter(String configured, long limitMillis) {
        try {
            long value = configured == null ? 0 : Long.parseLong(configured.trim());
            // 0 or less is JNDI's "wait for ever".
            return value > 0 ? Math.min(value, limitMillis) : limitMillis;
        } catch (NumberFormatException e) {
            return limitMillis;
        }
    }

    /** Names resolve under {@code spring.ldap.base}, as the application's own context source's do. */
    public BaseLdapPathContextSource contextSource() {
        return contextSource;
    }

    public LdapTemplate template() {
        return template;
    }
}
