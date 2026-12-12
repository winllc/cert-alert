package com.winllc.certalert.security;

import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Pulls out of a certificate every value that might name its holder in the directory.
 *
 * <p>Used only when a certificate is not one the directory publishes, as the weaker
 * fallback to matching it by fingerprint.
 *
 * <p>Its uid and its addresses, and not its common name. A CN is a name, and nothing makes
 * a name unique: any authority in the truststore can issue a certificate to "Jane Smith",
 * and matching on it would sign the holder in as whichever Jane Smith the cache held.
 */
final class X509Identifiers {

    private static final Logger log = LoggerFactory.getLogger(X509Identifiers.class);

    private static final int SAN_TYPE_RFC822_NAME = 1;

    /** Subject attributes that identify one person, rather than name or describe them. */
    private static final Set<String> NAMING_ATTRIBUTES = Set.of("uid", "emailaddress", "e", "mail");

    /**
     * Keywords for the address attributes, which RFC 2253 output otherwise gives only as a
     * dotted OID with a hex value - so they would never match the names above.
     */
    private static final Map<String, String> ADDRESS_KEYWORDS = Map.of(
            "1.2.840.113549.1.9.1", "EMAILADDRESS",
            "0.9.2342.19200300.100.1.3", "MAIL");

    private X509Identifiers() {}

    /** Lowercased candidate identifiers, in the order they were found. */
    static Set<String> of(X509Certificate certificate) {
        Set<String> identifiers = new LinkedHashSet<>();
        addSubjectAttributes(certificate, identifiers);
        addEmailAlternativeNames(certificate, identifiers);
        return identifiers;
    }

    private static void addSubjectAttributes(X509Certificate certificate, Collection<String> identifiers) {
        String subject = certificate.getSubjectX500Principal().getName(X500Principal.RFC2253, ADDRESS_KEYWORDS);
        try {
            LdapName name = new LdapName(subject);
            for (Rdn rdn : name.getRdns()) {
                if (NAMING_ATTRIBUTES.contains(rdn.getType().toLowerCase(Locale.ROOT))) {
                    add(identifiers, String.valueOf(rdn.getValue()));
                }
            }
        } catch (InvalidNameException e) {
            log.debug("Could not parse certificate subject '{}'", subject, e);
        }
    }

    private static void addEmailAlternativeNames(X509Certificate certificate, Collection<String> identifiers) {
        try {
            Collection<List<?>> names = certificate.getSubjectAlternativeNames();
            if (names == null) {
                return;
            }
            for (List<?> entry : names) {
                if (entry.size() >= 2 && Integer.valueOf(SAN_TYPE_RFC822_NAME).equals(entry.get(0))) {
                    add(identifiers, String.valueOf(entry.get(1)));
                }
            }
        } catch (CertificateParsingException e) {
            log.debug("Could not parse subject alternative names", e);
        }
    }

    private static void add(Collection<String> identifiers, String value) {
        if (value != null && !value.isBlank()) {
            identifiers.add(value.trim().toLowerCase(Locale.ROOT));
        }
    }
}
