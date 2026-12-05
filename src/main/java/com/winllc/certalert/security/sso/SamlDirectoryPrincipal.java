package com.winllc.certalert.security.sso;

import com.winllc.certalert.security.DirectoryPrincipal;
import org.springframework.security.core.AuthenticatedPrincipal;

/**
 * A person signed in by a SAML identity provider: the directory person they were matched
 * to, so everything that asks who is signed in gets the same answer it gets for a
 * certificate or a password.
 */
public final class SamlDirectoryPrincipal extends DirectoryPrincipal implements AuthenticatedPrincipal {

    /**
     * Fixed, so a session stored by one build is read back by the next (see
     * {@code SessionAttributeSerialization}): left to the JVM it is computed from the class's
     * members, any change to them changes it, and every session holding one would read back as
     * signed out - after an upgrade, and back and forth during a rolling one. The value the
     * JVM computed for the class as it stood when this was added, so sessions stored before
     * still read back. Keep new fields optional: a session stored before them has none.
     */
    @java.io.Serial
    private static final long serialVersionUID = 1436213117866563979L;

    /** The NameID the provider sent, kept for the logs. */
    private final String nameId;

    SamlDirectoryPrincipal(DirectoryPrincipal person, String nameId) {
        super(person);
        this.nameId = nameId;
    }

    public String getNameId() {
        return nameId;
    }

    @Override
    public String getName() {
        return getUsername();
    }
}
