package com.winllc.certalert.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Whether somebody signing in with a certificate or through single sign-on still stands in the
 * directory (SEC-1). Both are matched to the cached copy of the directory, which keeps an entry
 * the directory has deleted until a prune, and knows nothing of a disabled or locked account;
 * so the directory itself is asked, through {@link DirectoryStanding} - an answer that they
 * stand reused for {@code cert-alert.security.sign-in.standing-cache-for}, a refusal asked
 * again every time.
 *
 * <p>Asked with no database transaction open: it waits on the directory (SEC-2).
 */
@Component
public class SignInStanding {

    private static final Logger log = LoggerFactory.getLogger(SignInStanding.class);

    private final DirectoryStanding standing;
    private final SecurityProperties properties;

    public SignInStanding(DirectoryStanding standing, SecurityProperties properties) {
        this.standing = standing;
        this.properties = properties;
    }

    /**
     * @param dn the entry they were matched to
     * @throws StandingRefusedException where they no longer stand in it
     */
    public void check(String dn) {
        SecurityProperties.SignIn signIn = properties.getSignIn();
        if (!signIn.isCheckStanding()) {
            return;
        }
        DirectoryStanding.Standing now = standing.of(dn, signIn.getStandingCacheFor());
        switch (now.state()) {
            case ACTIVE -> {
                // as expected
            }
            case GONE -> throw new StandingRefusedException("directory entry gone");
            case DISABLED -> throw new StandingRefusedException("account disabled or locked in the directory");
            case UNREACHABLE -> {
                if (signIn.getWhenUnreachable() == SecurityProperties.SignIn.WhenUnreachable.REFUSE) {
                    throw new StandingRefusedException("directory unreachable");
                }
                log.warn("Signing in {} from the cached entry: the directory could not be asked whether it "
                        + "still stands ({})", dn, now.reason());
            }
        }
    }
}
