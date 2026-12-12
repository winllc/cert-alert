package com.winllc.certalert.security;

import org.springframework.security.authentication.AccountStatusException;

/**
 * A sign-in refused because the directory says the person no longer stands in it: their entry
 * is gone, or disabled or locked - or, where that is the policy, the directory could not say.
 * The message is the reason recorded with the failed {@code auth.login}.
 */
public class StandingRefusedException extends AccountStatusException {

    public StandingRefusedException(String reason) {
        super(reason);
    }
}
