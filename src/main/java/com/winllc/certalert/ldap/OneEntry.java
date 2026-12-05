package com.winllc.certalert.ldap;

import javax.naming.directory.SearchControls;

/**
 * The controls for reading a single entry by its DN: the entry itself, at most one result,
 * and a time limit the directory is asked to keep to.
 *
 * <p>These reads are made while somebody waits - the server details page reads its
 * attributes from the directory, an edit reads them back, a certificate is read before it
 * is removed - or one entry at a time by the changelog connector. A directory answers one
 * of them in milliseconds. One that is busy enough to take longer than {@link #TIME_LIMIT_MS}
 * is better reported as busy than waited on for the whole minute the connection's read
 * timeout allows, so the directory is told to give up after that and say so. A directory
 * that has stopped answering altogether is still only caught by the read timeout
 * ({@code com.sun.jndi.ldap.read.timeout}): a time limit is a request to the server, not a
 * clock on this side.
 */
final class OneEntry {

    /** How long the directory may spend on one entry. The protocol counts it in whole seconds. */
    static final int TIME_LIMIT_MS = 10_000;

    private OneEntry() {}

    /** Object scope, one result, the time limit, and these attributes back. */
    static SearchControls controls(String[] attributes) {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.OBJECT_SCOPE);
        controls.setReturningAttributes(attributes);
        controls.setCountLimit(1);
        controls.setTimeLimit(TIME_LIMIT_MS);
        return controls;
    }
}
