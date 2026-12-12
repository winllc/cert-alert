package com.winllc.certalert.ldap;

/**
 * Tells a failure to reach the directory or the database apart from anything else.
 *
 * <p>A dropped or refused connection, a read that timed out or a pool with no connection to
 * give is worth trying again shortly. Anything else - a bad filter, a refusal, a malformed
 * entry - will fail the same way next time.
 */
public final class TransientFailure {

    private TransientFailure() {}

    /** Whether this failure, or anything that caused it, could succeed if tried again later. */
    public static boolean couldSucceedLater(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof org.springframework.ldap.CommunicationException
                    || cause instanceof org.springframework.ldap.ServiceUnavailableException
                    || cause instanceof javax.naming.CommunicationException
                    || cause instanceof javax.naming.ServiceUnavailableException
                    || cause instanceof java.net.SocketTimeoutException
                    || cause instanceof java.net.ConnectException
                    || cause instanceof org.springframework.dao.TransientDataAccessException
                    || cause instanceof org.springframework.dao.DataAccessResourceFailureException
                    || cause instanceof org.springframework.transaction.CannotCreateTransactionException) {
                return true;
            }
            // How JNDI reports com.sun.jndi.ldap.read.timeout running out: a plain
            // NamingException, told apart only by what it says.
            if (cause instanceof javax.naming.NamingException
                    && cause.getMessage() != null
                    && cause.getMessage().contains("timed out")) {
                return true;
            }
            if (cause.getCause() == cause) {
                break;
            }
        }
        return false;
    }
}
