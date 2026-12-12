package com.winllc.certalert.audit;

import java.util.List;

/**
 * An output that delivers from the store in the background: Splunk HEC, syslog. Reads by a
 * persisted cursor, so delivery is at-least-once and survives restarts.
 */
public interface AuditForwarder extends AutoCloseable {

    /** Its name in the delivery panel and the cursor table. */
    String name();

    /** Where it delivers, for the startup log - never including a credential. */
    String describe();

    /** Delivers these events, in order, or throws. All or nothing as far as the cursor is concerned. */
    void send(List<StoredEvent> events) throws Exception;

    /** Most events it takes in one go. */
    default int batchSize() {
        return 100;
    }

    @Override
    default void close() {}

    /**
     * The receiver refused what it was sent, and will refuse it however often it is sent
     * again - a body too large, an event it cannot parse - as opposed to being unreachable or
     * busy. The delivery service then sends the batch an event at a time and sets aside only
     * an event refused on its own, so one event cannot stop every later one from being
     * delivered, nor retention from pruning past it (AUD-1).
     */
    class Rejected extends java.io.IOException {
        public Rejected(String message) {
            super(message);
        }
    }
}
