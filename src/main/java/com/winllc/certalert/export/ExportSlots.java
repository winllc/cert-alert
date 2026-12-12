package com.winllc.certalert.export;

import java.io.IOException;
import java.util.concurrent.Semaphore;
import org.springframework.stereotype.Component;

/**
 * How many downloads of the inventory - and of the post-quantum report built on it - this
 * replica writes at once: {@code cert-alert.exports.max-concurrent}.
 *
 * <p>Each one streams and stops at {@code cert-alert.exports.max-rows}, so any one of them is
 * bounded. How many ran side by side was not: each holds a database cursor, and with it a
 * connection, for as long as it writes - up to 200,000 rows, or a PDF thousands of pages long,
 * compressed as it goes - so a handful started together could take the connection pool and
 * most of the processor from everybody else.
 *
 * <p>One past the limit is refused at once, with 429 and a {@code Retry-After}, rather than
 * queued: a download that has not started is better said so now than left to time out in the
 * browser. Nothing is written or audited for a refused export.
 */
@Component
public class ExportSlots {

    /** What a refusal tells the caller to wait, in seconds: about as long as a large export takes. */
    public static final int RETRY_AFTER_SECONDS = 30;

    private final int size;
    private final Semaphore slots;

    public ExportSlots(ExportProperties properties) {
        this.size = Math.max(1, properties.getMaxConcurrent());
        this.slots = new Semaphore(size);
    }

    /**
     * Writes an export holding one slot, or refuses it where every slot is taken.
     *
     * @throws BusyException where as many exports as may run at once are running
     */
    public void write(Export export) throws IOException {
        if (!slots.tryAcquire()) {
            throw new BusyException(size);
        }
        try {
            export.write();
        } finally {
            slots.release();
        }
    }

    /** One export, from its audit record to its last byte. */
    @FunctionalInterface
    public interface Export {
        void write() throws IOException;
    }

    /** Every slot taken: answered 429 with {@code Retry-After} (see {@code GlobalExceptionHandler}). */
    public static class BusyException extends RuntimeException {

        BusyException(int size) {
            super("As many exports as may run at once (" + size + ") are running now; try again in "
                    + RETRY_AFTER_SECONDS + " seconds");
        }
    }
}
