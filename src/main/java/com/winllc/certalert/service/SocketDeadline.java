package com.winllc.certalert.service;

import java.io.IOException;
import java.net.Socket;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Closes a socket when its time is up, however the other end is behaving.
 *
 * <p>A socket's own timeouts bound each wait, not the whole: an endpoint that answers a byte
 * just inside the read timeout, again and again, keeps a probe - and the request thread it
 * runs on - for as long as it likes. Closing the socket from outside ends any read or write
 * that is under way at once. One daemon thread watches every socket.
 */
public final class SocketDeadline implements AutoCloseable {

    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "probe-watchdog");
        thread.setDaemon(true);
        return thread;
    });

    private final AtomicBoolean passed = new AtomicBoolean();
    private final ScheduledFuture<?> closing;

    private SocketDeadline(Socket socket, Duration limit) {
        this.closing = WATCHDOG.schedule(() -> {
            passed.set(true);
            try {
                socket.close();
            } catch (IOException ignored) {
                // closed is closed
            }
        }, Math.max(1, limit.toMillis()), TimeUnit.MILLISECONDS);
    }

    /** Closes {@code socket} once {@code limit} has passed, unless this is closed first. */
    public static SocketDeadline after(Socket socket, Duration limit) {
        return new SocketDeadline(socket, limit);
    }

    /** Whether the time ran out and the socket was closed for it. */
    public boolean passed() {
        return passed.get();
    }

    @Override
    public void close() {
        closing.cancel(false);
    }
}
