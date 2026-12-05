package com.winllc.certalert.pqc.tls;

import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.pqc.PqcStandards;
import com.winllc.certalert.service.EndpointProbeException;
import com.winllc.certalert.service.SocketDeadline;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Asks a TLS endpoint, one ClientHello at a time, what it does about post-quantum key exchange.
 *
 * <p>Each question is a fresh connection carrying one hand-built ClientHello; the answer is the
 * server's first handshake message, and the connection is closed straight after it. Nothing
 * else is ever sent, no handshake is completed, and nothing the server says is acted on
 * beyond reading which version and group it chose. The questions:
 *
 * <ol>
 *   <li><b>Classical TLS 1.3.</b> x25519, P-256 and P-384 offered, an x25519 share sent: does
 *       the server speak TLS 1.3, and does it still accept a purely classical exchange?
 *   <li><b>Each post-quantum group alone.</b> Only that group offered, with a real key share
 *       for it: a ServerHello naming it means the server does it; an alert means it does not.
 *   <li><b>Preference.</b> Every post-quantum group offered first, then the classical ones, and
 *       only an x25519 share. A server that prefers post-quantum answers with a
 *       HelloRetryRequest naming the group it wants, which costs it a round trip; one that does
 *       not takes the x25519 share. Support is learnt without finishing any handshake.
 *   <li><b>As a browser asks.</b> X25519MLKEM768 and x25519 shares both sent, as current
 *       browsers do: which one the server takes.
 *   <li><b>TLS 1.2.</b> A hello offering TLS 1.2 alone: every TLS 1.2 key exchange is classical.
 * </ol>
 *
 * <p>The address is the one the caller resolved and checked; it is connected to as given and
 * never looked up again, so a name cannot resolve to one address for the check and another
 * for the connection.
 */
@Service
public class PqTlsProbe {

    private static final Logger log = LoggerFactory.getLogger(PqTlsProbe.class);

    /** Sends one hello and reads the answer. A test stands in canned answers. */
    @FunctionalInterface
    public interface Connector {
        ServerReply exchange(InetAddress address, int port, byte[] hello) throws IOException;
    }

    /** How one group fared on its own. */
    public enum GroupOutcome {
        SUPPORTED, REFUSED, ERROR
    }

    public record GroupResult(PqcStandards.TlsGroup group, GroupOutcome outcome, String detail) {}

    /**
     * Everything learnt.
     *
     * @param tls13 whether any answer was a TLS 1.3 one
     * @param classicalGroup the classical group the server took when offered only classical
     *     ones, or null where it refused them
     * @param preferredGroup what it chose when offered post-quantum first with only an x25519 share
     * @param preferredByRetry whether it asked for that group with a HelloRetryRequest
     * @param browserGroup what it chose when sent X25519MLKEM768 and x25519 shares together
     * @param tls12Accepted whether it still answered a TLS 1.2-only hello
     */
    public record Findings(
            boolean tls13,
            Integer classicalGroup,
            String classicalDetail,
            List<GroupResult> groups,
            Integer preferredGroup,
            boolean preferredByRetry,
            String preferredDetail,
            Integer browserGroup,
            boolean tls12Accepted,
            String tls12Detail) {

        public boolean classicalAccepted() {
            return classicalGroup != null;
        }

        public List<PqcStandards.TlsGroup> supported() {
            return groups.stream().filter(r -> r.outcome() == GroupOutcome.SUPPORTED).map(GroupResult::group).toList();
        }

        public List<PqcStandards.TlsGroup> refused() {
            return groups.stream().filter(r -> r.outcome() == GroupOutcome.REFUSED).map(GroupResult::group).toList();
        }
    }

    private static final List<Integer> CLASSICAL = List.of(KeyShares.X25519, KeyShares.SECP256R1, KeyShares.SECP384R1);

    private final Connector connector;
    private final SecureRandom random = new SecureRandom();

    @Autowired
    public PqTlsProbe(ProbeProperties properties) {
        this(socketConnector(properties));
    }

    public PqTlsProbe(Connector connector) {
        this.connector = connector;
    }

    /**
     * Asks every question.
     *
     * @param serverName sent as SNI; null for an address
     * @throws EndpointProbeException where the endpoint cannot be reached at all
     */
    public Findings run(InetAddress address, String serverName, int port, PqcStandards standards) {
        return run(address, serverName, port, standards, null);
    }

    /**
     * As {@link #run(InetAddress, String, int, PqcStandards)}, asking nothing more once
     * {@code deadline} (a {@link System#nanoTime()}) has passed: each question still asked is
     * answered as an error saying so. The first question is always asked.
     *
     * @param deadline when to stop asking, or null for no limit but each exchange's own
     */
    public Findings run(InetAddress address, String serverName, int port, PqcStandards standards, Long deadline) {
        Connector connector = deadline == null ? this.connector : (to, toPort, hello) -> {
            if (System.nanoTime() - deadline > 0) {
                throw new OutOfTimeException();
            }
            return this.connector.exchange(to, toPort, hello);
        };
        List<Integer> schemes = standards.signatureSchemes().stream().map(PqcStandards.SignatureScheme::code).toList();

        // 1. Classical TLS 1.3. A failure to connect here is the endpoint being unreachable.
        ServerReply classical;
        try {
            classical = connector.exchange(address, port, ClientHello.tls13(
                    serverName, CLASSICAL, List.of(KeyShares.of(KeyShares.X25519, random)), schemes, random));
        } catch (IOException e) {
            throw new EndpointProbeException("Could not reach %s:%d - %s".formatted(address.getHostAddress(), port, describe(e)), e);
        }
        boolean tls13 = classical.tls13();
        Integer classicalGroup = classical.tls13() && classical.group() != null ? classical.group() : null;

        // 2. Each post-quantum group on its own.
        List<GroupResult> groups = new ArrayList<>();
        for (PqcStandards.TlsGroup group : standards.testedGroups()) {
            if (!KeyShares.supports(group.code())) {
                continue;
            }
            try {
                ServerReply reply = connector.exchange(address, port, ClientHello.tls13(
                        serverName, List.of(group.code()), List.of(KeyShares.of(group.code(), random)), schemes, random));
                tls13 |= reply.tls13();
                if (reply.tls13() && Integer.valueOf(group.code()).equals(reply.group())) {
                    groups.add(new GroupResult(group, GroupOutcome.SUPPORTED, null));
                } else if (reply.kind() == ServerReply.Kind.ALERT || reply.kind() == ServerReply.Kind.CLOSED
                        || (reply.accepted() && !reply.tls13())) {
                    groups.add(new GroupResult(group, GroupOutcome.REFUSED, explain(reply)));
                } else {
                    groups.add(new GroupResult(group, GroupOutcome.ERROR, explain(reply)));
                }
            } catch (IOException e) {
                groups.add(new GroupResult(group, GroupOutcome.ERROR, describe(e)));
            }
        }

        // 3. Post-quantum first, an x25519 share only.
        List<Integer> preferenceOrder = new ArrayList<>();
        standards.testedGroups().stream().map(PqcStandards.TlsGroup::code).filter(KeyShares::supports).forEach(preferenceOrder::add);
        preferenceOrder.addAll(CLASSICAL);
        Integer preferred = null;
        boolean byRetry = false;
        String preferredDetail;
        try {
            ServerReply reply = connector.exchange(address, port, ClientHello.tls13(
                    serverName, preferenceOrder, List.of(KeyShares.of(KeyShares.X25519, random)), schemes, random));
            tls13 |= reply.tls13();
            if (reply.tls13()) {
                preferred = reply.group();
                byRetry = reply.kind() == ServerReply.Kind.HELLO_RETRY_REQUEST;
            }
            preferredDetail = reply.tls13() ? null : explain(reply);
        } catch (IOException e) {
            preferredDetail = describe(e);
        }

        // 4. As a browser asks: a hybrid share and a classical one, together.
        Integer browser = null;
        try {
            ServerReply reply = connector.exchange(address, port, ClientHello.tls13(
                    serverName,
                    List.of(KeyShares.X25519_MLKEM768, KeyShares.X25519, KeyShares.SECP256R1, KeyShares.SECP384R1),
                    List.of(KeyShares.of(KeyShares.X25519_MLKEM768, random), KeyShares.of(KeyShares.X25519, random)),
                    schemes, random));
            tls13 |= reply.tls13();
            browser = reply.tls13() ? reply.group() : null;
        } catch (IOException e) {
            log.debug("The browser-like hello to {}:{} failed: {}", address, port, describe(e));
        }

        // 5. TLS 1.2 alone.
        boolean tls12 = false;
        String tls12Detail;
        try {
            ServerReply reply = connector.exchange(address, port, ClientHello.tls12(
                    serverName, CLASSICAL, schemes, random));
            tls12 = reply.kind() == ServerReply.Kind.SERVER_HELLO && reply.version() == ClientHello.TLS_1_2;
            tls12Detail = tls12 ? null : explain(reply);
        } catch (IOException e) {
            tls12Detail = describe(e);
        }

        return new Findings(tls13, classicalGroup, classicalGroup == null ? explain(classical) : null, List.copyOf(groups),
                preferred, byRetry, preferredDetail, browser, tls12, tls12Detail);
    }

    static String explain(ServerReply reply) {
        return switch (reply.kind()) {
            case ALERT -> "The server refused it: " + reply.alertName();
            case CLOSED -> reply.detail() != null ? reply.detail() : "The server closed the connection without answering";
            case NOT_TLS -> reply.detail();
            case SERVER_HELLO, HELLO_RETRY_REQUEST -> reply.tls13()
                    ? "The server chose group " + reply.group()
                    : "The server answered with TLS version 0x%04X, not TLS 1.3".formatted(reply.version());
        };
    }

    private static String describe(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }

    /** A question not asked because the test had run out of time. */
    static final class OutOfTimeException extends IOException {
        OutOfTimeException() {
            super("Not asked: the test ran out of time");
        }
    }

    /**
     * One TCP connection per hello, with the endpoint probe's timeouts - and together they
     * bound the whole exchange, not only each wait in it: an endpoint that answers a byte at a
     * time, just inside the read timeout, would otherwise hold the connection for as long as it
     * took to send the most that is read.
     */
    private static Connector socketConnector(ProbeProperties properties) {
        return (address, port, hello) -> {
            java.time.Duration limit = properties.getConnectTimeout().plus(properties.getReadTimeout());
            try (Socket socket = new Socket(); SocketDeadline deadline = SocketDeadline.after(socket, limit)) {
                socket.connect(new InetSocketAddress(address, port), (int) properties.getConnectTimeout().toMillis());
                socket.setSoTimeout((int) properties.getReadTimeout().toMillis());
                // Connected: from here a failure is an answer about TLS, not about reaching it.
                try {
                    OutputStream out = socket.getOutputStream();
                    out.write(hello);
                    out.flush();
                    InputStream in = socket.getInputStream();
                    return ServerReply.read(in);
                } catch (java.net.SocketTimeoutException e) {
                    return new ServerReply(ServerReply.Kind.NOT_TLS, 0, 0, null, null,
                            "No answer within " + properties.getReadTimeout().toSeconds() + "s");
                } catch (IOException e) {
                    if (deadline.passed()) {
                        return new ServerReply(ServerReply.Kind.NOT_TLS, 0, 0, null, null,
                                "No complete answer within " + limit.toSeconds() + "s");
                    }
                    return new ServerReply(ServerReply.Kind.CLOSED, 0, 0, null, null,
                            "The connection failed: " + describe(e));
                }
            }
        };
    }
}
