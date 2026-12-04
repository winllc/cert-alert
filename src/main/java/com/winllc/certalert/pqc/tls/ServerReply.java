package com.winllc.certalert.pqc.tls;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * What a server answered a {@link ClientHello} with: its first handshake message, or an alert.
 *
 * <p>Only the first message is read. A ServerHello says which version, cipher suite and key
 * exchange group the server chose; a HelloRetryRequest - a ServerHello whose random is the
 * fixed value RFC 8446 section 4.1.3 gives - says which group it wants a key share for
 * instead. Everything after it is encrypted under TLS 1.3 and is none of this test's business,
 * so it is never read.
 */
public record ServerReply(
        Kind kind,
        int version,
        int cipherSuite,
        Integer group,
        Integer alert,
        String detail) {

    /** What came back. */
    public enum Kind {
        /** A ServerHello: the server accepted the hello as it was. */
        SERVER_HELLO,
        /** A HelloRetryRequest: the server wants a key share for another group it supports. */
        HELLO_RETRY_REQUEST,
        /** A TLS alert: the server refused the hello. */
        ALERT,
        /** The connection closed with nothing said. */
        CLOSED,
        /** Something that is not TLS, or not a ServerHello. */
        NOT_TLS
    }

    /** SHA-256 of "HelloRetryRequest", the random of every HelloRetryRequest (RFC 8446 4.1.3). */
    static final byte[] HELLO_RETRY_RANDOM = HexFormat.of().parseHex(
            "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    static final int RECORD_ALERT = 21;
    static final int RECORD_HANDSHAKE = 22;
    static final int HANDSHAKE_SERVER_HELLO = 2;

    /** The most read before giving up: a ServerHello with an ML-KEM-1024 ciphertext is under 2KB. */
    static final int MAX_READ = 64 * 1024;

    public boolean tls13() {
        return (kind == Kind.SERVER_HELLO || kind == Kind.HELLO_RETRY_REQUEST) && version == ClientHello.TLS_1_3;
    }

    /** Whether the server went along with the hello, now or after asking for another share. */
    public boolean accepted() {
        return kind == Kind.SERVER_HELLO || kind == Kind.HELLO_RETRY_REQUEST;
    }

    /** {@code handshake_failure (40)}: the alert's name, for the explanation. */
    public String alertName() {
        if (alert == null) {
            return null;
        }
        return switch (alert) {
            case 10 -> "unexpected_message";
            case 40 -> "handshake_failure";
            case 47 -> "illegal_parameter";
            case 50 -> "decode_error";
            case 70 -> "protocol_version";
            case 71 -> "insufficient_security";
            case 80 -> "internal_error";
            case 86 -> "inappropriate_fallback";
            case 109 -> "missing_extension";
            case 112 -> "unrecognized_name";
            default -> "alert " + alert;
        } + " (" + alert + ")";
    }

    /** Reads records until the first handshake message is whole, or the server says no. */
    public static ServerReply read(InputStream in) throws IOException {
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        int total = 0;
        while (true) {
            byte[] header;
            try {
                header = in.readNBytes(5);
            } catch (EOFException e) {
                header = new byte[0];
            }
            if (header.length == 0) {
                return new ServerReply(Kind.CLOSED, 0, 0, null, null, "The server closed the connection without answering");
            }
            if (header.length < 5) {
                return notTls("The server sent " + header.length + " byte(s) and closed the connection");
            }
            int type = header[0] & 0xFF;
            int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
            if ((type != RECORD_ALERT && type != RECORD_HANDSHAKE) || (header[1] & 0xFF) != 0x03 || length > 18432) {
                return notTls("The answer is not a TLS handshake (it begins %s)".formatted(HexFormat.of().formatHex(header)));
            }
            total += 5 + length;
            if (total > MAX_READ) {
                return notTls("The server sent more than " + MAX_READ + " bytes without a ServerHello");
            }
            byte[] body = in.readNBytes(length);
            if (body.length < length) {
                return notTls("The connection closed in the middle of a record");
            }
            if (type == RECORD_ALERT) {
                if (body.length < 2) {
                    return notTls("A malformed alert");
                }
                int description = body[1] & 0xFF;
                return new ServerReply(Kind.ALERT, 0, 0, null, description, null);
            }
            handshake.writeBytes(body);
            byte[] held = handshake.toByteArray();
            if (held.length >= 4) {
                int messageLength = ((held[1] & 0xFF) << 16) | ((held[2] & 0xFF) << 8) | (held[3] & 0xFF);
                if (held.length >= 4 + messageLength) {
                    if ((held[0] & 0xFF) != HANDSHAKE_SERVER_HELLO) {
                        return notTls("The server's first handshake message is type " + (held[0] & 0xFF) + ", not a ServerHello");
                    }
                    return parseServerHello(Arrays.copyOfRange(held, 4, 4 + messageLength));
                }
            }
        }
    }

    /**
     * The body of a ServerHello (RFC 8446 4.1.3): legacy_version, random, the echoed session
     * id, the cipher suite, the compression method, and - for TLS 1.3 - supported_versions,
     * which carries the real version, and key_share, which carries the group.
     */
    static ServerReply parseServerHello(byte[] body) {
        Reader reader = new Reader(body);
        try {
            int legacyVersion = reader.u16();
            byte[] random = reader.bytes(32);
            reader.bytes(reader.u8());
            int suite = reader.u16();
            reader.u8();
            boolean retry = Arrays.equals(random, HELLO_RETRY_RANDOM);
            int version = legacyVersion;
            Integer group = null;
            if (reader.remaining() >= 2) {
                Reader extensions = new Reader(reader.bytes(reader.u16()));
                while (extensions.remaining() >= 4) {
                    int type = extensions.u16();
                    Reader data = new Reader(extensions.bytes(extensions.u16()));
                    if (type == ClientHello.EXT_SUPPORTED_VERSIONS && data.remaining() >= 2) {
                        version = data.u16();
                    } else if (type == ClientHello.EXT_KEY_SHARE && data.remaining() >= 2) {
                        // A HelloRetryRequest carries the selected group alone; a ServerHello,
                        // the group and the server's share, of which only the group matters.
                        group = data.u16();
                    }
                }
            }
            return new ServerReply(retry ? Kind.HELLO_RETRY_REQUEST : Kind.SERVER_HELLO, version, suite, group, null, null);
        } catch (IndexOutOfBoundsException e) {
            return notTls("A malformed ServerHello");
        }
    }

    private static ServerReply notTls(String detail) {
        return new ServerReply(Kind.NOT_TLS, 0, 0, null, null, detail);
    }

    /** Big-endian reads over a byte array, throwing on reading past its end. */
    private static final class Reader {
        private final byte[] data;
        private int position;

        Reader(byte[] data) {
            this.data = data;
        }

        int remaining() {
            return data.length - position;
        }

        int u8() {
            check(1);
            return data[position++] & 0xFF;
        }

        int u16() {
            check(2);
            int value = ((data[position] & 0xFF) << 8) | (data[position + 1] & 0xFF);
            position += 2;
            return value;
        }

        byte[] bytes(int length) {
            check(length);
            byte[] slice = Arrays.copyOfRange(data, position, position + length);
            position += length;
            return slice;
        }

        private void check(int length) {
            if (length < 0 || position + length > data.length) {
                throw new IndexOutOfBoundsException("Read past the end of the message");
            }
        }
    }
}
