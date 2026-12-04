package com.winllc.certalert.pqc.tls;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;

/**
 * A TLS ClientHello, built byte by byte.
 *
 * <p>Built here rather than through a TLS library because what is being asked is exactly what
 * a library decides for its caller: which groups are offered, in which order, and which ones
 * a key share is sent for. Java 21's TLS stack offers none of the ML-KEM groups at all. The
 * hello is the only thing ever sent; whatever comes back, the connection is closed after the
 * server's first handshake message (see {@link ServerReply}).
 *
 * <p>Wire format from RFC 8446 section 4.1.2 (TLS 1.3) and section 4.2 (extensions): a
 * handshake record (type 22) holding a client_hello (type 1) with legacy_version 0x0303, a
 * random, a 32-byte legacy session id (so middleboxes see what they expect), the cipher
 * suites, null compression, and the extensions.
 */
public final class ClientHello {

    static final int RECORD_HANDSHAKE = 22;
    static final int HANDSHAKE_CLIENT_HELLO = 1;
    static final int TLS_1_0 = 0x0301;
    public static final int TLS_1_2 = 0x0303;
    public static final int TLS_1_3 = 0x0304;

    static final int EXT_SERVER_NAME = 0;
    static final int EXT_SUPPORTED_GROUPS = 10;
    static final int EXT_EC_POINT_FORMATS = 11;
    static final int EXT_SIGNATURE_ALGORITHMS = 13;
    static final int EXT_SUPPORTED_VERSIONS = 43;
    static final int EXT_PSK_KEY_EXCHANGE_MODES = 45;
    static final int EXT_KEY_SHARE = 51;
    static final int EXT_RENEGOTIATION_INFO = 0xFF01;

    /** TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256. */
    public static final List<Integer> TLS13_SUITES = List.of(0x1301, 0x1302, 0x1303);

    /**
     * ECDHE with AES-GCM or ChaCha20-Poly1305, RSA and ECDSA, then plain RSA key transport:
     * enough that any TLS 1.2 server answers.
     */
    public static final List<Integer> TLS12_SUITES =
            List.of(0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0x009C, 0x009D, 0xC013, 0xC014, 0x002F, 0x0035);

    /** One key share: the group and its public value. */
    public record KeyShare(int group, byte[] key) {}

    private ClientHello() {}

    /**
     * A TLS 1.3 hello.
     *
     * @param serverName sent as SNI, unless null (an address is never a server name)
     * @param groups supported_groups, in preference order
     * @param shares the key shares; may be empty, which asks the server to choose (RFC 8446 4.2.8)
     * @param signatureSchemes signature_algorithms
     */
    public static byte[] tls13(
            String serverName, List<Integer> groups, List<KeyShare> shares, List<Integer> signatureSchemes, SecureRandom random) {
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (serverName != null) {
            extension(extensions, EXT_SERVER_NAME, serverName(serverName));
        }
        extension(extensions, EXT_SUPPORTED_GROUPS, list16(groups));
        extension(extensions, EXT_SIGNATURE_ALGORITHMS, list16(signatureSchemes));
        // supported_versions: a one-byte length, then TLS 1.3 alone.
        extension(extensions, EXT_SUPPORTED_VERSIONS, new byte[] {2, 0x03, 0x04});
        // psk_key_exchange_modes: psk_dhe_ke. Offers no PSK; some servers expect it present.
        extension(extensions, EXT_PSK_KEY_EXCHANGE_MODES, new byte[] {1, 1});
        ByteArrayOutputStream keyShares = new ByteArrayOutputStream();
        for (KeyShare share : shares) {
            u16(keyShares, share.group());
            u16(keyShares, share.key().length);
            keyShares.writeBytes(share.key());
        }
        extension(extensions, EXT_KEY_SHARE, vector16(keyShares.toByteArray()));
        return record(hello(TLS13_SUITES, extensions.toByteArray(), random));
    }

    /**
     * A TLS 1.2 hello, offering nothing newer: whether the server still talks TLS 1.2, where
     * every key exchange is classical.
     */
    public static byte[] tls12(String serverName, List<Integer> groups, List<Integer> signatureSchemes, SecureRandom random) {
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (serverName != null) {
            extension(extensions, EXT_SERVER_NAME, serverName(serverName));
        }
        extension(extensions, EXT_SUPPORTED_GROUPS, list16(groups));
        extension(extensions, EXT_EC_POINT_FORMATS, new byte[] {1, 0});
        extension(extensions, EXT_SIGNATURE_ALGORITHMS, list16(signatureSchemes));
        extension(extensions, EXT_RENEGOTIATION_INFO, new byte[] {0});
        return record(hello(TLS12_SUITES, extensions.toByteArray(), random));
    }

    private static byte[] hello(List<Integer> suites, byte[] extensions, SecureRandom random) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, TLS_1_2);
        byte[] clientRandom = new byte[32];
        random.nextBytes(clientRandom);
        body.writeBytes(clientRandom);
        byte[] sessionId = new byte[32];
        random.nextBytes(sessionId);
        body.write(sessionId.length);
        body.writeBytes(sessionId);
        body.writeBytes(list16(suites));
        // compression_methods: null only.
        body.write(1);
        body.write(0);
        body.writeBytes(vector16(extensions));

        byte[] content = body.toByteArray();
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(HANDSHAKE_CLIENT_HELLO);
        u24(handshake, content.length);
        handshake.writeBytes(content);
        return handshake.toByteArray();
    }

    /** A handshake message in one record, as long as it fits; hybrid key shares make it large but never 16KB. */
    private static byte[] record(byte[] handshake) {
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(RECORD_HANDSHAKE);
        u16(record, TLS_1_0);
        u16(record, handshake.length);
        record.writeBytes(handshake);
        return record.toByteArray();
    }

    private static byte[] serverName(String host) {
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream entry = new ByteArrayOutputStream();
        entry.write(0); // host_name
        u16(entry, name.length);
        entry.writeBytes(name);
        return vector16(entry.toByteArray());
    }

    private static void extension(ByteArrayOutputStream out, int type, byte[] data) {
        u16(out, type);
        u16(out, data.length);
        out.writeBytes(data);
    }

    private static byte[] list16(List<Integer> values) {
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        for (int value : values) {
            u16(list, value);
        }
        return vector16(list.toByteArray());
    }

    private static byte[] vector16(byte[] content) {
        ByteArrayOutputStream vector = new ByteArrayOutputStream();
        u16(vector, content.length);
        vector.writeBytes(content);
        return vector.toByteArray();
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static void u24(ByteArrayOutputStream out, int value) {
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }
}
