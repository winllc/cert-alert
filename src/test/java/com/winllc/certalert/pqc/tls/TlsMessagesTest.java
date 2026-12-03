package com.winllc.certalert.pqc.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The ClientHello the test sends and the ServerHello and HelloRetryRequest it reads, byte by
 * byte against RFC 8446 and RFC 10024's layouts.
 */
class TlsMessagesTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * A HelloRetryRequest naming X25519MLKEM768, as a TLS 1.3 server sends it: record header,
     * server_hello with the special random, a 32-byte echoed session id, TLS_AES_128_GCM_SHA256,
     * supported_versions TLS 1.3 and key_share selected_group 0x11EC.
     */
    static final String HRR_X25519MLKEM768 = "1603030058"
            + "020000540303"
            + "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
            + "20" + "11".repeat(32)
            + "130100"
            + "000c" + "002b00020304" + "0033000211ec";

    /** A handshake_failure alert, as a server that does not do the offered group answers. */
    static final String ALERT_HANDSHAKE_FAILURE = "15030300020228";

    @Test
    void theHelloOffersTheGroupsInOrderWithRealSharesOfTheRightLength() {
        List<Integer> groups = List.of(KeyShares.X25519_MLKEM768, KeyShares.SECP256R1_MLKEM768,
                KeyShares.SECP384R1_MLKEM1024, KeyShares.MLKEM768, KeyShares.MLKEM1024, KeyShares.X25519);
        List<ClientHello.KeyShare> shares = new ArrayList<>();
        for (int group : groups) {
            shares.add(KeyShares.of(group, RANDOM));
        }
        byte[] hello = ClientHello.tls13("web01.example.gov", groups, shares, List.of(0x0905, 0x0804), RANDOM);

        ByteBuffer record = ByteBuffer.wrap(hello);
        assertThat(record.get()).isEqualTo((byte) 22);
        assertThat(record.getShort()).isEqualTo((short) 0x0301);
        assertThat(record.getShort() & 0xFFFF).isEqualTo(hello.length - 5);
        assertThat(record.get()).isEqualTo((byte) 1);

        Map<Integer, byte[]> extensions = extensions(hello);
        assertThat(u16s(extensions.get(10))).containsExactlyElementsOf(groups);
        assertThat(extensions.get(43)).containsExactly(2, 0x03, 0x04);
        assertThat(new String(extensions.get(0), java.nio.charset.StandardCharsets.US_ASCII)).endsWith("web01.example.gov");
        assertThat(u16s(extensions.get(13))).containsExactly(0x0905, 0x0804);

        // key_share: group, length, key - with RFC 10024's sizes.
        Map<Integer, Integer> lengths = new LinkedHashMap<>();
        ByteBuffer keyShare = ByteBuffer.wrap(extensions.get(51));
        int total = keyShare.getShort() & 0xFFFF;
        assertThat(total).isEqualTo(keyShare.remaining());
        while (keyShare.hasRemaining()) {
            int group = keyShare.getShort() & 0xFFFF;
            int length = keyShare.getShort() & 0xFFFF;
            byte[] key = new byte[length];
            keyShare.get(key);
            lengths.put(group, length);
            if (group == KeyShares.SECP256R1_MLKEM768 || group == KeyShares.SECP384R1_MLKEM1024) {
                // The EC point comes first, uncompressed.
                assertThat(key[0]).isEqualTo((byte) 0x04);
            }
        }
        assertThat(lengths).containsExactly(
                Map.entry(0x11EC, 1216), Map.entry(0x11EB, 1249), Map.entry(0x11ED, 1665),
                Map.entry(0x0201, 1184), Map.entry(0x0202, 1568), Map.entry(29, 32));
    }

    @Test
    void anAddressIsNotSentAsAServerName() {
        byte[] hello = ClientHello.tls13(null, List.of(29), List.of(KeyShares.of(29, RANDOM)), List.of(0x0804), RANDOM);
        assertThat(extensions(hello)).doesNotContainKey(0);
    }

    @Test
    void anEmptyKeyShareListIsAllowed() {
        byte[] hello = ClientHello.tls13(null, List.of(0x11EC), List.of(), List.of(0x0804), RANDOM);
        assertThat(extensions(hello).get(51)).containsExactly(0, 0);
    }

    @Test
    void theTls12HelloOffersNoNewerVersion() {
        byte[] hello = ClientHello.tls12("host", List.of(29, 23), List.of(0x0804), RANDOM);
        Map<Integer, byte[]> extensions = extensions(hello);
        assertThat(extensions).doesNotContainKeys(43, 51);
        assertThat(extensions).containsKeys(10, 11, 13, 0xFF01);
    }

    @Test
    void aHelloRetryRequestIsReadAsOneNamingItsGroup() throws Exception {
        ServerReply reply = ServerReply.read(new ByteArrayInputStream(HexFormat.of().parseHex(HRR_X25519MLKEM768)));
        assertThat(reply.kind()).isEqualTo(ServerReply.Kind.HELLO_RETRY_REQUEST);
        assertThat(reply.version()).isEqualTo(ClientHello.TLS_1_3);
        assertThat(reply.tls13()).isTrue();
        assertThat(reply.group()).isEqualTo(0x11EC);
        assertThat(reply.cipherSuite()).isEqualTo(0x1301);
    }

    @Test
    void aServerHelloCarriesTheGroupAndTheServersShare() throws Exception {
        byte[] share = new byte[1120];
        byte[] reply = serverHello(0x0304, 0x1302, 0x11EC, share);
        ServerReply read = ServerReply.read(new ByteArrayInputStream(reply));
        assertThat(read.kind()).isEqualTo(ServerReply.Kind.SERVER_HELLO);
        assertThat(read.group()).isEqualTo(0x11EC);
        assertThat(read.cipherSuite()).isEqualTo(0x1302);
    }

    @Test
    void aServerHelloSplitAcrossRecordsIsReassembled() throws Exception {
        byte[] whole = serverHello(0x0304, 0x1301, 0x11ED, new byte[97 + 1568]);
        byte[] handshake = java.util.Arrays.copyOfRange(whole, 5, whole.length);
        ByteArrayOutputStream split = new ByteArrayOutputStream();
        int half = handshake.length / 2;
        record(split, 22, java.util.Arrays.copyOfRange(handshake, 0, half));
        record(split, 22, java.util.Arrays.copyOfRange(handshake, half, handshake.length));
        ServerReply read = ServerReply.read(new ByteArrayInputStream(split.toByteArray()));
        assertThat(read.kind()).isEqualTo(ServerReply.Kind.SERVER_HELLO);
        assertThat(read.group()).isEqualTo(0x11ED);
    }

    @Test
    void aTls12ServerHelloHasNoSupportedVersions() throws Exception {
        ServerReply read = ServerReply.read(new ByteArrayInputStream(serverHello(0x0303, 0xC02F, null, null)));
        assertThat(read.kind()).isEqualTo(ServerReply.Kind.SERVER_HELLO);
        assertThat(read.version()).isEqualTo(0x0303);
        assertThat(read.tls13()).isFalse();
        assertThat(read.group()).isNull();
    }

    @Test
    void anAlertIsARefusal() throws Exception {
        ServerReply read = ServerReply.read(new ByteArrayInputStream(HexFormat.of().parseHex(ALERT_HANDSHAKE_FAILURE)));
        assertThat(read.kind()).isEqualTo(ServerReply.Kind.ALERT);
        assertThat(read.alertName()).isEqualTo("handshake_failure (40)");
        assertThat(read.accepted()).isFalse();
    }

    @Test
    void somethingThatIsNotTlsIsSaidToBeSo() throws Exception {
        ServerReply read = ServerReply.read(new ByteArrayInputStream("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes()));
        assertThat(read.kind()).isEqualTo(ServerReply.Kind.NOT_TLS);
        assertThat(ServerReply.read(new ByteArrayInputStream(new byte[0])).kind()).isEqualTo(ServerReply.Kind.CLOSED);
    }

    @Test
    void aTruncatedServerHelloIsMalformedNotACrash() throws Exception {
        byte[] body = HexFormat.of().parseHex("0303" + "00".repeat(10));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(2);
        handshake.write(0);
        handshake.write(0);
        handshake.write(body.length);
        handshake.writeBytes(body);
        record(out, 22, handshake.toByteArray());
        assertThat(ServerReply.read(new ByteArrayInputStream(out.toByteArray())).kind()).isEqualTo(ServerReply.Kind.NOT_TLS);
    }

    // -------------------------------------------------------------------------------------

    /** A ServerHello as RFC 8446 lays it out, with key_share and supported_versions for TLS 1.3. */
    static byte[] serverHello(int version, int suite, Integer group, byte[] share) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        body.writeBytes(random);
        body.write(32);
        body.writeBytes(new byte[32]);
        u16(body, suite);
        body.write(0);
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (version == 0x0304) {
            u16(extensions, 43);
            u16(extensions, 2);
            u16(extensions, 0x0304);
        }
        if (group != null) {
            u16(extensions, 51);
            u16(extensions, 4 + share.length);
            u16(extensions, group);
            u16(extensions, share.length);
            extensions.writeBytes(share);
        }
        if (extensions.size() > 0) {
            u16(body, extensions.size());
            body.writeBytes(extensions.toByteArray());
        }
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(2);
        handshake.write((body.size() >>> 16) & 0xFF);
        handshake.write((body.size() >>> 8) & 0xFF);
        handshake.write(body.size() & 0xFF);
        handshake.writeBytes(body.toByteArray());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        record(out, 22, handshake.toByteArray());
        return out.toByteArray();
    }

    static void record(ByteArrayOutputStream out, int type, byte[] content) {
        out.write(type);
        u16(out, 0x0303);
        u16(out, content.length);
        out.writeBytes(content);
    }

    private static void u16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    /** The ClientHello's extensions, by type. */
    static Map<Integer, byte[]> extensions(byte[] hello) {
        ByteBuffer in = ByteBuffer.wrap(hello);
        in.position(5 + 4);
        in.getShort();
        in.position(in.position() + 32);
        skip(in, in.get() & 0xFF);
        skip(in, in.getShort() & 0xFFFF);
        skip(in, in.get() & 0xFF);
        int length = in.getShort() & 0xFFFF;
        int end = in.position() + length;
        Map<Integer, byte[]> extensions = new LinkedHashMap<>();
        while (in.position() < end) {
            int type = in.getShort() & 0xFFFF;
            byte[] data = new byte[in.getShort() & 0xFFFF];
            in.get(data);
            extensions.put(type, data);
        }
        return extensions;
    }

    private static void skip(ByteBuffer in, int length) {
        in.position(in.position() + length);
    }

    /** A 16-bit length-prefixed list of 16-bit values. */
    static List<Integer> u16s(byte[] vector) {
        ByteBuffer in = ByteBuffer.wrap(vector);
        int length = in.getShort() & 0xFFFF;
        List<Integer> values = new ArrayList<>();
        for (int i = 0; i < length / 2; i++) {
            values.add(in.getShort() & 0xFFFF);
        }
        return values;
    }
}
