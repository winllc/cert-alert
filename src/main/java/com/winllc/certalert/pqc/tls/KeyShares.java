package com.winllc.certalert.pqc.tls;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

/**
 * Real key shares for the groups the test offers, so a server that does the group answers with
 * its ServerHello rather than refusing a share that is not a key. The private halves are thrown
 * away at once: the handshake is never finished, so nothing is ever derived from them.
 *
 * <p>The hybrid shares are concatenated as RFC 10024 section 3 lays them out, which is not the
 * same way round for every group: X25519MLKEM768 puts the ML-KEM-768 encapsulation key first
 * and the X25519 share after it (1216 bytes); SecP256r1MLKEM768 puts the uncompressed P-256
 * point first (65 + 1184 = 1249 bytes), and SecP384r1MLKEM1024 the P-384 point (97 + 1568 =
 * 1665 bytes). MLKEM768 and MLKEM1024 are the encapsulation key alone (draft-ietf-tls-mlkem).
 */
public final class KeyShares {

    public static final int X25519 = 29;
    public static final int SECP256R1 = 23;
    public static final int SECP384R1 = 24;
    public static final int SECP521R1 = 25;
    public static final int MLKEM512 = 512;
    public static final int MLKEM768 = 513;
    public static final int MLKEM1024 = 514;
    public static final int SECP256R1_MLKEM768 = 4587;
    public static final int X25519_MLKEM768 = 4588;
    public static final int SECP384R1_MLKEM1024 = 4589;

    private KeyShares() {}

    /** Whether a share can be made for this group. */
    public static boolean supports(int group) {
        return switch (group) {
            case X25519, SECP256R1, SECP384R1, SECP521R1, MLKEM512, MLKEM768, MLKEM1024,
                    SECP256R1_MLKEM768, X25519_MLKEM768, SECP384R1_MLKEM1024 -> true;
            default -> false;
        };
    }

    /** A fresh public share for the group. */
    public static ClientHello.KeyShare of(int group, SecureRandom random) {
        byte[] key = switch (group) {
            case X25519 -> x25519(random);
            case SECP256R1 -> ec("secp256r1", random);
            case SECP384R1 -> ec("secp384r1", random);
            case SECP521R1 -> ec("secp521r1", random);
            case MLKEM512 -> mlkem(MLKEMParameters.ml_kem_512, random);
            case MLKEM768 -> mlkem(MLKEMParameters.ml_kem_768, random);
            case MLKEM1024 -> mlkem(MLKEMParameters.ml_kem_1024, random);
            case X25519_MLKEM768 -> concat(mlkem(MLKEMParameters.ml_kem_768, random), x25519(random));
            case SECP256R1_MLKEM768 -> concat(ec("secp256r1", random), mlkem(MLKEMParameters.ml_kem_768, random));
            case SECP384R1_MLKEM1024 -> concat(ec("secp384r1", random), mlkem(MLKEMParameters.ml_kem_1024, random));
            default -> throw new IllegalArgumentException("No key share can be made for group " + group);
        };
        return new ClientHello.KeyShare(group, key);
    }

    private static byte[] x25519(SecureRandom random) {
        X25519KeyPairGenerator generator = new X25519KeyPairGenerator();
        generator.init(new X25519KeyGenerationParameters(random));
        return ((X25519PublicKeyParameters) generator.generateKeyPair().getPublic()).getEncoded();
    }

    /** The uncompressed point, 0x04 || X || Y, as TLS 1.3 sends an ECDHE share. */
    private static byte[] ec(String curve, SecureRandom random) {
        X9ECParameters parameters = CustomNamedCurves.getByName(curve);
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(
                new ECDomainParameters(parameters.getCurve(), parameters.getG(), parameters.getN(), parameters.getH()),
                random));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        return ((ECPublicKeyParameters) pair.getPublic()).getQ().getEncoded(false);
    }

    private static byte[] mlkem(MLKEMParameters parameters, SecureRandom random) {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, parameters));
        return ((MLKEMPublicKeyParameters) generator.generateKeyPair().getPublic()).getEncoded();
    }

    private static byte[] concat(byte[] first, byte[] second) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(first.length + second.length);
        out.writeBytes(first);
        out.writeBytes(second);
        return out.toByteArray();
    }
}
