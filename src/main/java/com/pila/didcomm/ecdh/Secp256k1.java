package com.pila.didcomm.ecdh;

import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;

public final class Secp256k1 {
    private Secp256k1() {}

    private static final ECParameterSpec CURVE_SPEC = ECNamedCurveTable.getParameterSpec("secp256k1");

    /**
     * ECDH on secp256k1 (Go {@code didcomm.GetFromKeys}): the raw 32-byte X coordinate, no KDF.
     * Public key: compressed, uncompressed or hybrid hex, no "0x". Like Go, the private key is not length or
     * range checked: it is cut to its first 32 bytes (or left-padded) and reduced mod n. Unlike Go, a key that
     * reduces to zero is refused, because Go then returns an all-zero AES key.
     *
     * @throws IllegalArgumentException on bad hex, an invalid point or a zero private key
     */
    public static byte[] deriveSharedSecret(String senderPubHex, String receiverPrivHex) {
        byte[] pubBytes = hex(senderPubHex, "sender public key");
        byte[] privBytes = hex(receiverPrivHex, "receiver private key");

        // decodePoint also takes the one-byte point at infinity
        if (pubBytes.length != 33 && pubBytes.length != 65) {
            throw new IllegalArgumentException("failed to parse sender public key: invalid length " + pubBytes.length);
        }
        ECPoint q;
        try {
            q = CURVE_SPEC.getCurve().decodePoint(pubBytes);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("failed to parse sender public key: " + e.getMessage(), e);
        }

        BigInteger d = new BigInteger(1, Arrays.copyOf(privBytes, Math.min(privBytes.length, 32)))
                .mod(CURVE_SPEC.getN());
        if (d.signum() == 0) {
            throw new IllegalArgumentException("invalid receiver private key: zero");
        }
        return q.multiply(d).normalize().getAffineXCoord().getEncoded();
    }

    private static byte[] hex(String s, String what) {
        try {
            return HexFormat.of().parseHex(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("failed to decode " + what + ": " + e.getMessage(), e);
        }
    }
}
