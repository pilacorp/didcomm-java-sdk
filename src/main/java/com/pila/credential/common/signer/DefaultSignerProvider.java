package com.pila.credential.common.signer;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.util.encoders.Hex;

import java.math.BigInteger;
import java.security.Security;
import java.util.Arrays;

/**
 * DefaultSignerProvider signs using an in-memory secp256k1 private key.
 *
 * <p>
 * This is suitable for local/private-key usage (including production if your threat model allows it).
 * For stronger key management, implement {@link SignerProvider} using Vault/HSM/remote signing services.
 */
public final class DefaultSignerProvider implements SignerProvider {
    private static final ECParameterSpec CURVE_SPEC = ECNamedCurveTable.getParameterSpec("secp256k1");
    private static final BigInteger CURVE_N = CURVE_SPEC.getN();
    private static final BigInteger CURVE_N_HALF = CURVE_N.shiftRight(1);

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final BigInteger d;

    /**
     * Creates a DefaultSignerProvider from a hex-encoded private key.
     *
     * <p>
     * The {@code privKeyHex} parameter can include or omit the {@code 0x} prefix.
     */
    public DefaultSignerProvider(String privKeyHex) throws Exception {
        if (privKeyHex == null || privKeyHex.isBlank()) {
            throw new IllegalArgumentException("privKeyHex is required");
        }
        String hex = privKeyHex.startsWith("0x") ? privKeyHex.substring(2) : privKeyHex;
        BigInteger d = new BigInteger(1, Hex.decode(hex));
        if (hex.length() != 64 || d.signum() == 0 || d.compareTo(CURVE_SPEC.getN()) >= 0) {
            throw new IllegalArgumentException("private key must be 32 bytes with 1 <= d < n");
        }
        this.d = d;
    }

    @Override
    public byte[] sign(byte[] digest32) throws Exception {
        if (digest32 == null) {
            throw new IllegalArgumentException("digest must not be null");
        }
        if (digest32.length != 32) {
            throw new IllegalArgumentException("digest must be 32 bytes");
        }

        // Input is already a 32-byte digest: raw ECDSA without hashing again, with the RFC 6979 nonce Go's
        // libsecp256k1 uses, so the same key and input give the same signature bytes in both SDKs.
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        signer.init(true, new ECPrivateKeyParameters(d, new ECDomainParameters(
                CURVE_SPEC.getCurve(), CURVE_SPEC.getG(), CURVE_N, CURVE_SPEC.getH())));
        BigInteger[] sig = signer.generateSignature(digest32);
        BigInteger r = sig[0];
        BigInteger s = sig[1];

        // Enforce low-S to reduce ECDSA signature malleability.
        if (s.compareTo(CURVE_N_HALF) > 0) {
            s = CURVE_N.subtract(s);
        }

        byte[] rs = new byte[64];
        System.arraycopy(toFixed32(r.toByteArray()), 0, rs, 0, 32);
        System.arraycopy(toFixed32(s.toByteArray()), 0, rs, 32, 32);
        return rs;
    }

    private static byte[] toFixed32(byte[] v) {
        if (v.length == 32) {
            return v;
        }

        // BigInteger may produce leading zero for sign bit.
        if (v.length == 33 && v[0] == 0) {
            return Arrays.copyOfRange(v, 1, 33);
        }

        if (v.length > 32) {
            return Arrays.copyOfRange(v, v.length - 32, v.length);
        }

        byte[] out = new byte[32];
        System.arraycopy(v, 0, out, 32 - v.length, v.length);
        return out;
    }
}
