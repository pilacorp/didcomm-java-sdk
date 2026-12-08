package com.pila.credential.common.signer;

import com.pila.credential.common.crypto.Crypto;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * DefaultSignerProvider signs using an in-memory secp256k1 private key.
 *
 * <p>
 * Output is r(32) || s(32) || v(1) with a low s and an RFC 6979 nonce, byte for byte what go-ethereum's
 * signer (Go {@code NewDefaultProvider}) returns. Callers that need a JWS signature drop the last byte.
 *
 * <p>
 * This is suitable for local/private-key usage (including production if your threat model allows it).
 * For stronger key management, implement {@link SignerProvider} using Vault/HSM/remote signing services.
 */
public final class DefaultSignerProvider implements SignerProvider {
    private static final org.bouncycastle.asn1.x9.X9ECParameters CURVE = CustomNamedCurves.getByName("secp256k1");
    private static final ECDomainParameters DOMAIN =
            new ECDomainParameters(CURVE.getCurve(), CURVE.getG(), CURVE.getN(), CURVE.getH());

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
        this.d = new BigInteger(1, Hex.decode(hex));
        if (!hex.matches("[0-9a-fA-F]{64}") || d.signum() == 0 || d.compareTo(CURVE.getN()) >= 0) {
            throw new IllegalArgumentException("private key must be 32 bytes with 1 <= d < n");
        }
    }

    @Override
    public byte[] sign(byte[] digest32) throws Exception {
        if (digest32 == null) {
            throw new IllegalArgumentException("digest must not be null");
        }
        if (digest32.length != 32) {
            throw new IllegalArgumentException("digest must be 32 bytes");
        }
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        signer.init(true, new ECPrivateKeyParameters(d, DOMAIN));
        BigInteger[] rs = signer.generateSignature(digest32);
        BigInteger s = LowS.normalize(CURVE.getN(), rs[1]);

        byte[] out = new byte[65];
        System.arraycopy(BigIntegers.asUnsignedByteArray(32, rs[0]), 0, out, 0, 32);
        System.arraycopy(BigIntegers.asUnsignedByteArray(32, s), 0, out, 32, 32);
        byte[] pub = CURVE.getG().multiply(d).normalize().getEncoded(true);
        for (int v = 0; v < 4; v++) {
            out[64] = (byte) v;
            if (Arrays.equals(Crypto.recoverCompressed(digest32, out), pub)) {
                return out;
            }
        }
        throw new IllegalStateException("no recovery id for the signature");
    }
}
