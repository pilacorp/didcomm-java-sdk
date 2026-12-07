package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.util.Arrays;

/** The two curves jose accepts, and ECDSA over them with r||s (Go {@code jose/internal/ec}). */
final class EcKeys {
    enum Curve {
        P256("secp256r1", "P-256", Jws.ES256),
        SECP256K1("secp256k1", "secp256k1", Jws.ES256K);

        final String crv;
        final String alg;
        final ECDomainParameters domain;
        private final String sec;

        Curve(String sec, String crv, String alg) {
            X9ECParameters p = SECNamedCurves.getByName(sec);
            this.domain = new ECDomainParameters(p.getCurve(), p.getG(), p.getN(), p.getH());
            this.sec = sec;
            this.crv = crv;
            this.alg = alg;
        }
    }

    /** A validated public key: its curve and its point. */
    record Point(Curve curve, ECPoint q) {
        byte[] x() {
            return BigIntegers.asUnsignedByteArray(32, q.getAffineXCoord().toBigInteger());
        }

        byte[] y() {
            return BigIntegers.asUnsignedByteArray(32, q.getAffineYCoord().toBigInteger());
        }
    }

    private static final BouncyCastleProvider BC = new BouncyCastleProvider();

    private EcKeys() {
    }

    /** Recognised by parameters, not identity, so any provider's key works. */
    private static Curve curveOf(ECParameterSpec spec) throws JoseException {
        if (spec != null && spec.getCurve().getField() instanceof ECFieldFp f) {
            for (Curve c : Curve.values()) {
                if (c.domain.getN().equals(spec.getOrder())
                        && c.domain.getCurve().getField().getCharacteristic().equals(f.getP())) {
                    return c;
                }
            }
        }
        throw new JoseException(Code.UNSUPPORTED_KEY,
                "jose: unsupported key: the SDK supports ECDSA keys on P-256 and secp256k1");
    }

    /**
     * @param badKey the code of a broken key of a supported kind; an unsupported type or curve is always
     *               UNSUPPORTED_KEY, so one error never matches both.
     */
    static Point point(PublicKey key, Code badKey) throws JoseException {
        if (key == null) {
            throw new JoseException(badKey, "bad key: nil key");
        }
        if (!(key instanceof ECPublicKey pub)) {
            throw new JoseException(Code.UNSUPPORTED_KEY, "jose: unsupported key: " + key.getAlgorithm()
                    + "; the SDK supports ECDSA keys on P-256 and secp256k1");
        }
        if (pub.getParams() == null || pub.getW() == null || pub.getW().getAffineX() == null) {
            throw new JoseException(badKey, "bad key: nil key");
        }
        return point(curveOf(pub.getParams()), pub.getW().getAffineX(), pub.getW().getAffineY(), badKey);
    }

    static Point point(Curve c, BigInteger x, BigInteger y, Code badKey) throws JoseException {
        BigInteger p = c.domain.getCurve().getField().getCharacteristic();
        if (x.signum() < 0 || y.signum() < 0 || x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            throw new JoseException(badKey, "bad key: coordinate out of range");
        }
        ECPoint q = c.domain.getCurve().createPoint(x, y);
        if (!q.isValid()) {
            throw new JoseException(badKey, "bad key: point is not on " + c.crv);
        }
        return new Point(c, q);
    }

    static PublicKey publicKey(Point p) {
        try {
            ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(p.curve().sec);
            ECPoint q = spec.getCurve().createPoint(p.q().getAffineXCoord().toBigInteger(),
                    p.q().getAffineYCoord().toBigInteger());
            return KeyFactory.getInstance("EC", BC).generatePublic(new ECPublicKeySpec(q, spec));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    record Private(Curve curve, BigInteger d) {
        /** r||s, 32 bytes each. secp256k1: RFC 6979 and low-S; P-256: random nonce. */
        byte[] sign(byte[] digest) {
            boolean k1 = curve == Curve.SECP256K1;
            ECDSASigner signer = k1 ? new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest())) : new ECDSASigner();
            signer.init(true, new ECPrivateKeyParameters(d, curve.domain));
            BigInteger[] rs = signer.generateSignature(digest);
            if (k1 && rs[1].compareTo(curve.domain.getN().shiftRight(1)) > 0) {
                rs[1] = curve.domain.getN().subtract(rs[1]);
            }
            byte[] out = new byte[64];
            System.arraycopy(BigIntegers.asUnsignedByteArray(32, rs[0]), 0, out, 0, 32);
            System.arraycopy(BigIntegers.asUnsignedByteArray(32, rs[1]), 0, out, 32, 32);
            return out;
        }
    }

    /** @param pub the claimed public half, or null when only the private key is held; one that is not d·G is refused. */
    static Private privateKey(PrivateKey key, PublicKey pub) throws JoseException {
        if (key == null) {
            throw new JoseException(Code.BAD_KEY, "jws: bad key: nil key");
        }
        if (!(key instanceof ECPrivateKey priv)) {
            throw new JoseException(Code.UNSUPPORTED_KEY, "jose: unsupported key: " + key.getAlgorithm());
        }
        Curve c = curveOf(priv.getParams());
        BigInteger d = priv.getS();
        if (d == null || d.signum() <= 0 || d.compareTo(c.domain.getN()) >= 0) {
            throw new JoseException(Code.BAD_KEY, "jws: bad key: d outside [1, n-1]");
        }
        if (pub != null) {
            Point given = point(pub, Code.BAD_KEY);
            if (given.curve() != c || !given.q().equals(c.domain.getG().multiply(d).normalize())) {
                throw new JoseException(Code.BAD_KEY, "jws: bad key: public key does not match d");
            }
        }
        return new Private(c, d);
    }

    /** Low-S and high-S both verify; r and s outside [1, n-1] never do (no reduction mod n). */
    static boolean verify(Point p, byte[] digest, byte[] sig) {
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
        BigInteger n = p.curve().domain.getN();
        if (r.signum() == 0 || s.signum() == 0 || r.compareTo(n) >= 0 || s.compareTo(n) >= 0) {
            return false;
        }
        ECDSASigner verifier = new ECDSASigner();
        verifier.init(false, new ECPublicKeyParameters(p.q(), p.curve().domain));
        return verifier.verifySignature(digest, r, s);
    }
}
