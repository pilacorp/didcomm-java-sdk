package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.function.Executable;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.interfaces.ECPublicKey;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class JoseTestSupport {
    static final BouncyCastleProvider BC = new BouncyCastleProvider();

    static KeyPair generate(String curve) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", BC);
            g.initialize(new ECGenParameterSpec(curve));
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static KeyPair p256() {
        return generate("secp256r1");
    }

    static KeyPair k1() {
        return generate("secp256k1");
    }

    /** The secp256k1 key of the Go vectors: d = bytes 1..32. */
    static java.security.PrivateKey goK1() {
        try {
            byte[] d = new byte[32];
            for (int i = 0; i < 32; i++) {
                d[i] = (byte) (i + 1);
            }
            return KeyFactory.getInstance("EC", BC).generatePrivate(new org.bouncycastle.jce.spec.ECPrivateKeySpec(
                    new BigInteger(1, d), org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256k1")));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static java.security.PublicKey publicOf(java.security.PrivateKey k) {
        try {
            var spec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256k1");
            return KeyFactory.getInstance("EC", BC).generatePublic(new org.bouncycastle.jce.spec.ECPublicKeySpec(
                    spec.getG().multiply(((java.security.interfaces.ECPrivateKey) k).getS()).normalize(), spec));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A P-256 key whose point is not on the curve; providers refuse to build one, so it is written by hand. */
    static ECPublicKey offCurve() {
        try {
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC", BC);
            p.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = p.getParameterSpec(ECParameterSpec.class);
            return new ECPublicKey() {
                public ECPoint getW() {
                    return new ECPoint(BigInteger.ONE, BigInteger.ONE);
                }

                public ECParameterSpec getParams() {
                    return spec;
                }

                public String getAlgorithm() {
                    return "EC";
                }

                public String getFormat() {
                    return null;
                }

                public byte[] getEncoded() {
                    return null;
                }
            };
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String seg(String s) {
        return Jose.encodeSegment(utf8(s));
    }

    static JoseException fails(Code code, Executable e) {
        JoseException x = assertThrows(JoseException.class, e);
        assertTrue(x.is(code), () -> "want " + code + ": " + x.getMessage());
        return x;
    }

    static void failsOnly(Code code, Code not, Executable e) {
        assertFalse(fails(code, e).is(not), () -> "must not also be " + not);
    }
}
