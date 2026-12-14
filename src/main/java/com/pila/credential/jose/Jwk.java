package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.math.BigInteger;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** EC public keys as JWK, on P-256 and secp256k1 only (Go {@code jose/jwk}). */
public final class Jwk {
    private Jwk() {
    }

    public static PublicKey toPublicKey(Map<String, ?> m) throws JoseException {
        if (m == null) {
            throw bad("nil JWK");
        }
        if (m.containsKey("d")) {
            throw bad("JWK carries a private key (d)");
        }
        if (!(m.get("kty") instanceof String kty)) {
            throw bad("kty is missing or not a string");
        }
        if (!kty.equals("EC")) {
            throw unsupported("kty " + Jose.quote(kty));
        }
        if (!(m.get("crv") instanceof String crv)) {
            throw bad("crv is missing or not a string");
        }
        EcKeys.Curve curve = null;
        for (EcKeys.Curve c : EcKeys.Curve.values()) {
            if (c.crv.equals(crv)) {
                curve = c;
            }
        }
        if (curve == null) {
            throw unsupported("crv " + Jose.quote(crv));
        }
        if (curve == EcKeys.Curve.SECP256K1) { // RFC 8812 §3.2; a P-256 key's members are not read
            if (m.containsKey("alg") && !Jws.ES256K.equals(m.get("alg"))) {
                throw bad("alg of a secp256k1 key must be ES256K");
            }
            if (m.containsKey("use") && !"sig".equals(m.get("use"))) {
                throw bad("use of a secp256k1 key must be sig");
            }
            if (m.containsKey("key_ops") && !(m.get("key_ops") instanceof List<?> ops && ops.contains("verify"))) {
                throw bad("key_ops of a secp256k1 key must be an array including verify");
            }
        }
        return EcKeys.publicKey(EcKeys.point(curve, coordinate(m, "x"), coordinate(m, "y"), Code.BAD_JWK));
    }

    /** kty, crv, x and y only, coordinates left-padded to 32 bytes. */
    public static Map<String, Object> fromPublicKey(PublicKey key) throws JoseException {
        EcKeys.Point p = EcKeys.point(key, Code.BAD_JWK);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kty", "EC");
        m.put("crv", p.curve().crv);
        m.put("x", Jose.encodeSegment(p.x()));
        m.put("y", Jose.encodeSegment(p.y()));
        return m;
    }

    /** The JWS alg of a supported public key: ES256 or ES256K. */
    public static String alg(PublicKey key) throws JoseException {
        return EcKeys.point(key, Code.BAD_KEY).curve().alg;
    }

    private static BigInteger coordinate(Map<String, ?> m, String name) throws JoseException {
        if (!(m.get(name) instanceof String s)) {
            throw bad(name + " must be a string");
        }
        byte[] b;
        try {
            b = Jose.decodeSegment(s);
        } catch (JoseException e) {
            throw bad(name + ": " + e.getMessage());
        }
        if (b.length != 32) {
            throw bad(name + " must be 32 bytes, got " + b.length);
        }
        return new BigInteger(1, b);
    }

    private static JoseException bad(String m) {
        return new JoseException(Code.BAD_JWK, "jwk: bad key: " + m);
    }

    private static JoseException unsupported(String m) {
        return new JoseException(Code.UNSUPPORTED_KEY,
                "jose: unsupported key: " + m + "; the SDK supports kty EC on P-256 and secp256k1");
    }
}
