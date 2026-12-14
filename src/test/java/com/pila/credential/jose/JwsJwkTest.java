package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.pila.credential.jose.JoseTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** Cases JO-028..077 and JO-094..105 (JO-A06..A14, JO-A18). */
class JwsJwkTest {
    private static final byte[] PAYLOAD = utf8("{\"a\": 1}");

    private static PublicKey ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
    }

    @Test // JO-028, JO-029, JO-030, JO-046, JO-049, JO-052, JO-062
    void roundTrip() throws Exception {
        for (KeyPair kp : List.of(p256(), k1())) {
            JwsSigner s = JwsSigner.of(kp);
            assertEquals(kp.getPublic().getEncoded().length > 0 ? Jwk.alg(kp.getPublic()) : null, s.alg());
            Map<String, Object> header = new LinkedHashMap<>(Map.of("typ", "t", "kid", "k"));
            String tok = Jws.sign(s, kp.getPublic(), header, PAYLOAD);
            assertFalse(header.containsKey("alg"));
            assertEquals(64, Jose.decodeSegment(tok.split("\\.")[2]).length);
            Jws.Verified v = Jws.verify(tok, kp.getPublic(), List.of());
            assertEquals(s.alg(), v.header().alg());
            assertEquals("k", v.header().kid());
            assertEquals("t", v.header().typ());
            assertArrayEquals(PAYLOAD, v.payload());
            Jws.verify(tok, kp.getPublic(), null);
            String empty = Jws.sign(s, kp.getPublic(), null, null);
            assertEquals("", empty.split("\\.", -1)[1]);
            assertEquals(0, Jws.verify(empty, kp.getPublic(), null).payload().length);
        }
        assertEquals("ES256", JwsSigner.of(p256().getPrivate()).alg());
        assertEquals("ES256K", JwsSigner.of(k1().getPrivate()).alg());
    }

    @Test // JO-028, JO-037, JO-052: byte-identical to Go (RFC 6979, low-S) with the same key and input
    void secp256k1TokenMatchesGo() throws Exception {
        PrivateKey d = goK1();
        String tok = Jws.sign(JwsSigner.of(d), publicOf(d), Map.of("typ", "dc+sd-jwt", "kid", "k<1>"), utf8("{\"a\":1}"));
        assertEquals("eyJhbGciOiJFUzI1NksiLCJraWQiOiJrPDE-IiwidHlwIjoiZGMrc2Qtand0In0.eyJhIjoxfQ."
                + "9OujFrlVhBPZ8DxkpAYBj9h4FPXCxEol9Cju56_Pi3Z9uARgWVb_Tqiwig7thoEnVp5hD2zB336ONF_-VfoBVg", tok);
    }

    @Test // JO-031, JO-032
    void headerAlg() throws Exception {
        KeyPair kp = p256();
        JwsSigner s = JwsSigner.of(kp);
        for (Object alg : Arrays.asList("ES256K", "RS256", "none", "", 1, null)) {
            Map<String, Object> h = new LinkedHashMap<>();
            h.put("alg", alg);
            fails(Code.INVALID_ARGUMENT, () -> Jws.sign(s, kp.getPublic(), h, PAYLOAD));
        }
        Jws.sign(s, kp.getPublic(), Map.of("alg", "ES256"), PAYLOAD);
    }

    private static JwsSigner counting(String alg, AtomicInteger calls) {
        return new JwsSigner() {
            public String alg() {
                return alg;
            }

            public byte[] sign(byte[] in) {
                calls.incrementAndGet();
                return new byte[64];
            }
        };
    }

    @Test // JO-033..036, JO-038..040
    void rejectsBeforeSigning() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        JwsSigner s = counting("ES256", calls);
        PublicKey pub = p256().getPublic();
        fails(Code.BAD_KEY, () -> Jws.sign(s, null, null, PAYLOAD));
        fails(Code.BAD_KEY, () -> Jws.sign(s, offCurve(), null, PAYLOAD));
        for (PublicKey k : List.of(generate("secp384r1").getPublic(), ed25519())) {
            failsOnly(Code.UNSUPPORTED_KEY, Code.BAD_KEY, () -> Jws.sign(s, k, null, PAYLOAD));
        }
        fails(Code.UNSUPPORTED_ALG, () -> Jws.sign(counting("RS256", calls), pub, null, PAYLOAD));
        fails(Code.ALG_KEY_MISMATCH, () -> Jws.sign(counting("ES256K", calls), pub, null, PAYLOAD));
        for (Map<String, Object> h : List.<Map<String, Object>>of(Map.of("crit", List.of("x")), Map.of("b64", true),
                Map.of("b64", false))) {
            fails(Code.UNSUPPORTED_HEADER, () -> Jws.sign(s, pub, h, PAYLOAD));
        }
        Object deep = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            deep = List.of(deep);
        }
        Map<String, Object> tooDeep = Map.of("x", deep);
        failsOnly(Code.INVALID_ARGUMENT, Code.MALFORMED, () -> Jws.sign(s, pub, tooDeep, PAYLOAD));
        fails(Code.INVALID_ARGUMENT, () -> Jws.sign(s, pub, Map.of("x", "a".repeat(65536)), PAYLOAD));
        fails(Code.INVALID_ARGUMENT, () -> Jws.sign(null, pub, null, PAYLOAD));
        fails(Code.INVALID_ARGUMENT, () -> Jws.sign(s, pub, Map.of("x", new Object()), PAYLOAD));
        assertEquals(0, calls.get());
    }

    private static byte[] concat(BigInteger r, BigInteger s) {
        byte[] out = new byte[64];
        byte[] a = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, r);
        byte[] b = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, s);
        System.arraycopy(a, 0, out, 0, 32);
        System.arraycopy(b, 0, out, 32, 32);
        return out;
    }

    private static final BigInteger P256_N =
            new BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
    private static final BigInteger K1_N =
            new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);

    @Test // JO-041, JO-042
    void selfCheck() throws Exception {
        KeyPair kp = p256();
        JwsSigner other = JwsSigner.of(p256());
        JwsSigner real = JwsSigner.of(kp);
        List<JwsSigner.DigestFunction> bad = List.of(
                d -> new byte[0], d -> new byte[63], d -> new byte[65], d -> new byte[70], d -> null,
                d -> concat(BigInteger.ZERO, BigInteger.ONE), d -> concat(BigInteger.ONE, BigInteger.ZERO),
                d -> concat(P256_N, BigInteger.ONE), d -> concat(BigInteger.ONE, P256_N));
        for (JwsSigner.DigestFunction fn : bad) {
            JwsSigner s = JwsSigner.digest("ES256", fn);
            failsOnly(Code.SELF_CHECK, Code.BAD_SIGNATURE, () -> Jws.sign(s, kp.getPublic(), null, PAYLOAD));
        }
        failsOnly(Code.SELF_CHECK, Code.BAD_SIGNATURE, () -> Jws.sign(other, kp.getPublic(), null, PAYLOAD));
        JwsSigner ethereum = new JwsSigner() { // r||s||v is not truncated
            public String alg() {
                return "ES256";
            }

            public byte[] sign(byte[] in) throws Exception {
                return Arrays.copyOf(real.sign(in), 65);
            }
        };
        fails(Code.SELF_CHECK, () -> Jws.sign(ethereum, kp.getPublic(), null, PAYLOAD));
    }

    @Test // JO-043: a high-S answer is kept byte for byte and verifies (both curves)
    void highS() throws Exception {
        for (KeyPair kp : List.of(p256(), k1())) {
            BigInteger n = Jwk.alg(kp.getPublic()).equals("ES256") ? P256_N : K1_N;
            JwsSigner real = JwsSigner.of(kp);
            byte[][] used = new byte[1][];
            JwsSigner high = new JwsSigner() {
                public String alg() {
                    return real.alg();
                }

                public byte[] sign(byte[] in) throws Exception {
                    byte[] sig = real.sign(in);
                    BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, 32));
                    BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
                    used[0] = concat(r, s.compareTo(n.shiftRight(1)) > 0 ? s : n.subtract(s));
                    return used[0];
                }
            };
            String tok = Jws.sign(high, kp.getPublic(), null, PAYLOAD);
            assertArrayEquals(used[0], Jose.decodeSegment(tok.split("\\.")[2]));
            Jws.verify(tok, kp.getPublic(), null);
        }
    }

    @Test // JO-044, JO-045, JO-047, JO-048, JO-A12
    void signerFailureAndDigestSigner() throws Exception {
        KeyPair kp = p256();
        Exception boom = new InterruptedException("cancelled");
        JwsSigner failing = JwsSigner.digest("ES256", d -> {
            throw boom;
        });
        JoseException x = fails(Code.SIGNER_FAILED, () -> Jws.sign(failing, kp.getPublic(), null, PAYLOAD));
        assertSame(boom, x.getCause());
        assertTrue(Thread.interrupted());

        byte[][] seen = new byte[1][];
        JwsSigner real = JwsSigner.of(kp);
        JwsSigner capture = JwsSigner.digest("ES256", digest -> {
            seen[0] = digest;
            return new byte[64];
        });
        capture.sign(utf8("a.b"));
        assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(utf8("a.b")), seen[0]);
        // the repo's SignerProvider plugs in as a digest signer
        var provider = new com.pila.credential.common.signer.P256SignerProvider(kp.getPrivate());
        Jws.sign(JwsSigner.digest("ES256", provider::sign), kp.getPublic(), null, PAYLOAD);
        fails(Code.UNSUPPORTED_ALG, () -> JwsSigner.digest("RS256", d -> d));
        fails(Code.INVALID_ARGUMENT, () -> JwsSigner.digest("ES256", null));
        assertNotNull(real);
    }

    @Test // JO-050, JO-051
    void privateKeySignerChecks() throws Exception {
        PrivateKey ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate();
        fails(Code.UNSUPPORTED_KEY, () -> JwsSigner.of(ed));
        fails(Code.UNSUPPORTED_KEY, () -> JwsSigner.of(generate("secp384r1")));
        fails(Code.BAD_KEY, () -> JwsSigner.of(new KeyPair(p256().getPublic(), p256().getPrivate())));
        fails(Code.BAD_KEY, () -> JwsSigner.of((PrivateKey) null));
        java.security.interfaces.ECPrivateKey real = (java.security.interfaces.ECPrivateKey) p256().getPrivate();
        PrivateKey zero = new java.security.interfaces.ECPrivateKey() {
            public BigInteger getS() {
                return BigInteger.ZERO;
            }

            public java.security.spec.ECParameterSpec getParams() {
                return real.getParams();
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
        fails(Code.BAD_KEY, () -> JwsSigner.of(zero));
    }

    private static String tok(String header, byte[] sig) {
        return seg(header) + "." + seg("{}") + "." + Jose.encodeSegment(sig);
    }

    @Test // JO-053..058, JO-074
    void malformed() throws Exception {
        PublicKey pub = p256().getPublic();
        String h = seg("{\"alg\":\"ES256\"}");
        for (String bad : List.of(h + ".e30", h + ".e30.AA.AA", ".e30.AA", h + ".e30.AA\n", "!.e30.AA",
                seg("[1]") + ".e30.AA", seg("{\"alg\":\"ES256\"}{}") + ".e30.AA",
                seg("{\"alg\":\"ES256\",\"alg\":\"ES256\"}") + ".e30.AA", seg("{\"alg\":1}") + ".e30.AA",
                seg("{}") + ".e30.AA", "A".repeat(87383) + ".e30.AA", ".".repeat(1 << 20))) {
            fails(Code.MALFORMED, () -> Jws.verify(bad, pub, null));
            fails(Code.MALFORMED, () -> Jws.unverifiedHeader(bad));
            fails(Code.MALFORMED, () -> Jws.unverifiedPayload(bad));
        }
        for (String ext : List.of("\"crit\":[]", "\"b64\":false", "\"b64\":true")) {
            String bad = tok("{\"alg\":\"ES256\"," + ext + "}", new byte[64]);
            fails(Code.UNSUPPORTED_HEADER, () -> Jws.verify(bad, pub, null));
            fails(Code.UNSUPPORTED_HEADER, () -> Jws.unverifiedHeader(bad));
        }
        String unsupported = tok("{\"alg\":\"none\",\"kid\":\"k\"}", new byte[0]);
        assertEquals("k", Jws.unverifiedHeader(unsupported).kid());
        assertEquals("{}", new String(Jws.unverifiedPayload(unsupported)));
    }

    @Test // JO-059..061, JO-063, JO-064, JO-071..073
    void algRules() throws Exception {
        KeyPair p = p256();
        KeyPair k = k1();
        for (String alg : List.of("none", "HS256", "RS256", "PS256", "EdDSA", "ES384")) {
            JoseException x = fails(Code.ALG_NOT_ALLOWED,
                    () -> Jws.verify(tok("{\"alg\":\"" + alg + "\"}", new byte[64]), p.getPublic(), null));
            assertFalse(x.is(Code.UNSUPPORTED_ALG));
            assertTrue(x.getMessage().contains("ES256K"));
        }
        fails(Code.UNSUPPORTED_ALG, () -> Jws.verify("garbage", p.getPublic(), List.of("none")));
        String t = Jws.sign(JwsSigner.of(p), p.getPublic(), null, PAYLOAD);
        fails(Code.ALG_NOT_ALLOWED, () -> Jws.verify(t, p.getPublic(), List.of("ES256K")));
        fails(Code.ALG_KEY_MISMATCH, () -> Jws.verify(t, k.getPublic(), null));
        String tk = Jws.sign(JwsSigner.of(k), k.getPublic(), null, PAYLOAD);
        fails(Code.ALG_KEY_MISMATCH, () -> Jws.verify(tk, p.getPublic(), null));
        KeyPair attacker = p256();
        String forged = Jws.sign(JwsSigner.of(attacker), attacker.getPublic(), Map.of("jwk",
                Jwk.fromPublicKey(attacker.getPublic()), "jku", "https://x", "x5c", List.of("y"), "x5u", "z"), PAYLOAD);
        fails(Code.BAD_SIGNATURE, () -> Jws.verify(forged, p.getPublic(), null));
        fails(Code.BAD_SIGNATURE, () -> Jws.verify(t, attacker.getPublic(), null));
        fails(Code.BAD_KEY, () -> Jws.verify(t, null, null));
        fails(Code.BAD_KEY, () -> Jws.verify(t, offCurve(), null));
        fails(Code.UNSUPPORTED_KEY, () -> Jws.verify(t, generate("secp384r1").getPublic(), null));
        fails(Code.UNSUPPORTED_KEY, () -> Jws.verify(t, ed25519(), null));
    }

    @Test // JO-065, JO-066, JO-070
    void signatureFormats() throws Exception {
        KeyPair p = p256();
        String t = Jws.sign(JwsSigner.of(p), p.getPublic(), null, PAYLOAD);
        String input = t.substring(0, t.lastIndexOf('.') + 1);
        byte[] sig = Jose.decodeSegment(t.substring(t.lastIndexOf('.') + 1));
        byte[] padded = new byte[65];
        System.arraycopy(sig, 0, padded, 0, 32);
        System.arraycopy(sig, 32, padded, 33, 32);
        java.security.Signature der = java.security.Signature.getInstance("SHA256withECDSA", BC);
        der.initSign(p.getPrivate());
        der.update(utf8(input.substring(0, input.length() - 1)));
        for (byte[] bad : List.of(Arrays.copyOf(sig, 65), padded, der.sign(), Arrays.copyOf(sig, 63), new byte[0],
                concat(BigInteger.ZERO, BigInteger.ONE), concat(BigInteger.ONE, P256_N))) {
            fails(Code.BAD_SIGNATURE, () -> Jws.verify(input + Jose.encodeSegment(bad), p.getPublic(), null));
        }
        String reserialised = t.split("\\.")[0] + "." + seg("{\"a\":1}") + "." + t.split("\\.")[2];
        fails(Code.BAD_SIGNATURE, () -> Jws.verify(reserialised, p.getPublic(), null));
    }

    @Test // JO-067, JO-068: r or s of n+1 is not reduced to 1
    void secp256k1ScalarAboveN() throws Exception {
        // A signature with s = 1 for a key chosen to fit it: Q = r^-1 (R - e G), R = G so r = Gx mod n.
        var spec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256k1");
        String input = seg("{\"alg\":\"ES256K\"}") + "." + seg("{}");
        BigInteger e = new BigInteger(1, java.security.MessageDigest.getInstance("SHA-256").digest(utf8(input)));
        for (boolean rIsOne : List.of(false, true)) {
            BigInteger r;
            BigInteger s;
            org.bouncycastle.math.ec.ECPoint point;
            if (rIsOne) { // R = lift_x(1)
                r = BigInteger.ONE;
                s = BigInteger.TWO;
                byte[] enc = new byte[33];
                enc[0] = 2;
                enc[32] = 1;
                point = spec.getCurve().decodePoint(enc);
            } else {
                point = spec.getG();
                r = point.normalize().getAffineXCoord().toBigInteger().mod(K1_N);
                s = BigInteger.ONE;
            }
            // Q = r^-1 (s R - e G)
            org.bouncycastle.math.ec.ECPoint q = point.multiply(s).subtract(spec.getG().multiply(e.mod(K1_N)))
                    .multiply(r.modInverse(K1_N)).normalize();
            PublicKey pub = java.security.KeyFactory.getInstance("EC", BC)
                    .generatePublic(new org.bouncycastle.jce.spec.ECPublicKeySpec(q, spec));
            Jws.verify(input + "." + Jose.encodeSegment(concat(r, s)), pub, null);
            byte[] above = rIsOne ? concat(r.add(K1_N), s) : concat(r, s.add(K1_N));
            fails(Code.BAD_SIGNATURE, () -> Jws.verify(input + "." + Jose.encodeSegment(above), pub, null));
        }
    }

    @Test // JO-069: RFC 7515 Appendix A.3
    void rfc7515() throws Exception {
        PublicKey key = Jwk.toPublicKey(Map.of("kty", "EC", "crv", "P-256",
                "x", "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y", "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"));
        String token = "eyJhbGciOiJFUzI1NiJ9."
                + "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
                + "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        Jws.Verified v = Jws.verify(token, key, null);
        assertEquals("ES256", v.header().alg());
        assertEquals("{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}",
                new String(v.payload()));
        byte[] sig = Jose.decodeSegment(token.substring(token.lastIndexOf('.') + 1));
        sig[10] ^= 1;
        fails(Code.BAD_SIGNATURE, () -> Jws.verify(
                token.substring(0, token.lastIndexOf('.') + 1) + Jose.encodeSegment(sig), key, null));
    }

    private static Jws.Header typ(Object v) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (v != null) {
            m.put("typ", v);
        }
        return new Jws.Header(m);
    }

    @Test // JO-075..077, JO-A09
    void typIs() {
        assertTrue(typ("kb+jwt").typIs("application/kb+jwt"));
        assertTrue(typ("Application/KB+JWT").typIs("kb+jwt"));
        for (String bad : List.of("text/kb+jwt", "kb+jwt ", "kb+jwt;x=1", "Kb+jwt")) {
            assertFalse(typ(bad).typIs("kb+jwt"), bad);
        }
        assertFalse(typ(null).typIs("kb+jwt"));
        assertFalse(typ(1).typIs("kb+jwt"));
        assertFalse(typ("kb+jwt").typIs(""));
        assertFalse(typ("").typIs(""));
    }

    @Test // JO-094, JO-095 (both providers), JO-096, JO-097, JO-101
    void jwkRoundTrip() throws Exception {
        for (KeyPair kp : List.of(p256(), k1())) {
            Map<String, Object> jwk = Jwk.fromPublicKey(kp.getPublic());
            assertEquals(java.util.Set.of("kty", "crv", "x", "y"), jwk.keySet());
            assertEquals(jwk, Jwk.fromPublicKey(Jwk.toPublicKey(jwk)));
            Map<String, Object> off = new LinkedHashMap<>(jwk);
            byte[] y = Jose.decodeSegment((String) jwk.get("y"));
            y[31] ^= 1;
            off.put("y", Jose.encodeSegment(y));
            fails(Code.BAD_JWK, () -> Jwk.toPublicKey(off));
        }
        KeyPairGenerator sunec = KeyPairGenerator.getInstance("EC", "SunEC");
        sunec.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        assertEquals("P-256", Jwk.fromPublicKey(sunec.generateKeyPair().getPublic()).get("crv"));
        // a key whose x starts with a zero byte
        Map<String, Object> zero = null;
        while (zero == null) {
            Map<String, Object> jwk = Jwk.fromPublicKey(p256().getPublic());
            if (Jose.decodeSegment((String) jwk.get("x"))[0] == 0) {
                zero = jwk;
            }
        }
        Jwk.toPublicKey(zero);
        Map<String, Object> stripped = new LinkedHashMap<>(zero);
        stripped.put("x", Jose.encodeSegment(Arrays.copyOfRange(Jose.decodeSegment((String) zero.get("x")), 1, 32)));
        fails(Code.BAD_JWK, () -> Jwk.toPublicKey(stripped));
        fails(Code.BAD_JWK, () -> Jwk.fromPublicKey(null));
        fails(Code.BAD_JWK, () -> Jwk.fromPublicKey(offCurve()));
        fails(Code.UNSUPPORTED_KEY, () -> Jwk.fromPublicKey(generate("secp384r1").getPublic()));
    }

    private static Map<String, Object> with(Map<String, Object> base, String k, Object v) {
        Map<String, Object> m = new LinkedHashMap<>(base);
        m.put(k, v);
        return m;
    }

    private static Map<String, Object> without(Map<String, Object> base, String k) {
        Map<String, Object> m = new LinkedHashMap<>(base);
        m.remove(k);
        return m;
    }

    @Test // JO-098..100, JO-102..105
    void jwkRefusals() throws Exception {
        Map<String, Object> p = Jwk.fromPublicKey(p256().getPublic());
        Map<String, Object> k = Jwk.fromPublicKey(k1().getPublic());
        failsOnly(Code.BAD_JWK, Code.UNSUPPORTED_KEY, () -> Jwk.toPublicKey(null));
        fails(Code.BAD_JWK, () -> Jwk.toPublicKey(with(p, "d", "x")));
        fails(Code.BAD_JWK, () -> Jwk.toPublicKey(Map.of("kty", "RSA", "d", "x")));
        for (Map<String, Object> m : List.of(with(p, "kty", "RSA"), with(p, "crv", "P-384"), with(p, "crv", ""))) {
            failsOnly(Code.UNSUPPORTED_KEY, Code.BAD_JWK, () -> Jwk.toPublicKey(m));
        }
        for (Map<String, Object> m : List.of(without(p, "kty"), without(p, "crv"), with(p, "x", 1),
                with(p, "x", "!!"), without(p, "y"))) {
            failsOnly(Code.BAD_JWK, Code.UNSUPPORTED_KEY, () -> Jwk.toPublicKey(m));
        }
        Jwk.toPublicKey(with(with(with(k, "alg", "ES256K"), "use", "sig"), "key_ops", List.of("sign", "verify")));
        Map<String, Object> nullUse = with(k, "use", null);
        for (Map<String, Object> m : List.of(with(k, "alg", "ES256"), with(k, "alg", "es256k"), with(k, "alg", 1),
                with(k, "use", "enc"), nullUse, with(k, "key_ops", List.of()), with(k, "key_ops", List.of("sign")),
                with(k, "key_ops", List.of("Verify")), with(k, "key_ops", "verify"))) {
            fails(Code.BAD_JWK, () -> Jwk.toPublicKey(m));
        }
        Jwk.toPublicKey(with(with(with(with(p, "alg", "RS256"), "use", "enc"), "key_ops", "x"), "kid", 1));
    }
}
