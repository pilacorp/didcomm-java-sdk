package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.pila.credential.jose.JoseTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** Cases JO-106..161 (JO-A19..A30). */
class SdJwtTest {
    private static final String JWT = "a.b.c";

    @Test // JO-106..112
    void split() throws Exception {
        String max = JWT + "~" + "d".repeat((1 << 20) - 7) + "~";
        assertEquals(1 << 20, max.length());
        SdJwt.split(max);
        fails(Code.MALFORMED, () -> SdJwt.split(max.replace("d~", "dd~")));
        StringBuilder many = new StringBuilder(JWT + "~");
        for (int i = 0; i < 1001; i++) {
            many.append("d").append(i).append('~');
        }
        fails(Code.MALFORMED, () -> SdJwt.split(many.toString()));
        for (String bad : List.of(JWT, "a.b~", "a..c~", "a.b.c.d~", JWT + "~d", JWT + "~~", JWT + "~d~d~")) {
            fails(Code.MALFORMED, () -> SdJwt.split(bad));
        }
        SdJwt.Parts p = SdJwt.split(JWT + "~d1~d2~k.b.j");
        assertEquals(List.of("d1", "d2"), p.disclosures());
        assertEquals("k.b.j", p.kbJwt());
        assertEquals("", SdJwt.split(JWT + "~").kbJwt());
    }

    private static final String RFC_DISCLOSURE =
            "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0";

    @Test // JO-113..115
    void disclosure() throws Exception {
        SdJwt.Disclosure d = SdJwt.parseDisclosure(RFC_DISCLOSURE);
        assertEquals("X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0", d.digest());
        assertEquals("_26bc4LT-ac6q2KI6cBW5es", d.salt());
        assertEquals("family_name", d.name());
        assertEquals("Möbius", d.value());
        assertFalse(d.arrayElement());
        assertTrue(SdJwt.parseDisclosure(seg("[\"s\",1]")).arrayElement());
        assertFalse(SdJwt.parseDisclosure(seg("[\"s\",\"\",1]")).arrayElement());
        for (String bad : List.of("!!", seg("["), seg("{}"), seg("[\"s\"]"), seg("[\"s\",\"n\",1,2]"), seg("[1,2]"),
                seg("[\"s\",1,2]"), seg("[\"s\",\"_sd\",1]"), seg("[\"s\",\"_sd_alg\",1]"), seg("[\"s\",\"...\",1]"))) {
            fails(Code.MALFORMED, () -> SdJwt.parseDisclosure(bad));
        }
    }

    private static List<Map<String, Object>> examples() throws Exception {
        try (var in = SdJwtTest.class.getResourceAsStream("/jose/rfc9901-examples.json")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object e : (List<?>) Jose.decodeJson(in.readAllBytes())) {
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) e;
                out.add(m);
            }
            return out;
        }
    }

    private static Map<String, Object> payloadOf(String jwt) throws Exception {
        return Jose.decodeJsonObject(Jose.decodeSegment(jwt.split("\\.")[1]));
    }

    @Test // JO-116, JO-130
    void rfcExamples() throws Exception {
        assertFalse(examples().isEmpty());
        for (Map<String, Object> ex : examples()) {
            SdJwt.Parts p = SdJwt.split((String) ex.get("presentation"));
            Map<String, Object> payload = payloadOf(p.issuerJwt());
            byte[] before = Jose.encodeJson(payload);
            Recreated r = Recreated.of(payload, p.disclosures());
            assertEquals(ex.get("processed_payload"), r.claims(), (String) ex.get("source"));
            assertArrayEquals(before, Jose.encodeJson(payload));
        }
    }

    private static String digest(String d) {
        return SdJwt.sdHash(d);
    }

    private static Recreated recreate(String payload, String... disclosures) throws Exception {
        return Recreated.of(Jose.decodeJsonObject(utf8(payload)), List.of(disclosures));
    }

    private static void refused(String payload, String... disclosures) {
        fails(Code.MALFORMED, () -> recreate(payload, disclosures));
    }

    @Test // JO-117..129
    void recreateRefusals() throws Exception {
        String prop = seg("[\"s\",\"a\",1]");
        String el = seg("[\"s\",1]");
        String dp = digest(prop);
        String de = digest(el);
        refused("{\"_sd\":[\"" + dp + "\",\"" + dp + "\"]}", prop);
        refused("{\"_sd\":[\"x\",\"x\"]}");
        refused("{}", prop);
        refused("{}", "!not base64!");
        refused("{\"x\":{\"...\":\"" + de + "\"}}", el);
        refused("{\"x\":[{\"...\":\"d\",\"y\":1}]}");
        refused("{\"x\":[{\"...\":1}]}");
        refused("{\"_sd_alg\":\"sha-512\"}");
        refused("{\"_sd_alg\":1}");
        recreate("{\"_sd_alg\":\"sha-256\"}");
        refused("{\"_sd\":[\"" + de + "\"]}", el);
        refused("{\"x\":[{\"...\":\"" + dp + "\"}]}", prop);
        refused("{\"a\":2,\"_sd\":[\"" + dp + "\"]}", prop);
        String[] many = new String[1001];
        Arrays.fill(many, prop);
        refused("{}", many);
        recreate("{\"a\":" + "[".repeat(31) + "]".repeat(31) + "}");
        refused("{\"a\":" + "[".repeat(32) + "]".repeat(32) + "}");
        String deep = seg("[\"s\",\"a\"," + "[".repeat(32) + "]".repeat(32) + "]");
        refused("{\"_sd\":[\"" + digest(deep) + "\"]}", deep);
        refused("{\"_sd\":[\"" + dp + "\"]}", prop, prop);
        refused("{\"x\":{\"_sd_alg\":\"sha-256\"}}");
        refused("{\"_sd\":{}}");
        refused("{\"_sd\":[1]}");
        Recreated r = recreate("{\"o\":{\"_sd\":[\"nothing\"]},\"a\":[{\"...\":\"nothing2\"},2]}");
        assertEquals(Jose.decodeJsonObject(utf8("{\"o\":{},\"a\":[2]}")), r.claims());
    }

    @Test // JO-131..134, JO-A24..A26
    void pathViews() throws Exception {
        String locality = seg("[\"s1\",\"locality\",\"X\"]");
        String address = seg("[\"s2\",\"address\",{\"_sd\":[\"" + digest(locality) + "\"],\"street\":\"Y\"}]");
        String other = seg("[\"s3\",\"locality\",\"Z\"]");
        String nat = seg("[\"s4\",\"VN\"]");
        Recreated r = recreate("{\"_sd\":[\"" + digest(address) + "\",\"" + digest(other) + "\",\"decoy\"],\"plain\":1,"
                + "\"nat\":[{\"...\":\"hidden\"},{\"...\":\"" + digest(nat) + "\"},\"US\"]}", locality, address, other, nat);
        assertEquals(List.of(address, locality), encoded(r.disclosures(List.of("address", "locality"))));
        assertEquals(List.of(address), encoded(r.disclosures(List.of("address"))));
        assertEquals(List.of(), r.disclosures(List.of("plain")));
        assertNull(r.disclosures(List.of("missing")));
        assertNull(r.disclosures(List.of()));
        assertNull(r.disclosures(Arrays.asList((Object) null)));
        assertEquals(List.of(nat), encoded(r.disclosures(List.of("nat", 0))));
        assertTrue(r.disclosed(List.of("address", "street")));
        assertTrue(r.disclosed(List.of("nat")));
        assertFalse(r.disclosed(List.of("plain")));
        assertFalse(r.disclosed(List.of("nat", 1)));
        Recreated.Node root = r.issued();
        assertEquals(1, root.hiddenFields());
        Recreated.Node a = root.fields().get("nat");
        assertEquals(3, a.elements().size());
        assertTrue(a.elements().get(0).hidden());
        assertTrue(a.elements().get(1).disclosed());
        assertFalse(a.elements().get(2).disclosed());
        assertTrue(root.fields().get("address").disclosed());
        assertFalse(root.fields().get("address").fields().get("street").disclosed());
        assertTrue(root.fields().get("address").fields().get("locality").disclosed());
    }

    private static List<String> encoded(List<SdJwt.Disclosure> ds) {
        return ds.stream().map(SdJwt.Disclosure::encoded).toList();
    }

    private static List<String> encoded(SdJwt.Concealed c) {
        return encoded(c.disclosures());
    }

    private static Map<String, Object> sample() throws Exception {
        return Jose.decodeJsonObject(utf8("{\"iss\":\"i\",\"given\":\"A\",\"address\":{\"locality\":\"L\",\"geo\":[1,2]},"
                + "\"nat\":[\"VN\",\"US\"]}"));
    }

    private static final List<List<Object>> PATHS = List.of(List.of("given"), List.of("address"),
            List.of("address", "locality"), List.of("nat", 1), List.of("address", "geo", 0));

    private static void checkSorted(Object v, int[] sds) {
        if (v instanceof Map<?, ?> m) {
            if (m.get("_sd") instanceof List<?> sd) {
                sds[0]++;
                assertEquals(sd.stream().map(String.class::cast).sorted().toList(), sd);
            }
            m.values().forEach(x -> checkSorted(x, sds));
        } else if (v instanceof List<?> l) {
            l.forEach(x -> checkSorted(x, sds));
        }
    }

    @Test // JO-135, JO-136, JO-143, JO-144, JO-145
    void concealRoundTrip() throws Exception {
        Map<String, Object> claims = sample();
        SdJwt.Concealed c = SdJwt.conceal(claims, PATHS, new SdJwt.ConcealOptions(3, false));
        assertEquals(sample(), claims);
        assertEquals("sha-256", c.payload().get("_sd_alg"));
        Recreated r = Recreated.of(c.payload(), encoded(c));
        assertEquals(claims, r.claims());
        checkSorted(c.payload(), new int[1]);
        assertEquals(3, ((List<?>) c.payload().get("_sd")).size());
        assertEquals(3, placeholders(c.payload().get("nat")));
        // deeper first, names before indexes
        assertEquals(List.of("", "locality", "", "address", "given"),
                c.disclosures().stream().map(SdJwt.Disclosure::name).toList());
        assertEquals(1, c.disclosures().get(0).value() instanceof Number n ? n.intValue() : -1);
        assertEquals("US", c.disclosures().get(2).value());
        for (SdJwt.Disclosure d : c.disclosures()) {
            assertEquals(16, Jose.decodeSegment(d.salt()).length);
            assertEquals(d.digest(), SdJwt.parseDisclosure(d.encoded()).digest());
        }
        SdJwt.Concealed flat = SdJwt.conceal(claims, PATHS, new SdJwt.ConcealOptions(3, true));
        assertEquals(1, placeholders(flat.payload().get("nat")));
        assertEquals(3, ((List<?>) flat.payload().get("_sd")).size());
        SdJwt.Concealed none = SdJwt.conceal(claims, List.of(), SdJwt.ConcealOptions.NONE);
        assertFalse(none.payload().containsKey("_sd_alg"));
        assertEquals("sha-256", SdJwt.conceal(claims, null, new SdJwt.ConcealOptions(1, false))
                .payload().get("_sd_alg"));
        // array decoys are not all at the end
        boolean earlier = false;
        for (int i = 0; i < 40 && !earlier; i++) {
            List<?> nat = (List<?>) SdJwt.conceal(claims, null, new SdJwt.ConcealOptions(3, false)).payload().get("nat");
            earlier = nat.get(0) instanceof Map;
        }
        assertTrue(earlier);
    }

    private static long placeholders(Object array) {
        return ((List<?>) array).stream().filter(e -> e instanceof Map<?, ?> m && m.containsKey("...")).count();
    }

    private static void invalid(Map<String, Object> claims, List<? extends List<?>> paths, int min) {
        fails(Code.INVALID_ARGUMENT, () -> SdJwt.conceal(claims, paths, new SdJwt.ConcealOptions(min, false)));
    }

    @Test // JO-137..142
    void concealRefusals() throws Exception {
        for (String c : List.of("{\"_sd\":[]}", "{\"a\":{\"...\":1}}", "{\"a\":[{\"_sd_alg\":1}]}")) {
            invalid(Jose.decodeJsonObject(utf8(c)), List.of(), 0);
        }
        invalid(sample(), List.of(), 1001);
        invalid(sample(), List.of(), -1);
        Map<String, Object> wide = new LinkedHashMap<>();
        for (int i = 0; i < 20; i++) {
            wide.put("k" + i, Map.of());
        }
        invalid(wide, List.of(), 1000);
        List<List<Object>> paths = new ArrayList<>();
        for (int i = 0; i < 1001; i++) {
            paths.add(List.of("given"));
        }
        invalid(sample(), paths, 0);
        invalid(sample(), List.of(List.of("given"), List.of("_sd")), 0);
        invalid(sample(), List.of(List.of("missing")), 0);
        invalid(sample(), List.of(List.of("given"), List.of("given")), 0);
        invalid(sample(), List.of(List.of()), 0);
        invalid(sample(), List.of(List.of("nat", -1)), 0);
        invalid(sample(), List.of(List.of("nat", 1.0)), 0);
        invalid(sample(), List.of(List.of("nat", 1L)), 0);
    }

    @Test // JO-146
    void rfcKeyBinding() throws Exception {
        String presentation = examples().stream().filter(e -> "RFC 9901 Section 5.2".equals(e.get("source")))
                .map(e -> (String) e.get("presentation")).findFirst().orElseThrow();
        int cut = presentation.lastIndexOf('~') + 1;
        String sdJwt = presentation.substring(0, cut);
        assertEquals("0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY", SdJwt.sdHash(sdJwt));
        Map<?, ?> cnf = (Map<?, ?>) payloadOf(sdJwt.split("~")[0]).get("cnf");
        @SuppressWarnings("unchecked")
        PublicKey holder = Jwk.toPublicKey((Map<String, Object>) cnf.get("jwk"));
        Map<String, Object> claims = SdJwt.verifyKbJwt(presentation.substring(cut), holder,
                new SdJwt.KbVerifyParams("https://verifier.example.org", "1234567890", SdJwt.sdHash(sdJwt),
                        Instant.ofEpochSecond(1748537244), Duration.ofMinutes(5), Duration.ZERO, null));
        assertEquals("1234567890", claims.get("nonce"));
    }

    private static final Instant NOW = Instant.ofEpochSecond(1700000000);

    private static SdJwt.KbVerifyParams params(Duration skew) {
        return new SdJwt.KbVerifyParams("aud", "n", "h", NOW, Duration.ofSeconds(100), skew, null);
    }

    @Test // JO-147..149
    void createKeyBinding() throws Exception {
        for (KeyPair kp : List.of(p256(), k1())) {
            JwsSigner s = JwsSigner.of(kp);
            String kb = SdJwt.newKbJwt(s, kp.getPublic(), new SdJwt.KbClaims("aud", "n", NOW.plusMillis(900), "h",
                    Map.of("transaction_data_hashes", List.of("x"))));
            assertTrue(Jws.unverifiedHeader(kb).typIs("kb+jwt"));
            Map<String, Object> c = SdJwt.verifyKbJwt(kb, kp.getPublic(), params(Duration.ZERO));
            assertEquals("1700000000", c.get("iat").toString());
            assertEquals(List.of("x"), c.get("transaction_data_hashes"));
            assertEquals(5, c.size());
            for (String name : List.of("iat", "aud", "nonce", "sd_hash")) {
                fails(Code.INVALID_ARGUMENT, () -> SdJwt.newKbJwt(s, kp.getPublic(),
                        new SdJwt.KbClaims("aud", "n", NOW, "h", Map.of(name, "x"))));
            }
            for (SdJwt.KbClaims bad : List.of(new SdJwt.KbClaims("", "n", NOW, "h", null),
                    new SdJwt.KbClaims("a", "", NOW, "h", null), new SdJwt.KbClaims("a", "n", null, "h", null),
                    new SdJwt.KbClaims("a", "n", NOW, "", null))) {
                fails(Code.INVALID_ARGUMENT, () -> SdJwt.newKbJwt(s, kp.getPublic(), bad));
            }
            SdJwt.KbClaims ok = new SdJwt.KbClaims("a", "n", NOW, "h", null);
            fails(Code.INVALID_ARGUMENT, () -> SdJwt.newKbJwt(null, kp.getPublic(), ok));
            fails(Code.INVALID_ARGUMENT, () -> SdJwt.newKbJwt(s, null, ok));
        }
    }

    @Test // JO-147: byte-identical to Go's NewKBJWT
    void keyBindingMatchesGo() throws Exception {
        PrivateKey d = goK1();
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("transaction_data_hashes", List.of("x"));
        extra.put("big", Jose.decodeJson(utf8("12345678901234567890123")));
        assertEquals("eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJrYitqd3QifQ.eyJhdWQiOiJhdWQiLCJiaWciOjEyMzQ1Njc4OTAxMjM0NTY3ODkwMT"
                + "IzLCJpYXQiOjE3MDAwMDAwMDAsIm5vbmNlIjoibiIsInNkX2hhc2giOiJtdFpQbS11emVzck5uMzFXSUdPcmNZY1ZSTGM1QlVie"
                + "UFIbHRLdlpNMVprIiwidHJhbnNhY3Rpb25fZGF0YV9oYXNoZXMiOlsieCJdfQ."
                + "R0wrGkQPhCMDjkXft3DguTsI0XXpcmB4J_0NFcb8C8Aau5_6qVHxbQe_fOAKO0uNiio132GWQjXGHMxf2HJ2FA",
                SdJwt.newKbJwt(JwsSigner.of(d), publicOf(d), new SdJwt.KbClaims("aud", "n",
                        Instant.ofEpochSecond(1700000000, 999), SdJwt.sdHash("a.b.c~"), extra)));
    }

    private static String kb(KeyPair kp, String typ, String json) throws Exception {
        return Jws.sign(JwsSigner.of(kp), kp.getPublic(), Map.of("typ", typ), utf8(json));
    }

    private static String body(String aud, Object iat, String extra) {
        return "{\"aud\":" + aud + ",\"nonce\":\"n\",\"sd_hash\":\"h\",\"iat\":" + iat + extra + "}";
    }

    @Test // JO-150..161
    void keyBindingRefusals() throws Exception {
        KeyPair h = p256();
        PublicKey pub = h.getPublic();
        long now = NOW.getEpochSecond();
        Duration skew = Duration.ofSeconds(10);
        String good = kb(h, "kb+jwt", body("\"aud\"", now, ""));
        SdJwt.verifyKbJwt(good, pub, params(skew));
        fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt(good, p256().getPublic(), params(skew)));
        fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt(kb(h, "jwt", body("\"aud\"", now, "")), pub, params(skew)));
        for (long iat : new long[] {now - 110, now + 10}) {
            SdJwt.verifyKbJwt(kb(h, "kb+jwt", body("\"aud\"", iat, "")), pub, params(skew));
        }
        for (long iat : new long[] {now - 111, now + 11}) {
            fails(Code.KB_INVALID,
                    () -> SdJwt.verifyKbJwt(kb(h, "kb+jwt", body("\"aud\"", iat, "")), pub, params(skew)));
        }
        fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt(kb(h, "kb+jwt", body("\"aud\"", now + 1, "")), pub,
                params(Duration.ZERO)));
        fails(Code.KB_AUDIENCE, () -> SdJwt.verifyKbJwt(kb(h, "kb+jwt", body("\"x\"", now, "")), pub, params(skew)));
        fails(Code.KB_NONCE, () -> SdJwt.verifyKbJwt(good, pub,
                new SdJwt.KbVerifyParams("aud", "other", "h", NOW, skew, skew, null)));
        fails(Code.KB_SD_HASH, () -> SdJwt.verifyKbJwt(good, pub,
                new SdJwt.KbVerifyParams("aud", "n", "other", NOW, skew, skew, null)));
        failsOnly(Code.KB_INVALID, Code.KB_AUDIENCE,
                () -> SdJwt.verifyKbJwt(kb(h, "kb+jwt", body("[\"aud\"]", now, "")), pub, params(skew)));
        for (String missing : List.of("{\"nonce\":\"n\",\"sd_hash\":\"h\",\"iat\":" + now + "}",
                "{\"aud\":\"aud\",\"sd_hash\":\"h\",\"iat\":" + now + "}",
                "{\"aud\":\"aud\",\"nonce\":\"n\",\"iat\":" + now + "}",
                "{\"aud\":\"aud\",\"nonce\":\"n\",\"sd_hash\":\"h\"}", "[]", body("\"aud\"", "\"1\"", ""),
                body("\"aud\"", now, ",\"exp\":" + (now - 10)), body("\"aud\"", now, ",\"nbf\":" + (now + 11)))) {
            fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt(kb(h, "kb+jwt", missing), pub, params(skew)));
        }
        JoseException x = fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt(good, pub,
                new SdJwt.KbVerifyParams("aud", "n", "h", NOW, skew, skew, List.of("ES256K"))));
        assertTrue(x.is(Code.ALG_NOT_ALLOWED));
        failsOnly(Code.UNSUPPORTED_ALG, Code.KB_INVALID, () -> SdJwt.verifyKbJwt(good, pub,
                new SdJwt.KbVerifyParams("aud", "n", "h", NOW, skew, skew, List.of("none"))));
        for (SdJwt.KbVerifyParams bad : List.of(
                new SdJwt.KbVerifyParams("aud", "n", "h", NOW, Duration.ZERO, skew, null),
                new SdJwt.KbVerifyParams("aud", "", "h", NOW, skew, skew, null),
                new SdJwt.KbVerifyParams("aud", "n", "h", NOW, skew, Duration.ofSeconds(-1), null))) {
            fails(Code.INVALID_ARGUMENT, () -> SdJwt.verifyKbJwt(good, pub, bad));
        }
        fails(Code.INVALID_ARGUMENT, () -> SdJwt.verifyKbJwt(good, null, params(skew)));
        fails(Code.UNSUPPORTED_KEY,
                () -> SdJwt.verifyKbJwt("garbage", generate("secp384r1").getPublic(), params(skew)));
        fails(Code.BAD_KEY, () -> SdJwt.verifyKbJwt("garbage", offCurve(), params(skew)));
        assertTrue(fails(Code.KB_INVALID, () -> SdJwt.verifyKbJwt("garbage", pub, params(skew))).is(Code.MALFORMED));
    }
}
