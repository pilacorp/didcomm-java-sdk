package com.pila.credential.digitalcredential.statuslist;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.digitalcredential.FakeWeb;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JoseException.Code;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.JwsSigner;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/** DC-A26..A31: DC-248..295. */
class StatusListCheckerTest {
    private static final String URI = "https://example.com/statuslists/1";
    private static final String ISS = "https://example.com";
    private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000);
    private static final byte[] TWO_BIT = {(byte) 0xc9, 0x44, (byte) 0xf9};

    private static KeyPair generate(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", new org.bouncycastle.jce.provider.BouncyCastleProvider());
        g.initialize(new ECGenParameterSpec(curve));
        return g.generateKeyPair();
    }

    private final KeyPair kp;
    private final IssuerKeyResolver issuers;

    StatusListCheckerTest() throws Exception {
        kp = generate("secp256r1");
        issuers = iss -> List.of(new IssuerKey("12", kp.getPublic()));
    }

    private static void fails(Code code, org.junit.jupiter.api.function.Executable e) {
        JoseException x = assertThrows(JoseException.class, e);
        assertTrue(x.is(code), x.getMessage());
    }

    private static void refused(StatusListException.Kind kind, org.junit.jupiter.api.function.Executable e) {
        assertEquals(kind, assertThrows(StatusListException.class, e).kind());
    }

    @Test // DC-248, DC-249
    void draftExamples() throws Exception {
        StatusList one = StatusList.decode("eNrbuRgAAhcBXQ", 1);
        assertArrayEquals(new byte[] {(byte) 0xb9, (byte) 0xa3}, one.bytes());
        int[] expect = {1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1};
        for (int i = 0; i < expect.length; i++) {
            assertEquals(expect[i], one.get(i));
        }
        StatusList two = StatusList.decode("eNo76fITAAPfAgc", 2);
        assertArrayEquals(TWO_BIT, two.bytes());
        int[] expect2 = {1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3};
        for (int i = 0; i < expect2.length; i++) {
            assertEquals(expect2[i], two.get(i));
        }
        assertArrayEquals(TWO_BIT, StatusList.decode(StatusList.fromBytes(TWO_BIT, 2).encode(), 2).bytes());
        int[][] at917 = {{1, 114, 0x20}, {2, 229, 0x04}, {4, 458, 0x10}, {8, 917, 0x01}};
        for (int[] c : at917) {
            StatusList l = StatusList.create(1024, c[0]);
            l.set(917, (1 << c[0]) - 1);
            l.set(917, 1);
            byte[] want = new byte[1024 * c[0] / 8];
            want[c[1]] = (byte) c[2];
            assertArrayEquals(want, l.bytes());
            assertEquals(1, l.get(917));
        }
    }

    @Test // DC-250
    void appendixC() throws Exception {
        List<Map<String, Object>> vectors = new ArrayList<>();
        try (var in = getClass().getResourceAsStream("/digitalcredential/draft21-appendix-c.json")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            for (Object o : (List<?>) Jose.decodeJson(in.readAllBytes())) {
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) o;
                vectors.add(m);
            }
        }
        Map<String, Object> status = new LinkedHashMap<>();
        StringBuilder lst = new StringBuilder();
        try (var in = getClass().getResourceAsStream("/digitalcredential/draft21-appendix-c4.txt")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            for (String line : new String(in.readAllBytes()).strip().split("\n")) {
                if (line.startsWith("status[")) {
                    status.put(line.substring(7, line.indexOf(']')),
                            Integer.parseInt(line.substring(line.indexOf("0b") + 2).trim(), 2));
                } else if (!line.startsWith("#")) {
                    lst.append(line.trim());
                }
            }
        }
        assertEquals(256, status.size());
        vectors.add(Map.of("bits", 8, "status", status, "lst", lst.toString()));
        assertEquals(4, vectors.size());
        for (Map<String, Object> v : vectors) {
            int bits = ((Number) v.get("bits")).intValue();
            StatusList l = StatusList.decode((String) v.get("lst"), bits);
            assertEquals(1 << 20, l.entries());
            Map<?, ?> listed = (Map<?, ?>) v.get("status");
            for (int i = 0; i < 1 << 20; i++) {
                Object want = listed.get(String.valueOf(i));
                int expect = want == null ? 0 : ((Number) want).intValue();
                if (l.get(i) != expect) {
                    fail("bits " + bits + " entry " + i);
                }
            }
        }
    }

    private static String zlib(long size) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (DeflaterOutputStream out = new DeflaterOutputStream(buf, new Deflater(9))) {
            byte[] chunk = new byte[1 << 16];
            for (long left = size; left > 0; left -= chunk.length) {
                out.write(chunk, 0, (int) Math.min(left, chunk.length));
            }
        }
        return Jose.encodeSegment(buf.toByteArray());
    }

    @Test // DC-251..257
    void decodeRefusals() throws Exception {
        byte[] raw = Jose.decodeSegment("eNrbuRgAAhcBXQ");
        byte[] badHeader = raw.clone();
        badHeader[0] = 0;
        byte[] dictionary = raw.clone();
        dictionary[1] |= 0x20;
        byte[] badAdler = raw.clone();
        badAdler[raw.length - 1] ^= 1;
        for (byte[] bad : List.of(badHeader, dictionary, badAdler, new byte[0], java.util.Arrays.copyOf(raw, 4))) {
            fails(Code.MALFORMED, () -> StatusList.decode(Jose.encodeSegment(bad), 1));
        }
        fails(Code.MALFORMED, () -> StatusList.decode("eNrbuRgAAhcBXQ==", 1));
        fails(Code.MALFORMED, () -> StatusList.decode("eNrbuRgAAhcBXQ", 3));
        assertEquals(16 << 20, StatusList.decode(zlib(16 << 20), 8).entries());
        fails(Code.MALFORMED, () -> StatusList.decode(zlib((16 << 20) + 1), 8));
        String bomb = zlib(1L << 28);
        fails(Code.MALFORMED, () -> StatusList.decode(bomb, 8));
        byte[] trailing = java.util.Arrays.copyOf(raw, raw.length + 3);
        assertEquals(16, StatusList.decode(Jose.encodeSegment(trailing), 1).entries());
        fails(Code.INVALID_ARGUMENT, () -> StatusList.create(8, 3));
        fails(Code.INVALID_ARGUMENT, () -> StatusList.create(-1, 1));
        fails(Code.INVALID_ARGUMENT, () -> StatusList.create((16 << 20) + 1, 8));
        assertEquals(2, StatusList.create(9, 1).bytes().length);
        assertEquals(0, StatusList.create(0, 1).entries());
        StatusList l = StatusList.create(8, 2);
        fails(Code.INVALID_ARGUMENT, () -> l.get(-1));
        fails(Code.INVALID_ARGUMENT, () -> l.get(8));
        fails(Code.INVALID_ARGUMENT, () -> l.set(0, 4));
    }

    private StatusList.TokenClaims claims(Duration ttl, Map<String, ?> other) {
        return new StatusList.TokenClaims(URI, NOW, NOW.plusSeconds(100_000), ttl, other);
    }

    @Test // DC-258..263
    void issueToken() throws Exception {
        StatusList l = StatusList.fromBytes(TWO_BIT, 2);
        SigningKey key = SigningKey.of(kp, "12");
        String token = l.issueToken(claims(Duration.ofSeconds(43200), Map.of("iss", ISS)), key);
        Jws.Verified v = Jws.verify(token, kp.getPublic(), null);
        assertEquals(Map.of("alg", "ES256", "kid", "12", "typ", "statuslist+jwt"), v.header().members());
        assertEquals("{\"exp\":1700100000,\"iat\":1700000000,\"iss\":\"https://example.com\",\"status_list\":{\"bits\":2,"
                + "\"lst\":\"" + l.encode() + "\"},\"sub\":\"" + URI + "\",\"ttl\":43200}", new String(v.payload()));
        String frac = l.issueToken(new StatusList.TokenClaims(URI, NOW, null, Duration.ofNanos(1_500_000_001L), null), key);
        assertTrue(new String(Jws.unverifiedPayload(frac)).endsWith("\"ttl\":1.500000001}"));
        String none = l.issueToken(new StatusList.TokenClaims(URI, NOW, null, Duration.ZERO, null), key);
        Map<String, Object> m = Jose.decodeJsonObject(Jws.unverifiedPayload(none));
        assertFalse(m.containsKey("exp") || m.containsKey("ttl"));
        for (Map<String, ?> other : List.<Map<String, ?>>of(Map.of("ttl", 1), Map.of("status_list", 1),
                Map.of("sub", "x"), Map.of("iat", 1), Map.of("exp", 1), Map.of("nbf", "x"), Map.of("x", new Object()))) {
            fails(Code.INVALID_ARGUMENT, () -> l.issueToken(claims(null, other), key));
        }
        for (StatusList.TokenClaims bad : List.of(new StatusList.TokenClaims("x", NOW, null, null, null),
                new StatusList.TokenClaims("https:x", NOW, null, null, null),
                new StatusList.TokenClaims(URI, null, null, null, null), claims(Duration.ofSeconds(-1), null))) {
            fails(Code.INVALID_ARGUMENT, () -> l.issueToken(bad, key));
        }
        SigningKey wrong = new SigningKey(JwsSigner.of(generate("secp256r1")), kp.getPublic(), "12");
        fails(Code.SELF_CHECK, () -> l.issueToken(claims(null, null), wrong));
    }

    private StatusListChecker checker(FakeWeb web, IssuerKeyResolver r, Duration skew, Duration maxAge,
            List<String> algs) throws Exception {
        StatusListChecker c = new StatusListChecker(new StatusListChecker.Config(r, web, false, skew, maxAge, algs));
        c.now = () -> NOW;
        return c;
    }

    private StatusListChecker checker(FakeWeb web) throws Exception {
        return checker(web, issuers, null, null, null);
    }

    private String sign(String typ, Map<String, Object> claims) throws Exception {
        return Jws.sign(JwsSigner.of(kp), kp.getPublic(), Map.of("typ", typ, "kid", "12"), Jose.encodeJson(claims));
    }

    private static Map<String, Object> payload(Object... changes) {
        Map<String, Object> m = new LinkedHashMap<>(Map.of("sub", URI, "iat", NOW.getEpochSecond(),
                "status_list", Map.of("bits", 2, "lst", "eNo76fITAAPfAgc")));
        for (int i = 0; i < changes.length; i += 2) {
            if (changes[i + 1] == null) {
                m.remove(changes[i]);
            } else {
                m.put((String) changes[i], changes[i + 1]);
            }
        }
        return m;
    }

    private FakeWeb serving(String token) {
        return new FakeWeb().put(URI, 200, token, "content-type", "application/statuslist+jwt");
    }

    private FakeWeb serving(Object... changes) throws Exception {
        return serving(sign("statuslist+jwt", payload(changes)));
    }

    private int status(FakeWeb web, long index) throws Exception {
        return checker(web).status(new StatusRef(URI, index), ISS);
    }

    @Test // DC-264..272, DC-274, DC-275
    void tokenValidation() throws Exception {
        FakeWeb ok = serving("iss", ISS);
        StatusListChecker c = checker(ok);
        for (int i = 0; i < 4; i++) {
            assertEquals(new int[] {1, 2, 0, 3}[i], c.status(new StatusRef(URI, i), ISS));
        }
        refused(StatusListException.Kind.INDEX_OUT_OF_BOUNDS, () -> status(ok, 12));
        refused(StatusListException.Kind.INDEX_OUT_OF_BOUNDS, () -> status(serving("status_list",
                Map.of("bits", 1, "lst", StatusList.create(0, 1).encode())), 0));
        refused(StatusListException.Kind.SUBJECT_MISMATCH, () -> status(serving("sub", URI + "x"), 0));
        refused(StatusListException.Kind.TOKEN_TYPE, () -> status(serving(sign("jwt", payload())), 0));
        refused(StatusListException.Kind.ISSUER_MISMATCH, () -> status(serving("iss", "https://other.example"), 0));
        refused(StatusListException.Kind.ISSUER_MISMATCH, () -> status(serving("iss", 1), 0));
        fails(Code.BAD_SIGNATURE, () -> checker(ok, iss -> List.of(new IssuerKey("12",
                generate("secp256r1").getPublic())), null, null, null).status(new StatusRef(URI, 0), ISS));
        assertThrows(com.pila.credential.digitalcredential.issuerkey.NoUsableKeyException.class, () -> checker(ok,
                iss -> List.of(new IssuerKey("99", kp.getPublic())), null, null, null).status(new StatusRef(URI, 0), ISS));
        fails(Code.MALFORMED, () -> status(serving("not a jws"), 0));
        String dup = Jws.sign(JwsSigner.of(kp), kp.getPublic(), Map.of("typ", "statuslist+jwt", "kid", "12"),
                "{\"sub\":\"a\",\"sub\":\"b\"}".getBytes());
        fails(Code.MALFORMED, () -> status(serving(dup), 0));
        fails(Code.EXPIRED, () -> status(serving("exp", NOW.getEpochSecond() - 61), 0));
        fails(Code.AUDIENCE, () -> status(serving("aud", "anyone"), 0));
        fails(Code.MALFORMED, () -> status(serving("iat", null), 0));
        fails(Code.MALFORMED, () -> status(serving("iat", "1"), 0));
        for (Object ttl : List.of(0, -1, "1")) {
            fails(Code.MALFORMED, () -> status(serving("ttl", ttl), 0));
        }
        String huge = Jws.sign(JwsSigner.of(kp), kp.getPublic(), Map.of("typ", "statuslist+jwt", "kid", "12"),
                ("{\"sub\":\"" + URI + "\",\"iat\":1,\"ttl\":1e400}").getBytes());
        fails(Code.MALFORMED, () -> status(serving(huge), 0));
        for (Object list : List.of("x", Map.of("bits", "1", "lst", "eNrbuRgAAhcBXQ"),
                Map.of("bits", 3, "lst", "eNrbuRgAAhcBXQ"), Map.of("bits", 1, "lst", 1),
                Map.of("bits", 1, "lst", "!!"), Map.of("bits", 1, "lst", "AAAA"),
                Map.of("bits", 8, "lst", zlib((16 << 20) + 1)))) {
            fails(Code.MALFORMED, () -> status(serving("status_list", list), 0));
        }
    }

    @Test // DC-273, DC-276..281
    void clockAndKeys() throws Exception {
        FakeWeb future = serving("iat", NOW.getEpochSecond() + 61);
        refused(StatusListException.Kind.ISSUED_IN_FUTURE, () -> status(future, 0));
        assertEquals(1, checker(future, issuers, Duration.ofSeconds(61), null, null).status(new StatusRef(URI, 0), ISS));
        fails(Code.ALG_NOT_ALLOWED, () -> checker(serving(), issuers, null, null, List.of("ES256K"))
                .status(new StatusRef(URI, 0), ISS));
        JoseException rs = assertThrows(JoseException.class,
                () -> checker(serving(), issuers, null, null, List.of("RS256")));
        assertTrue(rs.is(Code.INVALID_ARGUMENT) && rs.is(Code.UNSUPPORTED_ALG));
        JoseException p384 = assertThrows(JoseException.class, () -> checker(serving(),
                iss -> List.of(new IssuerKey("12", generate("secp384r1").getPublic())), null, null, null)
                .status(new StatusRef(URI, 0), ISS));
        assertTrue(p384.is(Code.INVALID_ARGUMENT) && p384.is(Code.UNSUPPORTED_KEY));
        fails(Code.INVALID_ARGUMENT, () -> new StatusListChecker(StatusListChecker.Config.of(null)));
        fails(Code.INVALID_ARGUMENT, () -> checker(serving(), issuers, Duration.ofSeconds(-1), null, null));
        fails(Code.INVALID_ARGUMENT, () -> checker(serving(), issuers, null, Duration.ofSeconds(-1), null));
        refused(StatusListException.Kind.TOO_OLD, () -> checker(serving("iat", NOW.getEpochSecond() - 161), issuers,
                null, Duration.ofSeconds(100), null).status(new StatusRef(URI, 0), ISS));
        FakeWeb aging = serving("ttl", 86400);
        StatusListChecker c = checker(aging, issuers, null, Duration.ofSeconds(100), null);
        c.status(new StatusRef(URI, 0), ISS);
        c.now = () -> NOW.plusSeconds(160);
        refused(StatusListException.Kind.TOO_OLD, () -> {
            c.now = () -> NOW.plusSeconds(161);
            c.status(new StatusRef(URI, 0), ISS);
        });
        assertEquals(2, aging.requests.size());
        // expiry is checked again after decoding
        StatusListChecker slow = checker(serving("exp", NOW.getEpochSecond()));
        Instant[] times = {NOW, NOW, NOW, NOW, NOW.plusSeconds(3600)};
        int[] call = {0};
        slow.now = () -> times[Math.min(call[0]++, times.length - 1)];
        fails(Code.EXPIRED, () -> slow.status(new StatusRef(URI, 0), ISS));
    }

    @Test // DC-282..288
    void fetching() throws Exception {
        FakeWeb web = serving();
        String http = "http://u:secret@example.com/s?token=hunter2";
        for (String uri : List.of("http://example.com/s", http, "urn:example:list")) {
            StatusListException e = assertThrows(StatusListException.class,
                    () -> checker(web).status(new StatusRef(uri, 0), ISS));
            assertEquals(StatusListException.Kind.URI_NOT_SUPPORTED, e.kind());
            assertFalse(e.getMessage().contains("hunter2") || e.getMessage().contains("secret"));
        }
        assertTrue(web.requests.isEmpty());
        FakeWeb downgrade = new FakeWeb().redirect(URI, "http://example.com/s");
        assertEquals(Kind.REDIRECT_TARGET_NOT_ALLOWED,
                assertThrows(BoundedHttp.Failure.class, () -> status(downgrade, 0)).kind());
        String sub = "http://example.com/s";
        FakeWeb insecure = new FakeWeb().redirect(sub, "http://other.example/t").put("http://other.example/t", 200,
                sign("statuslist+jwt", payload("sub", sub)));
        StatusListChecker ic = new StatusListChecker(new StatusListChecker.Config(issuers, insecure, true, null, null, null));
        ic.now = () -> NOW;
        assertEquals(1, ic.status(new StatusRef(sub, 0), ISS));
        refused(StatusListException.Kind.URI_NOT_SUPPORTED, () -> ic.status(new StatusRef("urn:x:y", 0), ISS));
        refused(StatusListException.Kind.URI_NOT_SUPPORTED,
                () -> ic.status(new StatusRef("http://u@example.com/s", 0), ISS));
        StatusListChecker real = new StatusListChecker(StatusListChecker.Config.of(issuers));
        assertEquals(Kind.ADDRESS_BLOCKED, assertThrows(BoundedHttp.Failure.class,
                () -> real.status(new StatusRef("https://127.0.0.1:1/s", 0), ISS)).kind());
        assertEquals(Kind.BODY_TOO_LARGE, assertThrows(BoundedHttp.Failure.class,
                () -> status(serving("a".repeat((1 << 20) + 1)), 0)).kind());
        assertEquals(Kind.TOO_MANY_REDIRECTS, assertThrows(BoundedHttp.Failure.class,
                () -> status(new FakeWeb().redirect(URI, URI), 0)).kind());
        assertEquals(404, assertThrows(BoundedHttp.StatusException.class,
                () -> status(new FakeWeb().put(URI, 404, ""), 0)).code());
        // any origin and any content type
        FakeWeb moved = new FakeWeb().redirect(URI, "https://cdn.example/x").put("https://cdn.example/x", 200,
                sign("statuslist+jwt", payload()), "content-type", "text/html");
        assertEquals(1, status(moved, 0));
        fails(Code.MALFORMED, () -> status(serving("<html></html>"), 0));
    }

    @Test // DC-289..295
    void caching() throws Exception {
        FakeWeb web = serving("ttl", 100, "exp", NOW.getEpochSecond() + 50);
        StatusListChecker c = checker(web);
        c.status(new StatusRef(URI, 0), ISS);
        c.now = () -> NOW.plusSeconds(49);
        c.status(new StatusRef(URI, 0), ISS);
        assertEquals(1, web.requests.size());
        c.status(new StatusRef(URI, 0), "https://other.example"); // the key holds the issuer
        assertEquals(2, web.requests.size());
        c.now = () -> NOW.plusSeconds(50); // capped by exp
        c.status(new StatusRef(URI, 0), ISS); // within skew, so the token still verifies
        assertEquals(3, web.requests.size());

        FakeWeb noTtl = serving();
        StatusListChecker n = checker(noTtl);
        n.status(new StatusRef(URI, 0), ISS);
        n.status(new StatusRef(URI, 0), ISS);
        assertEquals(2, noTtl.requests.size());

        FakeWeb grown = serving("ttl", 100);
        StatusListChecker g = checker(grown);
        g.status(new StatusRef(URI, 0), ISS);
        refused(StatusListException.Kind.INDEX_OUT_OF_BOUNDS, () -> g.status(new StatusRef(URI, 20), ISS));
        assertEquals(2, grown.requests.size());
        grown.put(URI, 200, sign("statuslist+jwt", payload("ttl", 100, "iat", NOW.getEpochSecond() + 1,
                "status_list", Map.of("bits", 2, "lst", StatusList.create(100, 2).encode()))));
        assertEquals(0, g.status(new StatusRef(URI, 20), ISS));
        assertEquals(0, g.status(new StatusRef(URI, 0), ISS));
        assertEquals(3, grown.requests.size());
        // an older token fetched later (for an index the cached one lacks) does not replace the newer list
        grown.put(URI, 200, sign("statuslist+jwt", payload("ttl", 100)));
        refused(StatusListException.Kind.INDEX_OUT_OF_BOUNDS, () -> g.status(new StatusRef(URI, 500), ISS));
        assertEquals(0, g.status(new StatusRef(URI, 0), ISS));
        assertEquals(4, grown.requests.size());
    }
}
