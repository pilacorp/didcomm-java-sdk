package com.pila.credential.digitalcredential.issuermeta;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.digitalcredential.FakeWeb;
import com.pila.credential.digitalcredential.RedirectPolicy;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.IssuerNotSupportedException;
import com.pila.credential.digitalcredential.issuerkey.NoUsableKeyException;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.Jwk;
import com.pila.credential.jose.Jws;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** DC-A15..A22: DC-161..197, DC-203, DC-364. */
class IssuerMetadataTest {
    private static final String ISS = "https://example.com";
    private static final String META = "https://example.com/.well-known/jwt-vc-issuer";

    private static PublicKey key(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", new org.bouncycastle.jce.provider.BouncyCastleProvider());
        g.initialize(new ECGenParameterSpec(curve));
        return g.generateKeyPair().getPublic();
    }

    private static Map<String, Object> jwk(String curve, Object... more) throws Exception {
        Map<String, Object> m = new LinkedHashMap<>(Jwk.fromPublicKey(key(curve)));
        for (int i = 0; i < more.length; i += 2) {
            m.put((String) more[i], more[i + 1]);
        }
        return m;
    }

    private static String json(Object o) throws Exception {
        return new String(Jose.encodeJson(o), "UTF-8");
    }

    private static String inline(Object... jwks) throws Exception {
        return json(Map.of("issuer", ISS, "jwks", Map.of("keys", List.of(jwks))));
    }

    private static IssuerMetadataResolver resolver(FakeWeb web) {
        return new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null, null, web, false));
    }

    @Test // DC-161..163
    void select() throws Exception {
        PublicKey a = key("secp256r1");
        PublicKey b = key("secp256r1");
        List<IssuerKey> two = List.of(new IssuerKey("a", a), new IssuerKey("b", b));
        assertSame(b, IssuerKeyResolver.select(two, new Jws.Header(Map.of("kid", "b"))));
        assertSame(a, IssuerKeyResolver.select(two.subList(0, 1), new Jws.Header(Map.of())));
        List<Map<String, Object>> headers = List.of(Map.of("kid", "c"), Map.of(), Map.of("kid", 1), Map.of("kid", ""));
        for (Map<String, Object> h : headers) {
            assertThrows(NoUsableKeyException.class, () -> IssuerKeyResolver.select(two, new Jws.Header(h)));
        }
        assertThrows(NoUsableKeyException.class, () -> IssuerKeyResolver.select(List.of(), new Jws.Header(Map.of())));
        assertThrows(NoUsableKeyException.class, () -> IssuerKeyResolver.select(
                List.of(new IssuerKey("a", a), new IssuerKey("a", b)), new Jws.Header(Map.of("kid", "a"))));
        assertThrows(NoUsableKeyException.class, () -> IssuerKeyResolver.select(
                List.of(new IssuerKey("a", null)), new Jws.Header(Map.of("kid", "a"))));
    }

    @Test // DC-165..169
    void multi() throws Exception {
        IssuerKeyResolver no = iss -> {
            throw new IssuerNotSupportedException("no");
        };
        IssuerKeyResolver yes = iss -> List.of();
        IssuerKeyResolver broken = iss -> {
            throw new java.io.IOException("down");
        };
        assertEquals(List.of(), IssuerKeyResolver.multi(no, yes, broken).keys("x"));
        assertThrows(java.io.IOException.class, () -> IssuerKeyResolver.multi(no, broken, yes).keys("x"));
        assertThrows(IssuerNotSupportedException.class, () -> IssuerKeyResolver.multi(no, no).keys("x"));
        // Go multi.go: the reasons of the resolvers that declined are joined
        assertEquals("issuerkey: no resolver accepts this issuer: no; no", assertThrows(IssuerNotSupportedException.class,
                () -> IssuerKeyResolver.multi(no, no).keys("x")).getMessage());
        IssuerKeyResolver bare = iss -> {
            throw new IssuerNotSupportedException("");
        };
        assertEquals("issuerkey: no resolver accepts this issuer", assertThrows(IssuerNotSupportedException.class,
                () -> IssuerKeyResolver.multi(bare).keys("x")).getMessage());
        Thread.currentThread().interrupt();
        assertThrows(InterruptedException.class, () -> IssuerKeyResolver.multi(broken).keys("x"));
        Thread.interrupted();
        assertThrows(IllegalArgumentException.class, () -> IssuerKeyResolver.multi());
        assertThrows(NullPointerException.class, () -> IssuerKeyResolver.multi(yes, null));
    }

    @Test // DC-170..175 (URLs as Go's MetadataURL gives them)
    void metadataUrl() throws Exception {
        assertEquals(META, IssuerMetadataResolver.metadataUrl(ISS));
        assertEquals(META, IssuerMetadataResolver.metadataUrl(ISS + "/"));
        assertEquals(META + "/tenant/1234", IssuerMetadataResolver.metadataUrl(ISS + "/tenant/1234//"));
        for (String p : List.of("/a..b", "/.c", "/...", "/a%2Fb", "/a;x", "/%25", "/a:b", "/%252e")) {
            assertEquals(META + p, IssuerMetadataResolver.metadataUrl(ISS + p), p);
        }
        for (String bad : List.of(ISS + "/.", ISS + "/..", ISS + "/a/%2e%2E/b", ISS + "/a%2F..", ISS + "/a%5C.",
                ISS + "/..;x", "https://u@example.com", ISS + "?q=1", "https://exämple.com", "https:///x",
                ISS + "#f", "http://example.com", "urn:x", "did:example:1", "not a uri")) {
            assertThrows(IssuerNotSupportedException.class, () -> IssuerMetadataResolver.metadataUrl(bad), bad);
        }
        FakeWeb web = new FakeWeb();
        assertThrows(IssuerNotSupportedException.class, () -> resolver(web).keys(""));
        assertThrows(IssuerNotSupportedException.class, () -> resolver(web).keys("http://example.com"));
        IssuerMetadataResolver trusting = new IssuerMetadataResolver(
                new IssuerMetadataResolver.Config(List.of("https://other.example"), null, web, false));
        assertThrows(IssuerNotSupportedException.class, () -> trusting.keys(ISS));
        assertTrue(web.requests.isEmpty());
    }

    @Test // DC-176..181
    void inlineAndUriAndCache() throws Exception {
        FakeWeb web = new FakeWeb().json(META, inline(jwk("secp256r1", "kid", "1"), jwk("secp256r1", "kid", "2")),
                "cache-control", "max-age=3600");
        IssuerMetadataResolver r = resolver(web);
        Instant t0 = Instant.ofEpochSecond(1_000_000);
        r.now = () -> t0;
        assertEquals(List.of("1", "2"), r.keys(ISS).stream().map(IssuerKey::kid).toList());
        r.now = () -> t0.plusSeconds(3599);
        r.keys(ISS);
        assertEquals(1, web.requests.size());
        r.now = () -> t0.plusSeconds(3600);
        r.keys(ISS);
        assertEquals(2, web.requests.size());

        IssuerMetadataResolver uncached = new IssuerMetadataResolver(
                new IssuerMetadataResolver.Config(null, null, web, true));
        uncached.keys(ISS);
        uncached.keys(ISS);
        assertEquals(4, web.requests.size());

        FakeWeb two = new FakeWeb()
                .json(META, json(Map.of("issuer", ISS, "jwks_uri", "https://example.com/keys")),
                        "cache-control", "max-age=31536000")
                .put("https://example.com/keys", 200, json(Map.of("keys", List.of(jwk("secp256r1")))),
                        "content-type", "application/jwk-set+json", "cache-control", "max-age=100");
        IssuerMetadataResolver r2 = resolver(two);
        r2.now = () -> t0;
        assertEquals(1, r2.keys(ISS).size());
        r2.now = () -> t0.plusSeconds(99);
        r2.keys(ISS);
        assertEquals(2, two.requests.size());
        r2.now = () -> t0.plusSeconds(100);
        r2.keys(ISS);
        assertEquals(4, two.requests.size());

        web.json(META, inline(jwk("secp256r1")), "cache-control", "max-age=31536000");
        IssuerMetadataResolver r3 = resolver(web);
        r3.now = () -> t0;
        web.requests.clear();
        r3.keys(ISS);
        r3.now = () -> t0.plusSeconds(86400);
        r3.keys(ISS);
        assertEquals(2, web.requests.size());
    }

    @Test // DC-183..186
    void badDocuments() throws Exception {
        String keys = "{\"keys\":[]}";
        for (String body : List.of("[]", "nope", "{\"jwks\":" + keys + "}", "{\"issuer\":1,\"jwks\":" + keys + "}",
                "{\"issuer\":\"" + ISS + "/\",\"jwks\":" + keys + "}",
                "{\"issuer\":\"" + ISS + "\",\"jwks\":" + keys + ",\"jwks_uri\":null}",
                "{\"issuer\":\"" + ISS + "\"}", "{\"issuer\":\"" + ISS + "\",\"jwks\":null}",
                "{\"issuer\":\"" + ISS + "\",\"jwks\":[]}",
                "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"http://example.com/k\"}",
                "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":\"https://a b\"}",
                "{\"issuer\":\"" + ISS + "\",\"jwks_uri\":1}",
                "{\"issuer\":\"" + ISS + "\",\"jwks\":{}}",
                "{\"issuer\":\"" + ISS + "\",\"jwks\":{\"keys\":{}}}",
                "{\"issuer\":\"" + ISS + "\",\"jwks\":{\"keys\":[1]}}")) {
            FakeWeb web = new FakeWeb().json(META, body, "cache-control", "max-age=60");
            IssuerMetadataResolver r = resolver(web);
            assertThrows(NoUsableKeyException.class, () -> r.keys(ISS), body);
            assertThrows(NoUsableKeyException.class, () -> r.keys(ISS), body);
            assertEquals(2, web.requests.size(), "failures are not cached, jwks_uri not fetched: " + body);
        }
    }

    @Test // DC-187..190
    void keyWalk() throws Exception {
        FakeWeb web = new FakeWeb().json(META, inline(Map.of("kty", "RSA", "n", "x", "e", "AQAB"),
                jwk("secp256r1", "use", "enc"), jwk("secp256r1", "key_ops", List.of("deriveKey")),
                jwk("secp256r1", "alg", "ES256K"), jwk("secp256r1", "kid", 7), jwk("secp256r1"),
                jwk("secp256k1", "alg", "ES256K", "use", "sig", "key_ops", List.of("verify"), "kid", "k")));
        assertEquals(List.of("", "k"), resolver(web).keys(ISS).stream().map(IssuerKey::kid).toList());
        web.json(META, inline(Map.of("kty", "RSA")));
        assertEquals(List.of(), resolver(web).keys(ISS));
    }

    @Test // DC-191..197, DC-203, DC-364
    void retrieval() throws Exception {
        String doc = inline(jwk("secp256r1"));
        FakeWeb big = new FakeWeb().json(META, " ".repeat((64 << 10) + 1));
        assertEquals(Kind.BODY_TOO_LARGE,
                assertThrows(BoundedHttp.Failure.class, () -> resolver(big).keys(ISS)).kind());
        FakeWeb status = new FakeWeb().put(META, 500, "");
        assertEquals(500,
                assertThrows(BoundedHttp.StatusException.class, () -> resolver(status).keys(ISS)).code());
        assertEquals(Kind.ADDRESS_BLOCKED, assertThrows(BoundedHttp.Failure.class,
                () -> new IssuerMetadataResolver().keys("https://127.0.0.1:1")).kind());
        FakeWeb http = new FakeWeb().redirect(META, "http://example.com/x");
        assertEquals(Kind.REDIRECT_TARGET_NOT_ALLOWED,
                assertThrows(BoundedHttp.Failure.class, () -> resolver(http).keys(ISS)).kind());

        for (String other : List.of("https://other.example/m", "https://example.com:8443/m")) {
            FakeWeb web = new FakeWeb().redirect(META, other).json(other, doc);
            IssuerMetadataResolver r = new IssuerMetadataResolver(new IssuerMetadataResolver.Config(
                    List.of("https://example.com", "https://other.example"), null, web, false));
            assertEquals(Kind.REDIRECT_NOT_ALLOWED,
                    assertThrows(BoundedHttp.Failure.class, () -> r.keys(ISS)).kind());
            assertEquals(List.of(META), web.requests);
        }
        FakeWeb same = new FakeWeb().redirect(META, "https://EXAMPLE.com:443/m", "cache-control", "max-age=10")
                .json("https://EXAMPLE.com:443/m", doc, "cache-control", "max-age=3600");
        IssuerMetadataResolver r = resolver(same);
        Instant t0 = Instant.ofEpochSecond(1_000_000);
        r.now = () -> t0;
        assertEquals(1, r.keys(ISS).size());
        r.now = () -> t0.plusSeconds(10);
        r.keys(ISS);
        assertEquals(4, same.requests.size());

        FakeWeb cross = new FakeWeb().redirect(META, "https://other.example/m").json("https://other.example/m", doc);
        for (RedirectPolicy p : List.of(RedirectPolicy.to("https://other.example"), RedirectPolicy.any())) {
            new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null, p, cross, false)).keys(ISS);
        }
        IssuerMetadataResolver unlisted = new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null,
                RedirectPolicy.to("https://third.example"), cross, false));
        assertThrows(BoundedHttp.Failure.class, () -> unlisted.keys(ISS));

        assertThrows(IllegalArgumentException.class, () -> new IssuerMetadataResolver(
                new IssuerMetadataResolver.Config(List.of("*"), null, null, false)));
        for (RedirectPolicy bad : List.of(RedirectPolicy.to(), RedirectPolicy.to("https://a.example", "http://b"))) {
            assertThrows(IllegalArgumentException.class,
                    () -> new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null, bad, null, false)));
        }
    }

    @Test // DC-182
    void cacheBudget() throws Exception {
        var cache = new com.pila.credential.digitalcredential.internal.BudgetCache<String, String>(10);
        Instant t0 = Instant.ofEpochSecond(0);
        cache.put("a", "a", t0, t0.plusSeconds(5), 6, t0);
        cache.put("b", "b", t0, t0.plusSeconds(100), 6, t0);
        assertNull(cache.get("b", t0));
        cache.put("b", "b", t0, t0.plusSeconds(100), 6, t0.plusSeconds(5));
        assertNotNull(cache.get("b", t0.plusSeconds(5)));
        // an older answer never replaces a newer live one
        cache.put("b", "old", t0.minusSeconds(1), t0.plusSeconds(100), 6, t0.plusSeconds(5));
        assertEquals("b", cache.get("b", t0.plusSeconds(5)).value());
    }
}
