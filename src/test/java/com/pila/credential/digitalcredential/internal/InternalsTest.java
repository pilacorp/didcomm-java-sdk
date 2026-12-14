package com.pila.credential.digitalcredential.internal;

import com.pila.credential.common.processor.RemoteContextLoader;
import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.digitalcredential.FakeWeb;
import com.pila.credential.jose.Jose;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** DC-A39: DC-198..203, DC-322..326, DC-348..368. */
class InternalsTest {
    private static final Duration DAY = Duration.ofHours(24);

    @Test // DC-365..368
    void uris() {
        for (String ok : List.of("ftp://ftp.is.co.za/rfc/rfc1808.txt", "http://www.ietf.org/rfc/rfc2396.txt",
                "ldap://[2001:db8::7]/c=GB?objectClass?one", "mailto:John.Doe@example.com", "tel:+1-816-555-1212",
                "telnet://192.0.2.16:80/", "urn:oasis:names:specification:docbook:dtd:xml:4.1.2", "did:example:123",
                "https://ex%C3%A9mple.com/", "https://[v1.a:b]/", "a:", "https:///x/../y")) {
            assertTrue(Uris.valid(ok), ok);
        }
        for (String bad : List.of("1http://x", ":x", "x", "https://exämple.com", "https://a b", "https://a/%zz",
                "https://a/%2", "https://a:port/", "https://[::1%25en0]/", "https://[::1/", "https://a/#x#y",
                "https://[1.2.3.4]/", "https://[zz::]/")) {
            assertFalse(Uris.valid(bad), bad);
        }
        // netip.ParseAddr: the dotted tail of an IPv6 literal has no leading zeros
        assertTrue(Uris.valid("https://[::ffff:1.2.3.4]/"));
        for (String bad : List.of("https://[::ffff:01.2.3.4]/", "https://[::ffff:1.2.3.256]/", "https://[::ffff:1.2.3]/")) {
            assertFalse(Uris.valid(bad), bad);
        }
        // java.net.URI has no host for a name with "_", which Go fetches
        assertTrue(Uris.parts(java.net.URI.create("https://my_host.example:8443/x")).fetchable(false));
        assertEquals("my_host.example", Uris.parts(java.net.URI.create("https://my_host.example/x")).host());
        assertFalse(Uris.check("https:///x"));
        assertFalse(Uris.check("https:x"));
        assertFalse(Uris.check("HTTP://@/"));
        assertTrue(Uris.check("urn:x"));
        assertTrue(Uris.stringOrUri("any thing"));
        assertTrue(Uris.stringOrUri("https:///x"));
        assertTrue(Uris.stringOrUri("https:x"));
        assertFalse(Uris.stringOrUri("not a:uri"));
    }

    private static String sri(String alg, String jca, byte[] data) throws Exception {
        return alg + "-" + Base64.getEncoder().encodeToString(MessageDigest.getInstance(jca).digest(data));
    }

    @Test // DC-322..325
    void integrity() throws Exception {
        byte[] d = "doc".getBytes(StandardCharsets.UTF_8);
        String s256 = sri("sha256", "SHA-256", d);
        String s384 = sri("sha384", "SHA-384", d);
        assertNull(Sri.check(d, s256));
        assertNull(Sri.check(d, s384));
        assertNull(Sri.check(d, "SHA256" + s256.substring(6) + "?opt=1"));
        String wrong384 = sri("sha384", "SHA-384", new byte[0]);
        assertNotNull(Sri.check(d, s256 + " " + wrong384));
        assertNull(Sri.check(d, wrong384 + "\t" + s384 + " " + sri("sha256", "SHA-256", new byte[0])));
        for (String bad : List.of("", "  ", "md5-AAAA", s256 + " md5-AAAA", s256.replace('=', '-'), "sha256-é",
                s256 + "?é", s256 + "? x", "sha256-", "sha256-===", "ſha256-AAAA")) {
            assertNotNull(Sri.check(d, bad), bad);
        }
        assertNotNull(Sri.check(d, "sha512-A " + s256));
        assertTrue(Sri.wellFormed("sha512-A"));
        assertTrue(Sri.wellFormed(""));
    }

    private static HttpHeaders headers(String... kv) {
        java.util.Map<String, List<String>> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.computeIfAbsent(kv[i], k -> new ArrayList<>()).add(kv[i + 1]);
        }
        return HttpHeaders.of(m, (a, b) -> true);
    }

    @Test // DC-361..363
    void freshness() {
        assertEquals(Duration.ofSeconds(600), SafeFetch.freshness(headers("cache-control", "public, max-age=600"), DAY));
        assertEquals(Duration.ofSeconds(500),
                SafeFetch.freshness(headers("cache-control", "max-age=600", "age", "100"), DAY));
        assertEquals(Duration.ZERO, SafeFetch.freshness(headers("cache-control", "max-age=600", "age", "600"), DAY));
        assertEquals(DAY, SafeFetch.freshness(headers("cache-control", "max-age=99999999999999999999"), DAY));
        assertEquals(Duration.ofSeconds(1),
                SafeFetch.freshness(headers("cache-control", "max-age=1", "vary", "accept, Accept-Encoding"), DAY));
        for (HttpHeaders h : List.of(headers("cache-control", "max-age=9, no-store"),
                headers("cache-control", "no-cache, max-age=9"), headers("cache-control", "max-age=9", "vary", "Origin"),
                headers("cache-control", "max-age=\"9\""), headers(), headers("cache-control", "max-age=9, max-age=9"),
                headers("cache-control", "max-age=x"), headers("cache-control", "max-age"))) {
            assertEquals(Duration.ZERO, SafeFetch.freshness(h, DAY), h.toString());
        }
    }

    private static SafeFetch.Limits limits(int maxBytes, boolean http) {
        return new SafeFetch.Limits(Duration.ofSeconds(2), 3, maxBytes, http,
                (a, b) -> Origins.sameOrigin(a, b), false, DAY);
    }

    private static Kind kind(FakeWeb web, String url, SafeFetch.Limits l) {
        return assertThrows(BoundedHttp.Failure.class,
                () -> SafeFetch.get(web, url, List.of("application/json"), l)).kind();
    }

    @Test // DC-348, DC-352..360
    void fetch() throws Exception {
        FakeWeb web = new FakeWeb().json("https://a.example/x", "{}");
        for (String bad : List.of("http://a.example/x", "https:///x", "https://u@a.example/x", "ftp://a/x", ":")) {
            assertThrows(IOException.class, () -> SafeFetch.get(web, bad, List.of("application/json"), limits(10, false)));
        }
        for (String bad : List.of("http:///x", "http://u@a.example/x")) {
            assertThrows(IOException.class, () -> SafeFetch.get(web, bad, List.of("application/json"), limits(10, true)));
        }
        assertTrue(web.requests.isEmpty());
        SafeFetch.get(web, "https://a.example/x", List.of("application/json", "a/b"), limits(10, false));
        assertEquals(Map.of("Accept", "application/json, a/b", "Accept-Encoding", "identity"),
                web.requestHeaders.get(0));

        web.redirect("https://a.example/http", "http://a.example/x").redirect("https://a.example/host", "https:///x");
        assertEquals(Kind.REDIRECT_TARGET_NOT_ALLOWED, kind(web, "https://a.example/http", limits(10, false)));
        assertEquals(Kind.REDIRECT_TARGET_NOT_ALLOWED, kind(web, "https://a.example/host", limits(10, false)));
        web.redirect("https://a.example/loop", "https://a.example/loop");
        web.requests.clear();
        assertEquals(Kind.TOO_MANY_REDIRECTS, kind(web, "https://a.example/loop", limits(10, false)));
        assertEquals(4, web.requests.size());
        // the second hop is judged against the URL first requested
        web.redirect("https://a.example/two", "https://a.example/hop").redirect("https://a.example/hop", "https://b.example/x");
        web.requests.clear();
        assertEquals(Kind.REDIRECT_NOT_ALLOWED, kind(web, "https://a.example/two", limits(10, false)));
        assertEquals(2, web.requests.size());

        web.put("https://a.example/case", 200, "{}", "content-type", "Application/JSON; charset=x");
        SafeFetch.get(web, "https://a.example/case", List.of("application/json"), limits(10, false));
        web.put("https://a.example/html", 200, "{}", "content-type", "text/html");
        assertEquals(Kind.CONTENT_TYPE_NOT_ACCEPTED, kind(web, "https://a.example/html", limits(10, false)));
        web.json("https://a.example/big", "x".repeat(11));
        assertEquals(Kind.BODY_TOO_LARGE, kind(web, "https://a.example/big", limits(10, false)));
        web.put("https://a.example/404", 404, "no");
        assertEquals(404, assertThrows(BoundedHttp.StatusException.class,
                () -> SafeFetch.get(web, "https://a.example/404", List.of("a/b"), limits(10, false))).code());
        IOException e = assertThrows(IOException.class, () -> SafeFetch.get(web,
                "https://a.example/secret?token=hunter2", List.of("a/b"), limits(10, false)));
        assertFalse(e.getMessage().contains("hunter2") || e.getMessage().contains("a.example"), e.getMessage());
        BoundedHttp.Opener failing = (u, h, d) -> {
            throw new java.net.ConnectException("x".repeat(500));
        };
        IOException net = assertThrows(IOException.class,
                () -> SafeFetch.get(failing, "https://a.example/x", List.of("a/b"), limits(10, false)));
        assertTrue(net.getMessage().length() < 250);
        // default transport refuses loopback before any request
        assertEquals(Kind.ADDRESS_BLOCKED, assertThrows(BoundedHttp.Failure.class, () -> SafeFetch.get(null,
                "https://127.0.0.1:1/x", List.of("a/b"), limits(10, false))).kind());

        BoundedHttp.Opener stalled = (u, h, d) -> new BoundedHttp.Reply(200, headers(), new InputStream() {
            private volatile boolean closed;

            @Override
            public int read() throws IOException {
                while (!closed) {
                    Thread.onSpinWait();
                }
                throw new IOException("closed");
            }

            @Override
            public void close() {
                closed = true;
            }
        });
        assertEquals(Kind.TIMEOUT, assertThrows(BoundedHttp.Failure.class, () -> SafeFetch.get(stalled,
                "https://a.example/x", List.of("a/b"),
                new SafeFetch.Limits(Duration.ofMillis(100), 3, 10, false, null, true, DAY))).kind());
    }

    @Test // DC-349, DC-350
    void blockedAddresses() throws Exception {
        for (String ip : List.of("0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
                "192.0.0.1", "192.0.2.1", "192.88.99.2", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
                "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:10.0.0.1", "::10.0.0.1",
                "64:ff9b::10.0.0.1", "2002:0a00:0001::", "64:ff9b:1::1", "100::1", "2001:db8::1", "2001::1", "3fff::1",
                "5f00::1", "fc00::1", "fe80::1", "fec0::1", "ff02::1")) {
            assertFalse(RemoteContextLoader.isPublic(InetAddress.getByName(ip)), ip);
        }
        for (String ip : List.of("1.1.1.1", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "172.32.0.0",
                "192.88.99.1", "198.20.0.0", "223.255.255.255", "2606:4700::1111", "2001:200::1", "64:ff9b::1.1.1.1",
                "2002:0101:0101::")) {
            assertTrue(RemoteContextLoader.isPublic(InetAddress.getByName(ip)), ip);
        }
    }

    private static boolean covers(String entry, String url) {
        return Origins.of(List.of(entry), "t", "").covers(URI.create(url));
    }

    @Test // DC-198..202
    void trustList() {
        for (String e : List.of("https://Example.com", "https://example.com/", "HTTPS://example.com:443")) {
            assertTrue(covers(e, "https://EXAMPLE.com/a/b"), e);
            assertTrue(covers(e, "https://example.com:443/"), e);
            assertFalse(covers(e, "https://example.com:444/"), e);
            assertFalse(covers(e, "https://a.example.com/"), e);
        }
        assertTrue(covers("https://*.example.com", "https://a.b.example.com/x"));
        assertFalse(covers("https://*.example.com", "https://example.com/"));
        assertFalse(covers("https://*.example.com", "https://badexample.com/"));
        assertFalse(covers("https://*.example.com", "https://example.com.evil.org/"));
        assertFalse(covers("https://*.example.com", "https://a.example.com:8443/"));
        assertTrue(covers("https://[2001:db8::1]:8", "https://[2001:db8::1]:8/"));
        for (String bad : List.of("*", "http://a.com", "https://a.com/x", "https://a.com?q", "https://a.com#f",
                "https://u@a.com", "https://a.*.com", "https://*a.com", "https://a.com.", "https://a..com",
                "https://.a.com", "https://exämple.com", "https://a.com:0", "https://a.com:080", "https://a.com:65536",
                "https://*.[::1]", "https://[a.com]", "https://", "a.com")) {
            assertThrows(IllegalArgumentException.class, () -> Origins.of(List.of(bad), "t", ""), bad);
        }
    }

    @Test // JsonInt: DC-130..132 reading rules (values from Go jsonint)
    void jsonIntegers() throws Exception {
        Object[][] cases = {{"1.0", 1L}, {"1e3", 1000L}, {"1E+3", 1000L}, {"10e-1", 1L}, {"1.5e1", 15L}, {"-0", 0L},
                {"-0.0", 0L}, {"0e5", 0L}, {"9007199254740993", 9007199254740993L},
                {"9223372036854775807", Long.MAX_VALUE}, {"1.5", -1L}, {"-1", -1L}, {"1e-1", -1L}, {"-10e-1", -1L},
                {"1.00000000000000000001", -1L}, {"9223372036854775808", -2L}, {"1e400", -2L},
                {"1e99999999999", -2L}, {"1e-99999999999", -1L}, {"0e99999999999", 0L}};
        for (Object[] c : cases) {
            assertEquals(c[1], JsonInt.nonNegative(Jose.decodeJson(((String) c[0]).getBytes())), (String) c[0]);
        }
        assertEquals(-1L, JsonInt.nonNegative("1"));
        assertEquals(-1L, JsonInt.nonNegative(null));
    }
}
