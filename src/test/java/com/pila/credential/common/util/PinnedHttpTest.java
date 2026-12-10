package com.pila.credential.common.util;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.common.util.BoundedHttp.Failure;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** S6': the request goes to the address that was checked, with a real HTTP/1.1 reader on top. */
class PinnedHttpTest {
    private static final long SEC = 1_000_000_000L;

    HttpServer server(java.util.function.Consumer<com.sun.net.httpserver.HttpExchange> h) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.createContext("/", ex -> {
            h.accept(ex);
            ex.close();
        });
        s.start();
        return s;
    }

    static String read(BoundedHttp.Reply r) throws Exception {
        try (r) {
            return new String(r.body().readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void readsContentLengthAndChunkedBodies() throws Exception {
        HttpServer s = server(ex -> {
            try {
                boolean chunked = ex.getRequestURI().getPath().equals("/chunked");
                ex.getResponseHeaders().add("X-A", "1");
                ex.sendResponseHeaders(200, chunked ? 0 : 5);
                ex.getResponseBody().write("hello".getBytes());
                if (chunked) ex.getResponseBody().write(" world".getBytes());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        try {
            String base = "http://localhost:" + s.getAddress().getPort();
            long deadline = System.nanoTime() + 5 * SEC;
            var r = PinnedHttp.open(URI.create(base + "/plain"), Map.of("Accept", "x"), deadline, a -> a.isLoopbackAddress());
            assertEquals(200, r.status());
            assertEquals("1", r.headers().firstValue("x-a").orElseThrow());
            assertEquals("hello", read(r));
            assertEquals("hello world", read(PinnedHttp.open(URI.create(base + "/chunked"), Map.of(), deadline,
                    a -> a.isLoopbackAddress())));
        } finally {
            s.stop(0);
        }
    }

    @Test
    void refusesWhenAnyAnswerIsNotAllowed() throws Exception {
        HttpServer s = server(ex -> { });
        try {
            var e = assertThrows(Failure.class, () -> PinnedHttp.open(
                    URI.create("http://127.0.0.1:" + s.getAddress().getPort() + "/"), Map.of(),
                    System.nanoTime() + 5 * SEC)); // default rule: loopback is not globally reachable
            assertEquals(Kind.ADDRESS_BLOCKED, e.kind());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void deadlineCoversAStalledBody() throws Exception {
        HttpServer s = server(ex -> {
            try {
                ex.sendResponseHeaders(200, 100);
                ex.getResponseBody().write(new byte[25]);
                ex.getResponseBody().flush();
                Thread.sleep(6000);
            } catch (Exception ignored) {
                // test over
            }
        });
        try {
            long t0 = System.nanoTime();
            var r = PinnedHttp.open(URI.create("http://127.0.0.1:" + s.getAddress().getPort() + "/"), Map.of(),
                    System.nanoTime() + SEC, a -> true);
            assertThrows(java.io.IOException.class, () -> read(r));
            assertTrue((System.nanoTime() - t0) / 1e9 < 4);
        } finally {
            s.stop(0);
        }
    }

    /** Serves one canned response on a raw socket and returns the request line it saw. */
    static String rawServe(String response, java.util.function.Consumer<Integer> portSink, java.util.concurrent.atomic.AtomicReference<String> requestLine)
            throws Exception {
        java.net.ServerSocket ss = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        portSink.accept(ss.getLocalPort());
        Thread t = new Thread(() -> {
            try (java.net.Socket c = ss.accept()) {
                var in = new java.io.BufferedReader(new java.io.InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8));
                requestLine.set(in.readLine());
                for (String l; (l = in.readLine()) != null && !l.isEmpty(); ) { /* skip headers */ }
                c.getOutputStream().write(response.getBytes(StandardCharsets.UTF_8));
                c.getOutputStream().flush();
            } catch (Exception ignored) {
                // test over
            } finally {
                try { ss.close(); } catch (Exception ignored) { /* closed */ }
            }
        });
        t.setDaemon(true);
        t.start();
        return "ok";
    }

    @Test
    void skipsInterimResponsesAndEncodesNonAsciiPath() throws Exception {
        int[] port = new int[1];
        var line = new java.util.concurrent.atomic.AtomicReference<String>();
        rawServe("HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", p -> port[0] = p, line);
        var r = PinnedHttp.open(URI.create("http://127.0.0.1:" + port[0] + "/ctx/\u00e9.jsonld?q=\u00e9"), Map.of(),
                System.nanoTime() + 5 * SEC, a -> true);
        assertEquals(200, r.status());
        assertEquals("{}", read(r));
        assertEquals("GET /ctx/%C3%A9.jsonld?q=%C3%A9 HTTP/1.1", line.get());
    }

    private static String served(String response) throws Exception {
        int[] port = new int[1];
        rawServe(response, p -> port[0] = p, new java.util.concurrent.atomic.AtomicReference<>());
        var r = PinnedHttp.open(URI.create("http://127.0.0.1:" + port[0] + "/"), Map.of(), System.nanoTime() + 5 * SEC,
                a -> true);
        return read(r);
    }

    /** Go net/http: a chunk size is 1..16 hex digits (CRLF required), Content-Length is one plain number. */
    @Test
    void framingIsAsStrictAsGo() throws Exception {
        String head = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
        assertEquals("abc", served(head + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"));
        assertEquals("abc", served(head + "Transfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\n\r\n"));
        assertEquals("abc", served(head + "Transfer-Encoding: chunked\r\n\r\n0000000000000003\r\nabc\r\n0\r\n\r\n")); // 16 hex digits ok in Go parseHexUint
        for (String size : new String[] {"-5", "-1", "+7", "0x3", " 3", "", "00000000000000003"}) { // 17 hex digits refused
            assertThrows(java.io.IOException.class,
                    () -> served(head + "Transfer-Encoding: chunked\r\n\r\n" + size + "\r\nabc\r\n0\r\n\r\n"), size);
        }
        // bare LF on chunk header line and missing CRLF after chunk data are refused by Go readChunkLine / checkEnd
        assertThrows(java.io.IOException.class,
                () -> served(head + "Transfer-Encoding: chunked\r\n\r\n3\nabc\r\n0\r\n\r\n"));
        assertThrows(java.io.IOException.class,
                () -> served(head + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\n0\r\n\r\n"));
        assertThrows(java.io.IOException.class,
                () -> served(head + "Transfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n"));
        assertEquals("abc", served(head + "Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc")); // equal values are one
        for (String cl : new String[] {"Content-Length: 5, 6\r\n", "Content-Length: +2\r\n", "Content-Length: -1\r\n",
            "Content-Length: 2\r\nContent-Length: 7\r\n", "Content-Length: x\r\n"}) { // was: read to EOF or truncated
            assertThrows(java.io.IOException.class, () -> served(head + cl + "\r\nabc+2"), cl);
        }
    }

    /** Go's dialer refuses a non-public address per attempt and tries the next one. */
    @Test
    void usesTheAddressesThatAreAllowed() throws Exception {
        HttpServer s = server(ex -> {
            try {
                ex.sendResponseHeaders(204, -1);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        try {
            // "localhost" may answer ::1 as well as 127.0.0.1; only the IPv4 one is allowed here
            var r = PinnedHttp.open(URI.create("http://localhost:" + s.getAddress().getPort() + "/"), Map.of(),
                    System.nanoTime() + 5 * SEC, a -> a instanceof java.net.Inet4Address);
            assertEquals(204, r.status());
            r.close();
        } finally {
            s.stop(0);
        }
    }

    /** mime.ParseMediaType: lower-cased type, an error for a bare parameter, a repeated one, trailing junk. */
    @Test
    void mediaTypeIsReadLikeGo() {
        assertEquals("application/json", BoundedHttp.mediaType("application/json"));
        assertEquals("application/json", BoundedHttp.mediaType("APPLICATION/JSON ; charset=utf-8"));
        assertEquals("application/json", BoundedHttp.mediaType("application/json; a=1; a=1"));
        assertEquals("application/json", BoundedHttp.mediaType("application/json; a=\"x y\";"));
        assertEquals("application/json", BoundedHttp.mediaType("application/json; a=\"b\\qc\"; a=\"b\\qc\""));
        assertEquals("application/json", BoundedHttp.mediaType("application/json; a=\"b\\\"c\"; a=\"b\\\"c\""));
        assertEquals("application/json", BoundedHttp.mediaType("application/json\u00a0"));
        assertEquals("application/json", BoundedHttp.mediaType("application/json; a=1\u00a0"));
        assertEquals("application/jwk+json", BoundedHttp.mediaType("application/jw\u212A+json")); // Go lower-cases U+212A to k
        for (String bad : new String[] {"", "application/json; charset", "application/json; a=1; a=2", "application/json;;",
            "text/html, x", "application/json; a=\"x", "application/js\u00f6n", "application/json; a=", "/json",
            "application/json; a=\"b\\qc\"; a=\"bqc\"", "application/json; a=\"b\rc\"", "application/json; a=\"b\nc\""}) {
            assertNull(BoundedHttp.mediaType(bad), bad);
        }
    }

    /** A spent deadline is a Failure(TIMEOUT) from connect() too, not a raw SocketTimeoutException. */
    @Test
    void connectUnderASpentDeadlineIsATimeoutFailure() {
        var e = assertThrows(Failure.class, () -> PinnedHttp.open(URI.create("http://127.0.0.1:9/"), Map.of(),
                System.nanoTime() - 1, a -> true));
        assertEquals(Kind.TIMEOUT, e.kind());
    }

    @Test
    void locationIsPercentEncodedAndBlankIsNotFollowed() throws Exception {
        URI base = URI.create("https://h.example/1.0/identifiers/did:x");
        assertEquals("https://h.example/a%20b", BoundedHttp.resolveLocation(base, "/a b").toString());
        assertEquals("https://h.example/a%7Cb%7Bc%7D%5E", BoundedHttp.resolveLocation(base, "/a|b{c}^").toString());
        // header bytes arrive one char per byte: UTF-8 bytes C3 A9 stay %C3%A9, a lone Latin-1 byte E9 stays %E9
        assertEquals("https://h.example/ctx/%C3%A9.jsonld", BoundedHttp.resolveLocation(base, "/ctx/\u00c3\u00a9.jsonld").toString());
        assertEquals("https://h.example/ctx/%E9.jsonld", BoundedHttp.resolveLocation(base, "/ctx/\u00e9.jsonld").toString());
        assertEquals("https://h.example/x%20y", BoundedHttp.resolveLocation(base, "/x%20y").toString()); // kept as is
        assertNull(BoundedHttp.resolveLocation(base, ""));
        assertNull(BoundedHttp.resolveLocation(base, "  "));
    }

    // DI-196: the context loader's default path never consults a proxy
    @Test
    void ignoresTheConfiguredHttpProxy() throws Exception {
        java.util.concurrent.atomic.AtomicInteger proxied = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer proxy = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        proxy.createContext("/", x -> {
            proxied.incrementAndGet();
            x.sendResponseHeaders(502, -1);
            x.close();
        });
        HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        target.createContext("/", x -> {
            x.sendResponseHeaders(204, -1);
            x.close();
        });
        proxy.start();
        target.start();
        String[] keys = {"http.proxyHost", "http.proxyPort", "http.nonProxyHosts"};
        String[] old = java.util.Arrays.stream(keys).map(System::getProperty).toArray(String[]::new);
        try {
            System.setProperty(keys[0], "127.0.0.1");
            System.setProperty(keys[1], String.valueOf(proxy.getAddress().getPort()));
            System.setProperty(keys[2], "");
            URI uri = URI.create("http://127.0.0.1:" + target.getAddress().getPort() + "/c");
            var reply = PinnedHttp.open(uri, Map.of(), System.nanoTime() + 5_000_000_000L, a -> true);
            assertEquals(204, reply.status());
            reply.body().close();
            assertEquals(0, proxied.get());
        } finally {
            for (int i = 0; i < keys.length; i++) {
                if (old[i] == null) {
                    System.clearProperty(keys[i]);
                } else {
                    System.setProperty(keys[i], old[i]);
                }
            }
            proxy.stop(0);
            target.stop(0);
        }
    }
}
