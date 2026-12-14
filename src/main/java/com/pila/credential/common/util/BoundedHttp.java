package com.pila.credential.common.util;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * A GET that is bounded as a whole, like Go's {@code http.Client{Timeout}}: one deadline covers connecting,
 * every redirect hop and the body (the JDK's {@code HttpRequest.timeout} stops at the response headers, so a
 * server that sends headers and then drips the body would block forever). The client must not follow
 * redirects itself ({@code Redirect.NEVER}): they are followed here, counted, and each target is vetted.
 */
public final class BoundedHttp {
    public enum Kind { TIMEOUT, TOO_MANY_REDIRECTS, BODY_TOO_LARGE, REDIRECT_NOT_ALLOWED, REDIRECT_TARGET_NOT_ALLOWED,
        CONTENT_TYPE_NOT_ACCEPTED, ADDRESS_BLOCKED }

    /** A refusal of the exchange, told apart by {@link #kind()}. */
    public static class Failure extends IOException {
        private final Kind kind;

        public Failure(Kind kind, String message) {
            super(message);
            this.kind = kind;
        }

        public Kind kind() {
            return kind;
        }
    }

    /** The server answered with a status the caller treats as an error. */
    public static class StatusException extends IOException {
        private final int code;

        public StatusException(int code) {
            super("unexpected status " + code);
            this.code = code;
        }

        public int code() {
            return code;
        }
    }

    /** Vets a URI before a request is sent to it (the first one and every redirect target). */
    @FunctionalInterface
    public interface UriGuard {
        void check(URI uri) throws IOException;
    }

    public record Response(int status, HttpHeaders headers, byte[] body) {
    }

    /** An open response: status, headers and a body stream; closing it releases the connection. */
    public record Reply(int status, HttpHeaders headers, InputStream body) implements java.io.Closeable {
        @Override
        public void close() throws IOException {
            body.close();
        }
    }

    /** Sends one GET and returns when the headers are in; the deadline is a System.nanoTime() value. */
    @FunctionalInterface
    public interface Opener {
        Reply open(URI uri, Map<String, String> headers, long deadlineNanos) throws IOException, InterruptedException;
    }

    /**
     * The JDK client as an Opener (it resolves the host itself on connect).
     *
     * @throws IllegalArgumentException if the client follows redirects itself: the redirect rules (origin, https,
     *         count) are applied here, hop by hop, and a client that follows would skip them (Go wraps the
     *         {@code CheckRedirect} of any client in {@code safehttp.Get})
     */
    public static Opener jdk(HttpClient client) {
        requireNoRedirects(client);
        return (uri, headers, deadline) -> {
            long left = deadline - System.nanoTime();
            if (left <= 0) {
                throw new Failure(Kind.TIMEOUT, "request timed out");
            }
            HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofNanos(left)).GET();
            headers.forEach(b::header);
            try {
                HttpResponse<InputStream> res = client.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
                return new Reply(res.statusCode(), res.headers(), res.body());
            } catch (java.net.http.HttpTimeoutException e) {
                throw new Failure(Kind.TIMEOUT, "request timed out");
            }
        };
    }

    /** For setters that keep a client for later: fail where it is handed over, not at the first request. */
    public static void requireNoRedirects(HttpClient client) {
        if (client.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("the HttpClient must not follow redirects: use Redirect.NEVER");
        }
    }

    private static final Set<Integer> REDIRECTS = Set.of(301, 302, 303, 307, 308);
    private static final ScheduledExecutorService WATCHDOG = watchdog("bounded-http-watchdog");

    /** A daemon timer whose cancelled tasks leave the queue at once (not at their deadline). */
    public static ScheduledExecutorService watchdog(String name) {
        java.util.concurrent.ScheduledThreadPoolExecutor ex = new java.util.concurrent.ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        });
        ex.setRemoveOnCancelPolicy(true);
        return ex;
    }

    /**
     * Resolves a {@code Location} like Go's {@code url.Parse}+{@code ResolveReference}: characters illegal in a
     * URI (space, | { } ^ ` < > " \\ and every byte above 0x7e, byte for byte) are percent-encoded, existing {@code %XX}
     * stay. Returns null for a blank value (the caller then keeps the 3xx as the answer).
     */
    public static URI resolveLocation(URI base, String location) throws Failure {
        if (location == null || location.isBlank()) {
            return null;
        }
        StringBuilder b = new StringBuilder();
        for (char ch : location.strip().toCharArray()) {
            if (ch > 0xff) { // not from a byte-per-char header: encode the code point as UTF-8
                for (byte x : String.valueOf(ch).getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
                    b.append('%').append(String.format("%02X", x & 0xff));
                }
            } else if (ch <= 0x20 || ch >= 0x7f || "\"<>\\^`{|}".indexOf(ch) >= 0) {
                // a header char is one byte (HTTP/1.1, ISO-8859-1): each byte is escaped as it arrived, like Go
                b.append('%').append(String.format("%02X", (int) ch));
            } else {
                b.append(ch);
            }
        }
        try {
            return base.resolve(new URI(b.toString()));
        } catch (java.net.URISyntaxException e) {
            throw new Failure(Kind.REDIRECT_TARGET_NOT_ALLOWED, "redirect target is not a valid URL");
        }
    }

    private BoundedHttp() {
    }

    /**
     * What Go's net/http does with {@code user:pass@} in a URL: an "Authorization: Basic ..." value (the JDK client
     * drops the userinfo), or null when there is none. When userinfo has no colon ({@code user@} or {@code @}), Go's
     * {@code SetBasicAuth(username, password)} appends {@code ":"} (empty password).
     */
    public static String basicAuth(URI uri) {
        String info = uri.getUserInfo(); // percent-decoded, like url.Userinfo
        if (info == null) {
            return null;
        }
        if (info.indexOf(':') < 0) {
            info = info + ":";
        }
        return "Basic " + java.util.Base64.getEncoder()
                .encodeToString(info.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /**
     * The media type of a Content-Type value as Go's {@code mime.ParseMediaType} reads it (lower-cased, parameters
     * dropped), or null where Go returns an error: no or malformed type, a parameter without a value, a repeated
     * parameter with another value, trailing junk. RFC 2231 continuations ({@code name*0=}) are not merged.
     */
    public static String mediaType(String v) {
        if (v == null) return null;
        int semi = v.indexOf(';');
        String base = semi < 0 ? v : v.substring(0, semi);
        String type = trimSpace(base.toLowerCase(java.util.Locale.ROOT));
        int slash = type.indexOf('/');
        if (slash < 0 ? !token(type) : !(token(type.substring(0, slash)) && token(type.substring(slash + 1)))) return null;
        String rest = semi < 0 ? "" : v.substring(semi);
        Map<String, String> params = new java.util.HashMap<>();
        while (true) {
            rest = trimLeft(rest);
            if (rest.isEmpty()) return type;
            if (rest.charAt(0) != ';') return null;
            String r = trimLeft(rest.substring(1));
            int k = 0;
            while (k < r.length() && tokenChar(r.charAt(k))) k++;
            String key = r.substring(0, k).toLowerCase(java.util.Locale.ROOT);
            r = trimLeft(r.substring(k));
            if (key.isEmpty() || r.isEmpty() || r.charAt(0) != '=') {
                // Go: strings.TrimSpace(rest) == ";" (one trailing semicolon only; ";;" is an error)
                return key.isEmpty() && trimSpace(rest).equals(";") ? type : null;
            }
            r = trimLeft(r.substring(1));
            String value;
            if (!r.isEmpty() && r.charAt(0) == '"') {
                StringBuilder b = new StringBuilder();
                int i = 1;
                for (; i < r.length(); i++) {
                    char c = r.charAt(i);
                    if (c == '"') {
                        break;
                    }
                    // Go consumeValue: a backslash only escapes RFC 2045 tspecials; otherwise it is literal (MSIE rule)
                    if (c == '\\' && i + 1 < r.length() && tspecial(r.charAt(i + 1))) {
                        b.append(r.charAt(++i));
                        continue;
                    }
                    if (c == '\r' || c == '\n') {
                        return null;
                    }
                    b.append(c);
                }
                if (i >= r.length()) return null; // unterminated quote
                value = b.toString();
                r = r.substring(i + 1);
            } else {
                int e = 0;
                while (e < r.length() && tokenChar(r.charAt(e))) e++;
                if (e == 0) return null;
                value = r.substring(0, e);
                r = r.substring(e);
            }
            String old = params.put(key, value);
            if (old != null && !old.equals(value)) return null; // Go allows a repeat only with the same value
            rest = r;
        }
    }

    private static boolean token(String s) {
        return !s.isEmpty() && s.chars().allMatch(c -> tokenChar((char) c));
    }

    private static boolean tspecial(char c) {
        return c < 0x80 && "()<>@,;:\\\"/[]?=".indexOf(c) >= 0;
    }

    private static boolean tokenChar(char c) {
        return c > 0x20 && c < 0x7f && !tspecial(c);
    }

    private static boolean goSpace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '\u0085';
    }

    private static String trimLeft(String s) {
        int i = 0;
        while (i < s.length() && goSpace(s.charAt(i))) i++;
        return s.substring(i);
    }

    private static String trimSpace(String s) {
        int i = 0;
        int j = s.length();
        while (i < j && goSpace(s.charAt(i))) i++;
        while (j > i && goSpace(s.charAt(j - 1))) j--;
        return s.substring(i, j);
    }

    /**
     * @param guard called with every URI before it is requested; throws to refuse it (may be null)
     * @return the final response; its body is read only for a 2xx status, so an error page costs nothing
     */
    public static Response get(HttpClient client, URI uri, Map<String, String> headers, Duration total,
            int maxRedirects, int maxBytes, UriGuard guard) throws IOException, InterruptedException {
        return get(jdk(client), uri, headers, total, maxRedirects, maxBytes, guard);
    }

    public static Response get(Opener opener, URI uri, Map<String, String> headers, Duration total,
            int maxRedirects, int maxBytes, UriGuard guard) throws IOException, InterruptedException {
        long deadline = System.nanoTime() + total.toNanos();
        for (int hops = 0; ; hops++) {
            if (guard != null) {
                guard.check(uri);
            }
            try (Reply res = opener.open(uri, headers, deadline)) {
                int status = res.status();
                URI next = REDIRECTS.contains(status)
                        ? resolveLocation(uri, res.headers().firstValue("location").orElse(null)) : null;
                if (next != null) {
                    if (hops >= maxRedirects) {
                        throw new Failure(Kind.TOO_MANY_REDIRECTS, "stopped after " + maxRedirects + " redirects");
                    }
                    uri = next;
                    continue;
                }
                byte[] body = status / 100 == 2 ? readBounded(res.body(), deadline, maxBytes) : new byte[0];
                return new Response(status, res.headers(), body);
            }
        }
    }

    /** Reads at most {@code maxBytes} before {@code deadline} (a System.nanoTime() value); closes the stream to stop a stall. */
    public static byte[] readBounded(InputStream in, long deadline, int maxBytes) throws IOException {
        ScheduledFuture<?> stop = WATCHDOG.schedule(() -> {
            try {
                in.close();
            } catch (IOException ignored) {
                // closing is how a stalled read is interrupted
            }
        }, Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        try {
            byte[] body = in.readNBytes(maxBytes == Integer.MAX_VALUE ? maxBytes : maxBytes + 1);
            if (body.length > maxBytes) {
                throw new Failure(Kind.BODY_TOO_LARGE, "body exceeds " + maxBytes + " bytes");
            }
            return body;
        } catch (Failure e) {
            throw e;
        } catch (IOException e) {
            if (System.nanoTime() - deadline >= 0) {
                throw new Failure(Kind.TIMEOUT, "request timed out");
            }
            throw e;
        } finally {
            stop.cancel(false);
        }
    }
}
