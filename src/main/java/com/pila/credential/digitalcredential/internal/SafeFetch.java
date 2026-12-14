package com.pila.credential.digitalcredential.internal;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.BoundedHttp.Failure;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.common.util.PinnedHttp;
import com.pila.credential.jose.Jose;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiPredicate;

/**
 * Every retrieval of the SD-JWT VC code (Go {@code internal/safehttp} and {@code internal/httpcache}), on top of
 * {@link BoundedHttp}; the default transport is {@link PinnedHttp}, which refuses non-public addresses. Errors
 * never carry the URL.
 */
public final class SafeFetch {
    private SafeFetch() {
    }

    /**
     * @param follow         judged with the first URL and each redirect target; null follows any origin
     * @param anyContentType do not check the Content-Type
     * @param ceiling        the longest freshness reported
     */
    public record Limits(Duration timeout, int maxRedirects, int maxBytes, boolean allowHttp,
            BiPredicate<URI, URI> follow, boolean anyContentType, Duration ceiling) {
    }

    /** @param fresh how long the answer may be cached, counted from when the request was sent */
    public record Fetched(byte[] body, Duration fresh) {
    }

    public static Fetched get(BoundedHttp.Opener transport, String url, List<String> mediaTypes, Limits l)
            throws IOException, InterruptedException {
        BoundedHttp.Opener opener = transport != null ? transport : PinnedHttp::open;
        URI start;
        try {
            start = URI.create(url);
        } catch (RuntimeException e) {
            start = null;
        }
        if (start == null || !Uris.parts(start).fetchable(l.allowHttp())) {
            throw new IOException("safehttp: URL is not " + (l.allowHttp() ? "http or https" : "https")
                    + " with a host and no userinfo");
        }
        URI first = start;
        Duration[] fresh = {l.ceiling()};
        BoundedHttp.Opener measured = (uri, headers, deadline) -> {
            BoundedHttp.Reply reply = opener.open(uri, headers, deadline);
            Duration f = freshness(reply.headers(), l.ceiling());
            if (f.compareTo(fresh[0]) < 0) {
                fresh[0] = f;
            }
            return reply;
        };
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", String.join(", ", mediaTypes));
        headers.put("Accept-Encoding", "identity");
        BoundedHttp.Response res;
        try {
            res = BoundedHttp.get(measured, start, headers, l.timeout(), l.maxRedirects(), l.maxBytes(), uri -> {
                if (!Uris.parts(uri).fetchable(l.allowHttp())) {
                    throw new Failure(Kind.REDIRECT_TARGET_NOT_ALLOWED, "redirect target is not allowed");
                }
                if (!uri.equals(first) && l.follow() != null && !l.follow().test(first, uri)) {
                    throw new Failure(Kind.REDIRECT_NOT_ALLOWED, "redirect refused");
                }
            });
        } catch (Failure e) {
            throw e;
        } catch (java.net.SocketException | java.net.UnknownHostException | javax.net.ssl.SSLException e) {
            String m = String.valueOf(e.getMessage());
            throw new IOException("safehttp: Get: " + Jose.quote(m), e);
        } catch (IOException e) {
            throw new IOException("safehttp: Get: request failed", e);
        }
        if (res.status() / 100 != 2) {
            throw new BoundedHttp.StatusException(res.status());
        }
        if (!l.anyContentType()) {
            String type = BoundedHttp.mediaType(res.headers().firstValue("content-type").orElse("")); // Go mime.ParseMediaType
            if (type == null || mediaTypes.stream().noneMatch(type::equalsIgnoreCase)) {
                throw new Failure(Kind.CONTENT_TYPE_NOT_ACCEPTED,
                        "safehttp: content type is not " + String.join(" or ", mediaTypes));
            }
        }
        return new Fetched(res.body(), fresh[0]);
    }

    /** RFC 9111 freshness of a response: zero when it must not be cached. */
    public static Duration freshness(HttpHeaders h, Duration ceiling) {
        String cc = String.join(",", h.allValues("cache-control"));
        if (cc.indexOf('"') >= 0) {
            return Duration.ZERO;
        }
        for (String v : h.allValues("vary")) {
            for (String m : v.split(",")) {
                m = m.trim();
                if (!m.isEmpty() && !m.equalsIgnoreCase("Accept") && !m.equalsIgnoreCase("Accept-Encoding")) {
                    return Duration.ZERO;
                }
            }
        }
        long maxAge = 0;
        boolean seen = false;
        for (String d : cc.split(",")) {
            String[] kv = d.trim().split("=", 2);
            if (kv[0].equalsIgnoreCase("no-store") || kv[0].equalsIgnoreCase("no-cache")) {
                return Duration.ZERO;
            }
            if (kv[0].equalsIgnoreCase("max-age")) {
                long n = deltaSeconds(kv.length > 1 ? kv[1] : "");
                if (seen || n < 0) {
                    return Duration.ZERO;
                }
                maxAge = n;
                seen = true;
            }
        }
        long age = deltaSeconds(h.firstValue("age").orElse("").split(",", 2)[0].trim());
        if (age > 0) {
            maxAge -= age;
        }
        if (maxAge <= 0) {
            return Duration.ZERO;
        }
        Duration f = Duration.ofSeconds(maxAge);
        return f.compareTo(ceiling) < 0 ? f : ceiling;
    }

    private static long deltaSeconds(String s) {
        if (!s.matches("[0-9]+")) {
            return -1;
        }
        long limit = 1L << 31;
        return s.length() > 18 ? limit : Math.min(Long.parseLong(s), limit);
    }
}
