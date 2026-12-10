package com.pila.credential.common.processor;

import com.apicatalog.jsonld.document.JsonDocument;
import com.pila.credential.common.processor.JsonLdLimitException.Kind;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.PinnedHttp;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bounded fetch and cache of remote @context documents (go-credential-sdk document_loader.go).
 * A document under verification names its own context URLs and canonicalization runs before the
 * signature check, so every limit here faces an unauthenticated caller.
 */
public final class RemoteContextLoader {

    /** Far above any published context (schema.org's is ~150 KB). */
    static final int MAX_CONTEXT_BYTES = 1 << 20;
    /** HTTP requests of one fetch: redirects and Link rel=alternate hops. */
    static final int MAX_CONTEXT_REQUESTS = 16;
    /** net/http's default: stops on the 10th redirect response ("stopped after 10 redirects"), so 9 are followed. */
    private static final int MAX_REDIRECTS = 9;
    private static final java.util.Set<Integer> REDIRECTS = java.util.Set.of(301, 302, 303, 307, 308);
    /** The cache holds bytes, so this bounds it to 64 MiB. */
    static final int MAX_CACHED_CONTEXTS = 64;

    /** Bounds one fetch: all its requests, each body included. Tests shorten it. */
    static volatile Duration fetchTimeout = Duration.ofSeconds(10);

    private static final HttpClient DEFAULT_CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER) // redirects are followed below, counted and address-checked per hop
            .proxy(java.net.http.HttpClient.Builder.NO_PROXY) // a proxy would resolve the host itself, past the address check
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private static final ScheduledExecutorService WATCHDOG = BoundedHttp.watchdog("jsonld-context-watchdog");

    private static volatile RemoteContextLoader current = new RemoteContextLoader(DEFAULT_CLIENT);

    record Fetched(byte[] raw, URI documentUrl) {
    }

    private final HttpClient client;
    final LinkedHashMap<String, Fetched> docs = new LinkedHashMap<>();

    RemoteContextLoader(HttpClient client) {
        this.client = client;
    }

    static RemoteContextLoader current() {
        return current;
    }

    /**
     * Replaces the process-wide client that fetches remote contexts and empties the cache. The
     * refusal of non-public addresses lives in the default client's path, so a client set here drops
     * it for every fetch in the process; whatever it connects through must do the filtering. The
     * time, size, scheme and request limits still apply. null restores the default.
     */
    public static void setHttpClient(HttpClient client) {
        if (client != null) BoundedHttp.requireNoRedirects(client); // redirects are followed by the loader, counted
        current = new RemoteContextLoader(client == null ? DEFAULT_CLIENT : client);
    }

    /** Fetch (or serve from cache) a context. Every failure is Kind.LOAD with the cause on the chain. */
    Fetched load(String url) throws JsonLdLimitException {
        synchronized (docs) {
            Fetched hit = docs.get(url);
            if (hit != null) return hit;
        }
        Fetched f;
        try {
            f = fetch(url);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw loadError(e);
        } catch (Exception e) {
            throw loadError(e);
        }
        synchronized (docs) {
            if (docs.size() >= MAX_CACHED_CONTEXTS) {
                // Evict rather than stop caching, so filling the cache once leaves later contexts cacheable.
                docs.remove(docs.keySet().iterator().next());
            }
            docs.put(url, f);
        }
        return f;
    }

    /** The cause stays off the text, which would tell the caller whether an address or port answered. */
    private static JsonLdLimitException loadError(Throwable cause) {
        return new JsonLdLimitException(Kind.LOAD, "remote context could not be loaded", cause);
    }

    private Fetched fetch(String rawUrl) throws Exception {
        URI uri = httpUri(rawUrl);
        long deadline = System.nanoTime() + fetchTimeout.toNanos();
        boolean checkAddress = client == DEFAULT_CLIENT;
        int redirects = 0;
        for (int requests = 1; ; requests++) {
            if (requests > MAX_CONTEXT_REQUESTS) {
                throw new JsonLdLimitException(Kind.REQUESTS, "context fetch made too many requests");
            }
            long left = deadline - System.nanoTime();
            if (left <= 0) throw new TimeoutException("context fetch timed out");
            Map<String, String> reqHeaders = Map.of("Accept", "application/ld+json, application/json;q=0.9");
            BoundedHttp.Reply res;
            if (checkAddress) {
                // connects to the address it checked itself: no DNS-rebinding window, no proxy
                try {
                    res = PinnedHttp.open(uri, reqHeaders, deadline);
                } catch (BoundedHttp.Failure f) {
                    if (f.kind() == BoundedHttp.Kind.ADDRESS_BLOCKED) {
                        throw new JsonLdLimitException(Kind.ADDRESS, "context address is not public");
                    }
                    if (f.kind() == BoundedHttp.Kind.TIMEOUT) throw new TimeoutException("context fetch timed out");
                    throw f;
                }
            } else {
                try {
                    res = BoundedHttp.jdk(client).open(uri, reqHeaders, deadline);
                } catch (BoundedHttp.Failure f) {
                    if (f.kind() == BoundedHttp.Kind.TIMEOUT) throw new TimeoutException("context fetch timed out");
                    throw f;
                }
            }
            try (InputStream in = res.body()) {
                // Go boundedTransport (document_loader.go:232-237): scheme-check every application/ld+json alternate
                // returned by ld.ParseLinkHeader(res.Header.Get("Link")).
                for (Map<String, String> link : parseAlternates(res.headers())) {
                    if ("application/ld+json".equals(link.get("type"))) httpTarget(uri, link.get("target"));
                }

                int status = res.status();
                // net/http follows 301, 302, 303, 307 and 308 with a Location, stopping on the 10th redirect; any other status is final
                if (REDIRECTS.contains(status) && res.headers().firstValue("location").isPresent()) {
                    if (++redirects > MAX_REDIRECTS) throw new IOException("stopped after " + (MAX_REDIRECTS + 1) + " redirects");
                    uri = httpTarget(uri, res.headers().firstValue("location").get());
                    continue;
                }
                if (status != 200) throw new IOException("status " + status);

                // json-gold: the first Link rel=alternate whose exact type is application/ld+json replaces a document
                // whose raw Content-Type is not application/json or application/<x>+json (parameters included)
                String type = res.headers().firstValue("content-type").orElse("");
                String alternate = firstAlternate(res.headers());
                if (!type.matches("application/(\\w*\\+)?json") && alternate != null) {
                    uri = httpTarget(uri, alternate);
                    continue;
                }
                // Any other type is parsed as JSON too (json-gold does the same); a non-JSON body fails the parse below.
                byte[] raw = readBounded(in, deadline);
                JsonDocument.of(new ByteArrayInputStream(raw)); // must parse
                return new Fetched(raw, uri);
            }
        }
    }

    private static byte[] readBounded(InputStream in, long deadline) throws IOException, TimeoutException {
        ScheduledFuture<?> stop = WATCHDOG.schedule(() -> {
            try {
                in.close();
            } catch (IOException ignored) {
                // closing is how a stalled read is interrupted
            }
        }, Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        try {
            byte[] body = in.readNBytes(MAX_CONTEXT_BYTES + 1);
            if (body.length > MAX_CONTEXT_BYTES) throw new IOException("context body exceeds " + MAX_CONTEXT_BYTES + " bytes");
            return body;
        } catch (IOException e) {
            if (System.nanoTime() - deadline >= 0) throw new TimeoutException("context fetch timed out");
            throw e;
        } finally {
            stop.cancel(false);
        }
    }

    private static URI httpUri(String raw) throws JsonLdLimitException {
        try {
            URI u = new URI(raw);
            var p = com.pila.credential.digitalcredential.internal.Uris.parts(u);
            if (p.host() != null && !p.host().isEmpty()
                    && ("http".equalsIgnoreCase(p.scheme()) || "https".equalsIgnoreCase(p.scheme()))) {
                return u;
            }
        } catch (URISyntaxException ignored) {
            // falls through to the refusal
        }
        throw new JsonLdLimitException(Kind.SCHEME, "context URL is not http or https");
    }

    private static URI httpTarget(URI base, String target) throws JsonLdLimitException {
        try {
            URI next = BoundedHttp.resolveLocation(base, target);
            if (next == null) throw new JsonLdLimitException(Kind.SCHEME, "context URL is not http or https");
            return httpUri(next.toString());
        } catch (IOException e) {
            throw new JsonLdLimitException(Kind.SCHEME, "context URL is not http or https");
        }
    }

    private static final Pattern SPLIT_ON_COMMA = Pattern.compile("(?:<[^>]*?>|\"[^\"]*?\"|[^,])+");
    private static final Pattern LINK_HEADER = Pattern.compile("^\\s*<([^>]*?)>\\s*(?:;\\s*(.*))?$", Pattern.DOTALL);
    private static final Pattern LINK_PARAMS = Pattern.compile("(.*?)=(?:(?:\"([^\"]*?)\")|([^\"]*?))\\s*(?:(?:;\\s*)|$)", Pattern.DOTALL);

    /**
     * json-gold {@code ParseLinkHeader} + {@code DefaultDocumentLoader}: reads {@code res.Header.Get("Link")}
     * (the first {@code Link} header), looks up exact {@code "alternate"}, and returns the first alternate's target
     * iff its exact {@code "type"} is {@code "application/ld+json"}.
     */
    private static String firstAlternate(HttpHeaders headers) {
        List<Map<String, String>> alts = parseAlternates(headers);
        if (alts.isEmpty()) return null;
        return "application/ld+json".equals(alts.get(0).get("type")) ? alts.get(0).get("target") : null;
    }

    private static List<Map<String, String>> parseAlternates(HttpHeaders headers) {
        String linkHeader = headers.firstValue("link").orElse("");
        if (linkHeader.isEmpty()) return List.of();
        List<Map<String, String>> out = new ArrayList<>();
        Matcher entries = SPLIT_ON_COMMA.matcher(linkHeader);
        while (entries.find()) {
            Matcher link = LINK_HEADER.matcher(entries.group());
            if (!link.find()) continue;
            Map<String, String> result = new LinkedHashMap<>();
            result.put("target", link.group(1));
            String params = link.group(2);
            if (params != null) {
                Matcher pm = LINK_PARAMS.matcher(params);
                while (pm.find()) {
                    String val = pm.group(2) != null && !pm.group(2).isEmpty() ? pm.group(2)
                            : (pm.group(3) != null ? pm.group(3) : "");
                    result.put(pm.group(1), val);
                }
            }
            if ("alternate".equals(result.get("rel"))) {
                out.add(result);
            }
        }
        return out;
    }

    // --- address check (table of go digitalcredential/internal/safehttp) ---

    private record Prefix(byte[] addr, int bits) {
        boolean contains(byte[] a) {
            if (a.length != addr.length) return false;
            for (int i = 0; i < bits; i++) {
                int mask = 0x80 >> (i % 8);
                if ((a[i / 8] & mask) != (addr[i / 8] & mask)) return false;
            }
            return true;
        }
    }

    /** IANA special-purpose entries that are not globally reachable, plus multicast and site-local. */
    private static final List<Prefix> NON_PUBLIC = List.of(
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
            "192.88.99.2/32", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
            "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
            "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32",
            "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"
    ).stream().map(p -> {
        try {
            int slash = p.indexOf('/');
            return new Prefix(InetAddress.getByName(p.substring(0, slash)).getAddress(), Integer.parseInt(p.substring(slash + 1)));
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }).toList();

    /** Whether ip may be connected to. An IPv6 address that carries an IPv4 address is judged by it. */
    public static boolean isPublic(InetAddress ip) {
        byte[] b = ip.getAddress();
        if (b.length == 16) {
            if (zeros(b, 0, 10) && b[10] == (byte) 0xff && b[11] == (byte) 0xff) b = java.util.Arrays.copyOfRange(b, 12, 16); // ::ffff:a.b.c.d
            else if (zeros(b, 0, 12)) b = java.util.Arrays.copyOfRange(b, 12, 16); // ::/96 IPv4-compatible
            else if (b[0] == 0 && b[1] == 0x64 && b[2] == (byte) 0xff && b[3] == (byte) 0x9b && zeros(b, 4, 12)) b = java.util.Arrays.copyOfRange(b, 12, 16); // NAT64
            else if (b[0] == 0x20 && b[1] == 0x02) b = java.util.Arrays.copyOfRange(b, 2, 6); // 6to4
        }
        for (Prefix p : NON_PUBLIC) if (p.contains(b)) return false;
        return true;
    }

    private static boolean zeros(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) if (b[i] != 0) return false;
        return true;
    }

    /**
     * Resolves the host and refuses if no resolved address is public. The request itself goes through
     * {@link PinnedHttp}, which resolves once and dials the allowed addresses in turn, so a DNS answer that
     * changes in between (rebinding) cannot redirect the connection, as with Go's {@code Dialer.Control}. A
     * client supplied with {@code setHttpClient} is trusted as is.
     */
    static void refuseNonPublic(URI uri) throws Exception {
        String host = com.pila.credential.digitalcredential.internal.Uris.parts(uri).host();
        if (host == null || host.isEmpty()) throw new JsonLdLimitException(Kind.ADDRESS, "context address is not public");
        for (InetAddress a : InetAddress.getAllByName(host)) {
            if (isPublic(a)) return;
        }
        throw new JsonLdLimitException(Kind.ADDRESS, "context address is not public");
    }
}
