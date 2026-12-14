package com.pila.credential.digitalcredential.issuermeta;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.digitalcredential.RedirectPolicy;
import com.pila.credential.digitalcredential.internal.BudgetCache;
import com.pila.credential.digitalcredential.internal.Origins;
import com.pila.credential.digitalcredential.internal.SafeFetch;
import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.IssuerNotSupportedException;
import com.pila.credential.digitalcredential.issuerkey.NoUsableKeyException;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jwk;

import java.io.IOException;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * JWT VC Issuer Metadata (SD-JWT VC draft 19 §4) for an https {@code iss}. Retrieval failures are
 * {@link BoundedHttp.Failure} / {@link BoundedHttp.StatusException}; a bad document is
 * {@link NoUsableKeyException}. Failures are never cached.
 */
public final class IssuerMetadataResolver implements IssuerKeyResolver {
    private static final String WELL_KNOWN = "/.well-known/jwt-vc-issuer";
    private static final Duration MAX_LIFETIME = Duration.ofHours(24);
    private static final int MAX_CACHE_BYTES = 4 << 20;

    /**
     * @param trustedIssuerOrigins empty or null trusts every https issuer
     * @param redirects            null = same origin only
     * @param transport            null = the safe client; a supplied one is trusted as is
     */
    public record Config(List<String> trustedIssuerOrigins, RedirectPolicy redirects, BoundedHttp.Opener transport,
            boolean disableCache) {
        public static Config defaults() {
            return new Config(null, null, null, false);
        }
    }

    private final Origins trusted; // null = any
    private final SafeFetch.Limits limits;
    private final BoundedHttp.Opener transport;
    private final boolean noCache;
    private final BudgetCache<String, List<IssuerKey>> cache = new BudgetCache<>(MAX_CACHE_BYTES);
    Supplier<Instant> now = Instant::now;

    public IssuerMetadataResolver() {
        this(Config.defaults());
    }

    public IssuerMetadataResolver(Config config) {
        List<String> origins = config.trustedIssuerOrigins();
        this.trusted = origins == null || origins.isEmpty() ? null
                : Origins.of(origins, "trustedIssuerOrigins", "leave trustedIssuerOrigins empty");
        RedirectPolicy redirects = config.redirects() == null ? RedirectPolicy.sameOrigin() : config.redirects();
        this.limits = new SafeFetch.Limits(Duration.ofSeconds(5), 3, 64 << 10, false, redirects.rule(), false,
                MAX_LIFETIME);
        this.transport = config.transport();
        this.noCache = config.disableCache();
    }

    @Override
    public List<IssuerKey> keys(String iss) throws Exception {
        if (iss == null || iss.isEmpty()) {
            throw new IssuerNotSupportedException("issuermeta: the credential has no iss");
        }
        String url = metadataUrl(iss);
        if (trusted != null && !trusted.covers(Uris.parts(iss))) {
            throw new IssuerNotSupportedException("issuermeta: the origin of iss is not in trustedIssuerOrigins");
        }
        Instant sent = now.get();
        BudgetCache.Entry<List<IssuerKey>> hit = cache.get(iss, sent);
        if (hit != null) {
            return hit.value();
        }
        SafeFetch.Fetched meta = fetch(url, List.of("application/json"));
        Instant expires = sent.plus(meta.fresh());
        Map<String, Object> doc = object(meta.body(), "the issuer metadata");
        if (!(doc.get("issuer") instanceof String issuer)) {
            throw fault("the issuer metadata has no string issuer");
        }
        if (!issuer.equals(iss)) {
            throw fault("the issuer metadata names another issuer than the credential's iss");
        }
        if (doc.containsKey("jwks") == doc.containsKey("jwks_uri")) {
            throw fault("the issuer metadata needs exactly one of jwks and jwks_uri");
        }
        Map<?, ?> set;
        if (doc.containsKey("jwks")) {
            if (!(doc.get("jwks") instanceof Map<?, ?> m)) {
                throw fault("jwks is not a JSON object");
            }
            set = m;
        } else {
            if (!(doc.get("jwks_uri") instanceof String uri) || !Uris.valid(uri) || !Uris.parts(uri).fetchable(false)) {
                throw fault("jwks_uri is not an https URL with a host and no userinfo");
            }
            Instant sentSet = now.get();
            SafeFetch.Fetched f = fetch(uri, List.of("application/jwk-set+json", "application/json"));
            if (sentSet.plus(f.fresh()).isBefore(expires)) {
                expires = sentSet.plus(f.fresh());
            }
            set = object(f.body(), "the JWK Set");
        }
        List<IssuerKey> keys = signingKeys(set);
        if (!noCache) {
            int size = 222 + iss.length() + keys.stream().mapToInt(k -> 250 + (k.kid() == null ? 0 : k.kid().length())).sum();
            cache.put(iss, keys, sent, expires, size, now.get());
        }
        return keys;
    }

    private SafeFetch.Fetched fetch(String url, List<String> types) throws IOException, InterruptedException {
        return SafeFetch.get(transport, url, types, limits);
    }

    /** Where the metadata of {@code iss} lives: the well-known name goes between host and path. */
    public static String metadataUrl(String iss) throws IssuerNotSupportedException {
        if (!Uris.valid(iss)) {
            throw new IssuerNotSupportedException("issuermeta: iss is not a URI (RFC 3986)");
        }
        Uris.Parts p = Uris.parts(iss);
        if (!p.fetchable(false)) {
            throw new IssuerNotSupportedException("issuermeta: iss is not an https URL with a host and no userinfo");
        }
        if (iss.indexOf('?') >= 0 || iss.indexOf('#') >= 0) {
            throw new IssuerNotSupportedException("issuermeta: iss has a query or fragment");
        }
        for (String s : percentDecode(p.path()).split("[/\\\\]")) {
            int semi = s.indexOf(';');
            if (semi >= 0) {
                s = s.substring(0, semi);
            }
            if (s.equals(".") || s.equals("..")) {
                throw new IssuerNotSupportedException("issuermeta: the path of iss has a dot-segment");
            }
        }
        String rest = iss.substring(iss.indexOf("://") + 3);
        int slash = rest.indexOf('/');
        String authority = slash < 0 ? rest : rest.substring(0, slash);
        String path = slash < 0 ? "" : rest.substring(slash).replaceAll("/+$", "");
        return "https://" + authority + WELL_KNOWN + path;
    }

    /** Once, as Go's url.URL.Path; only the ASCII results matter to the dot-segment test. */
    private static String percentDecode(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') {
                c = (char) Integer.parseInt(s.substring(i + 1, i + 3), 16);
                i += 2;
            }
            b.append(c);
        }
        return b.toString();
    }

    private static Map<String, Object> object(byte[] body, String what) throws NoUsableKeyException {
        try {
            return Jose.decodeJsonObject(body);
        } catch (JoseException e) {
            throw fault(what + " is not a JSON object: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static List<IssuerKey> signingKeys(Map<?, ?> set) throws NoUsableKeyException {
        if (!(set.get("keys") instanceof List<?> elements)) {
            throw fault("the JWK Set has no keys array");
        }
        List<IssuerKey> keys = new ArrayList<>();
        for (Object e : elements) {
            if (!(e instanceof Map<?, ?>)) {
                throw fault("the JWK Set holds an element that is not a JWK object");
            }
            Map<String, Object> m = (Map<String, Object>) e;
            if (m.containsKey("kid") && !(m.get("kid") instanceof String)) {
                continue;
            }
            PublicKey pub;
            String alg;
            try {
                pub = Jwk.toPublicKey(m);
                alg = Jwk.alg(pub);
            } catch (JoseException x) {
                continue;
            }
            if (m.containsKey("use") && !"sig".equals(m.get("use"))
                    || m.containsKey("alg") && !alg.equals(m.get("alg"))
                    || m.containsKey("key_ops") && !(m.get("key_ops") instanceof List<?> ops && ops.contains("verify"))) {
                continue;
            }
            keys.add(new IssuerKey(m.get("kid") instanceof String kid ? kid : "", pub));
        }
        return List.copyOf(keys);
    }

    private static NoUsableKeyException fault(String message) {
        return new NoUsableKeyException("issuermeta: " + message);
    }
}
