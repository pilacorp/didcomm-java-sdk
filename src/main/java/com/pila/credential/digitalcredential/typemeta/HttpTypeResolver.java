package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.digitalcredential.RedirectPolicy;
import com.pila.credential.digitalcredential.internal.BudgetCache;
import com.pila.credential.digitalcredential.internal.Origins;
import com.pila.credential.digitalcredential.internal.SafeFetch;
import com.pila.credential.digitalcredential.internal.Sri;
import com.pila.credential.digitalcredential.internal.Uris;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.function.Supplier;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/** Retrieves the document at an https {@code vct} (SD-JWT VC draft 19 §5.3.1). */
public final class HttpTypeResolver implements TypeResolver {
    private static final Duration MAX_LIFETIME = Duration.ofHours(24);
    private static final int MAX_CACHE_BYTES = 4 << 20;

    /**
     * @param trustedPublisherOrigins empty or null trusts every https publisher
     * @param redirects               null = same origin only
     * @param transport               null = the safe client; a supplied one is trusted as is
     */
    public record Config(List<String> trustedPublisherOrigins, RedirectPolicy redirects, BoundedHttp.Opener transport,
            boolean disableCache) {
        public static Config defaults() {
            return new Config(null, null, null, false);
        }
    }

    private final Origins trusted; // null = any
    private final SafeFetch.Limits limits;
    private final BoundedHttp.Opener transport;
    private final boolean noCache;
    private final BudgetCache<TypeRef, byte[]> cache = new BudgetCache<>(MAX_CACHE_BYTES);
    Supplier<Instant> now = Instant::now;

    public HttpTypeResolver() {
        this(Config.defaults());
    }

    public HttpTypeResolver(Config config) {
        List<String> origins = config.trustedPublisherOrigins();
        this.trusted = origins == null || origins.isEmpty() ? null
                : Origins.of(origins, "trustedPublisherOrigins", "leave trustedPublisherOrigins empty");
        RedirectPolicy redirects = config.redirects() == null ? RedirectPolicy.sameOrigin() : config.redirects();
        this.limits = new SafeFetch.Limits(Duration.ofSeconds(5), 3, DocumentReader.MAX_BYTES, false,
                redirects.rule(), false, MAX_LIFETIME);
        this.transport = config.transport();
        this.noCache = config.disableCache();
    }

    @Override
    public byte[] metadata(TypeRef ref) throws Exception {
        String vct = ref.vct();
        if (!Uris.valid(vct) || !Uris.parts(vct).fetchable(false) || vct.indexOf('#') >= 0) {
            throw new TypeMetadataException(Kind.NOT_FOUND,
                    "vct is not an https URL with a host, without userinfo or fragment");
        }
        if (trusted != null && !trusted.covers(Uris.parts(vct))) {
            throw new TypeMetadataException(Kind.NOT_FOUND, "the origin of vct is not in trustedPublisherOrigins");
        }
        Instant sent = now.get();
        BudgetCache.Entry<byte[]> hit = cache.get(ref, sent);
        if (hit != null) {
            return hit.value().clone();
        }
        SafeFetch.Fetched f;
        try {
            f = SafeFetch.get(transport, vct, List.of("application/json"), limits);
        } catch (BoundedHttp.StatusException e) {
            if (e.code() == 404) {
                throw new TypeMetadataException(Kind.NOT_FOUND, "the publisher answered 404");
            }
            throw e;
        }
        boolean pinned = !ref.integrity().isEmpty();
        // a pinned document is cached for good, but only once it matched
        if (!noCache && (!pinned || Sri.check(f.body(), ref.integrity()) == null)) {
            int size = 200 + vct.length() + ref.integrity().length() + f.body().length;
            cache.put(ref, f.body().clone(), sent, pinned ? null : sent.plus(f.fresh()), size, now.get());
        }
        return f.body();
    }
}
