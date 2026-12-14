package com.pila.credential.digitalcredential.statuslist;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.digitalcredential.internal.BudgetCache;
import com.pila.credential.digitalcredential.internal.JsonInt;
import com.pila.credential.digitalcredential.internal.SafeFetch;
import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JsonNumber;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.Jwt;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

import static com.pila.credential.digitalcredential.statuslist.StatusListException.Kind;

/**
 * Fetches, verifies and caches Status List Tokens. Fetch failures are {@link BoundedHttp.Failure} /
 * {@link BoundedHttp.StatusException}, token faults {@link StatusListException} or {@link JoseException}.
 */
public final class StatusListChecker implements StatusChecker {
    private static final Duration DEFAULT_SKEW = Duration.ofMinutes(1);
    private static final Duration MAX_LIFETIME = Duration.ofHours(24);
    private static final int MAX_CACHE_BYTES = 32 << 20;

    /**
     * @param issuers      the resolver also used for credentials
     * @param transport    null = the safe client; a supplied one is trusted as is
     * @param insecureHttp also fetch http
     * @param clockSkew    null or zero means 60 s
     * @param maxAge       null or zero means no freshness limit
     * @param allowedAlgs  null or empty = ES256 and ES256K
     */
    public record Config(IssuerKeyResolver issuers, BoundedHttp.Opener transport, boolean insecureHttp,
            Duration clockSkew, Duration maxAge, List<String> allowedAlgs) {
        public static Config of(IssuerKeyResolver issuers) {
            return new Config(issuers, null, false, null, null, null);
        }
    }

    private record Key(String iss, String uri) {
    }

    private final IssuerKeyResolver issuers;
    private final BoundedHttp.Opener transport;
    private final boolean insecureHttp;
    private final Duration skew;
    private final Duration maxAge;
    private final List<String> algs;
    private final Semaphore slots = new Semaphore(4);
    private final BudgetCache<Key, StatusList> cache = new BudgetCache<>(MAX_CACHE_BYTES);
    Supplier<Instant> now = Instant::now;

    public StatusListChecker(Config c) throws JoseException {
        if (c == null || c.issuers() == null) {
            throw invalid("issuers is required");
        }
        if (c.clockSkew() != null && c.clockSkew().isNegative() || c.maxAge() != null && c.maxAge().isNegative()) {
            throw invalid("clockSkew and maxAge must not be negative");
        }
        if (c.allowedAlgs() != null) {
            for (String alg : c.allowedAlgs()) {
                if (!Jws.ES256.equals(alg) && !Jws.ES256K.equals(alg)) {
                    throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "statuslist: allowedAlgs",
                            new JoseException(JoseException.Code.UNSUPPORTED_ALG,
                                    "this SDK verifies only ES256 and ES256K"));
                }
            }
        }
        this.issuers = c.issuers();
        this.transport = c.transport();
        this.insecureHttp = c.insecureHttp();
        this.skew = c.clockSkew() == null || c.clockSkew().isZero() ? DEFAULT_SKEW : c.clockSkew();
        this.maxAge = c.maxAge() == null ? Duration.ZERO : c.maxAge();
        this.algs = c.allowedAlgs() == null ? null : List.copyOf(c.allowedAlgs());
    }

    @Override
    public int status(StatusRef ref, String iss) throws Exception {
        if (ref == null) {
            throw invalid("Ref is required");
        }
        ref.validate();
        if (!Uris.parts(ref.uri()).fetchable(insecureHttp)) {
            throw new StatusListException(Kind.URI_NOT_SUPPORTED, "the checker fetches only "
                    + (insecureHttp ? "https or http" : "https") + " URLs with a host and no userinfo");
        }
        Key key = new Key(iss == null ? "" : iss, ref.uri());
        BudgetCache.Entry<StatusList> hit = cache.get(key, now.get());
        StatusList list = hit == null ? null : hit.value();
        // a cached list too short for the index may have grown
        if (list == null || ref.index() >= list.entries()) {
            list = load(key, ref.index());
        }
        if (ref.index() >= list.entries()) {
            throw new StatusListException(Kind.INDEX_OUT_OF_BOUNDS,
                    "index " + ref.index() + " is outside the list of " + list.entries() + " entries");
        }
        return list.get((int) ref.index());
    }

    private record ListClaims(String lst, int bits, Instant iat, Duration ttl, Instant exp) {
    }

    private StatusList load(Key key, long index) throws Exception {
        Instant fetched = now.get();
        byte[] body = SafeFetch.get(transport, key.uri(), List.of("application/" + StatusList.TYP),
                new SafeFetch.Limits(Duration.ofSeconds(5), 3, 1 << 20, insecureHttp, null, true, MAX_LIFETIME)).body();
        String token = new String(body, StandardCharsets.UTF_8);
        Jws.Header header = Jws.unverifiedHeader(token);
        if (!header.typIs(StatusList.TYP)) {
            throw new StatusListException(Kind.TOKEN_TYPE, "token typ is not " + StatusList.TYP);
        }
        List<IssuerKey> keys = issuers.keys(key.iss());
        PublicKey pub = IssuerKeyResolver.select(keys, header);
        Map<String, Object> claims;
        try {
            claims = Jose.decodeJsonObject(Jws.verify(token, pub, algs).payload());
        } catch (JoseException e) {
            if (e.is(JoseException.Code.UNSUPPORTED_KEY) || e.is(JoseException.Code.BAD_KEY)) {
                throw new JoseException(JoseException.Code.INVALID_ARGUMENT,
                        "statuslist: issuers returned a key that cannot verify", e);
            }
            throw e;
        }
        ListClaims c = checkClaims(claims, key, now.get());
        checkAge(c.iat(), now.get());

        slots.acquire();
        StatusList list;
        try {
            BudgetCache.Entry<StatusList> meanwhile = cache.get(key, now.get());
            if (meanwhile != null && index < meanwhile.value().entries() && !meanwhile.order().isBefore(c.iat())) {
                return meanwhile.value();
            }
            list = StatusList.decode(c.lst(), c.bits());
        } finally {
            slots.release();
        }
        Instant after = now.get();
        Jwt.checkExpNbf(claims, after, skew);
        checkAge(c.iat(), after);

        if (c.ttl() != null) {
            Instant expires = fetched.plus(c.ttl());
            if (c.exp() != null && c.exp().isBefore(expires)) {
                expires = c.exp();
            }
            if (!maxAge.isZero() && Jwt.shift(Jwt.shift(c.iat(), maxAge), skew).isBefore(expires)) {
                expires = Jwt.shift(Jwt.shift(c.iat(), maxAge), skew);
            }
            int size = 256 + list.entries() * list.bits() / 8 + key.iss().length() + key.uri().length();
            cache.put(key, list, c.iat(), expires, size, now.get());
        }
        return list;
    }

    private void checkAge(Instant iat, Instant at) throws StatusListException {
        if (!maxAge.isZero() && iat.isBefore(Jwt.shift(Jwt.shift(at, maxAge.negated()), skew.negated()))) {
            throw new StatusListException(Kind.TOO_OLD, "iat " + iat + ", max age " + maxAge);
        }
    }

    private ListClaims checkClaims(Map<String, Object> claims, Key key, Instant at) throws Exception {
        if (!key.uri().equals(claims.get("sub"))) {
            throw new StatusListException(Kind.SUBJECT_MISMATCH, "token sub is not the uri");
        }
        if (claims.containsKey("iss") && !key.iss().equals(claims.get("iss"))) {
            throw new StatusListException(Kind.ISSUER_MISMATCH, "token iss is not the credential's");
        }
        Instant iat = Jwt.dateClaim(claims, "iat");
        if (iat == null) {
            throw malformed("token has no iat");
        }
        if (iat.isAfter(Jwt.shift(at, skew))) {
            throw new StatusListException(Kind.ISSUED_IN_FUTURE, "token iat is in the future");
        }
        Jwt.checkExpNbf(claims, at, skew);
        Instant exp = Jwt.dateClaim(claims, "exp");
        Jwt.checkAud(claims, "");
        Duration ttl = null;
        if (claims.containsKey("ttl")) {
            double f = claims.get("ttl") instanceof JsonNumber n ? n.doubleValue() : Double.NaN;
            if (!(f > 0) || Double.isInfinite(f)) {
                throw malformed("token ttl is not a positive number");
            }
            ttl = f < MAX_LIFETIME.getSeconds() ? Duration.ofNanos((long) (f * 1e9)) : MAX_LIFETIME;
        }
        if (!(claims.get("status_list") instanceof Map<?, ?> list)) {
            throw malformed("token status_list is not an object");
        }
        long bits = JsonInt.nonNegative(list.get("bits"));
        if (bits < 0 || bits > 8) {
            throw malformed("token status_list bits is not 1, 2, 4 or 8");
        }
        if (!(list.get("lst") instanceof String lst)) {
            throw malformed("token status_list lst is not a string");
        }
        return new ListClaims(lst, (int) bits, iat, ttl, exp);
    }

    private static JoseException malformed(String m) {
        return new JoseException(JoseException.Code.MALFORMED, "statuslist: " + m);
    }

    private static JoseException invalid(String m) {
        return new JoseException(JoseException.Code.INVALID_ARGUMENT, "statuslist: " + m);
    }
}
