package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** JWT claim rules of RFC 7519 (Go {@code jose/jwt}). */
public final class Jwt {
    private Jwt() {
    }

    /** The dates Go's time.Time computes (jwt.go minUnix and maxUnix = MaxInt64 - 62135596800). */
    private static final double GO_MIN_UNIX = -9223372028741760000.0;
    private static final double GO_MAX_UNIX = (double) (Long.MAX_VALUE - 62135596800L);

    /**
     * A JSON number of seconds since 1970, fraction kept. The range is Go's (about +-9.2e18 s); an Instant holds
     * less (+-3.2e16 s), so a date beyond it reads as {@link Instant#MAX} or {@link Instant#MIN}, which still
     * compares right against any real clock.
     */
    public static Instant numericDate(Object v) throws JoseException {
        if (!(v instanceof Number n)) {
            throw Jose.malformed("NumericDate is not a number");
        }
        double f = n.doubleValue(); // an overflowing literal reads as infinity, and is never echoed
        if (Double.isNaN(f) || f < GO_MIN_UNIX || f >= GO_MAX_UNIX) {
            throw Jose.malformed("NumericDate is out of range");
        }
        if (f >= Instant.MAX.getEpochSecond()) {
            return Instant.MAX;
        }
        if (f <= Instant.MIN.getEpochSecond()) {
            return Instant.MIN;
        }
        double sec = Math.floor(f);
        return Instant.ofEpochSecond((long) sec, Math.round((f - sec) * 1e9));
    }

    /** The date claim {@code name}, or null when absent. */
    public static Instant dateClaim(Map<String, ?> claims, String name) throws JoseException {
        if (!claims.containsKey(name)) {
            return null;
        }
        try {
            return numericDate(claims.get(name));
        } catch (JoseException e) {
            throw new JoseException(Code.MALFORMED, name + ": " + e.getMessage());
        }
    }

    /** Expired when {@code now >= exp + skew}; not yet valid when {@code now < nbf - skew}. */
    public static void checkExpNbf(Map<String, ?> claims, Instant now, Duration skew) throws JoseException {
        if (skew.isNegative()) {
            throw new JoseException(Code.INVALID_ARGUMENT, "jose: invalid argument: jwt: negative skew");
        }
        // Shifting now, not the claim, keeps a far-off date from overflowing.
        Instant exp = dateClaim(claims, "exp");
        if (exp != null && !shift(now, skew.negated()).isBefore(exp)) {
            throw new JoseException(Code.EXPIRED, "jwt: expired at " + exp);
        }
        Instant nbf = dateClaim(claims, "nbf");
        if (nbf != null && shift(now, skew).isBefore(nbf)) {
            throw new JoseException(Code.NOT_YET_VALID, "jwt: not yet valid: valid from " + nbf);
        }
    }

    /** {@code t + d}, stopping at the ends of {@link Instant} instead of overflowing. */
    public static Instant shift(Instant t, Duration d) {
        try {
            return t.plus(d);
        } catch (DateTimeException | ArithmeticException e) {
            return d.isNegative() ? Instant.MIN : Instant.MAX;
        }
    }

    /** No aud passes; a present aud must list {@code audience}. The aud value is never echoed. */
    public static void checkAud(Map<String, ?> claims, String audience) throws JoseException {
        if (!claims.containsKey("aud")) {
            return;
        }
        Object v = claims.get("aud");
        List<?> list;
        if (v instanceof String s) {
            list = List.of(s);
        } else if (v instanceof List<?> l) {
            list = l;
        } else {
            throw Jose.malformed("aud is not a string or an array of strings");
        }
        for (Object el : list) {
            if (!(el instanceof String)) {
                throw Jose.malformed("aud holds a value that is not a string");
            }
        }
        if (audience == null || audience.isEmpty() || !list.contains(audience)) {
            throw new JoseException(Code.AUDIENCE, "jwt: aud does not list this audience");
        }
    }
}
