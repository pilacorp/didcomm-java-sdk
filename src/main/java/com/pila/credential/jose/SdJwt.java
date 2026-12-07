package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * SD-JWT of RFC 9901 with Key Binding (Go {@code jose/sdjwt}). A claim path is a list of String object keys and
 * non-negative Integer array indexes. (The W3C {@code vc+sd-jwt} code in {@code common.sdjwt} is a different,
 * older format and is not used here.)
 */
public final class SdJwt {
    static final String SD = "_sd";
    static final String SD_ALG = "_sd_alg";
    static final String ELLIPSIS = "...";
    static final String SHA_256 = "sha-256";

    private static final int MAX_BYTES = 1 << 20;
    static final int MAX_DISCLOSURES = 1000;
    static final int MAX_DEPTH = 32;
    private static final int MAX_PATHS = 1000;
    private static final int MAX_MIN_DIGESTS = 1000;
    private static final int MAX_DIGESTS = 20000;
    private static final String TYP_KB = "kb+jwt";
    private static final SecureRandom RANDOM = new SecureRandom();

    private SdJwt() {
    }

    // ---- compact form

    /** @param kbJwt "" when there is none */
    public record Parts(String issuerJwt, List<String> disclosures, String kbJwt) {
    }

    /** Structure only: no signature, base64 or JSON check. */
    public static Parts split(String compact) throws JoseException {
        if (compact == null || compact.length() > MAX_BYTES
                || compact.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw Jose.malformed("sdjwt: SD-JWT is missing or over " + MAX_BYTES + " bytes");
        }
        long tildes = compact.chars().filter(c -> c == '~').count();
        if (tildes == 0) {
            throw Jose.malformed("sdjwt: no ~ separator");
        }
        if (tildes - 1 > MAX_DISCLOSURES) {
            throw Jose.malformed("sdjwt: " + (tildes - 1) + " disclosures, at most " + MAX_DISCLOSURES);
        }
        String[] parts = compact.split("~", -1);
        String jwt = parts[0];
        String kb = parts[parts.length - 1];
        if (!isCompactJws(jwt)) {
            throw Jose.malformed("sdjwt: the Issuer-signed JWT is not three non-empty dot-separated parts");
        }
        if (!kb.isEmpty() && !isCompactJws(kb)) {
            throw Jose.malformed("sdjwt: the part after the last ~ is not a JWT (missing trailing ~?)");
        }
        List<String> disclosures = new ArrayList<>(parts.length);
        Set<String> seen = new HashSet<>();
        for (int i = 1; i < parts.length - 1; i++) {
            if (parts[i].isEmpty()) {
                throw Jose.malformed("sdjwt: empty disclosure at position " + i + " (~~)");
            }
            if (!seen.add(parts[i])) {
                throw Jose.malformed("sdjwt: disclosure at position " + i + " given twice");
            }
            disclosures.add(parts[i]);
        }
        return new Parts(jwt, disclosures, kb);
    }

    private static boolean isCompactJws(String s) {
        String[] p = s.split("\\.", 4);
        return p.length == 3 && !p[0].isEmpty() && !p[1].isEmpty() && !p[2].isEmpty();
    }

    // ---- disclosures

    /**
     * One concealed claim: {@code [salt, name, value]} or, for an array element, {@code [salt, value]}.
     * "" is a valid claim name, so {@code arrayElement} tells the kinds apart.
     */
    public record Disclosure(String salt, String name, Object value, boolean arrayElement, String encoded,
            String digest) {
    }

    public static Disclosure parseDisclosure(String encoded) throws JoseException {
        Object v = Jose.decodeJson(Jose.decodeSegment(encoded));
        if (!(v instanceof List<?> items) || items.size() != 2 && items.size() != 3) {
            throw Jose.malformed("sdjwt: a disclosure is a JSON array of 2 or 3 items");
        }
        if (!(items.get(0) instanceof String salt)) {
            throw Jose.malformed("sdjwt: disclosure salt is not a string");
        }
        if (items.size() == 2) {
            return new Disclosure(salt, "", items.get(1), true, encoded, digest(encoded));
        }
        if (!(items.get(1) instanceof String name)) {
            throw Jose.malformed("sdjwt: disclosure claim name is not a string");
        }
        if (reserved(name)) {
            throw Jose.malformed("sdjwt: disclosure claim name \"" + name + "\" is reserved");
        }
        return new Disclosure(salt, name, items.get(2), false, encoded, digest(encoded));
    }

    static boolean reserved(String name) {
        return name.equals(SD) || name.equals(SD_ALG) || name.equals(ELLIPSIS);
    }

    static String digest(String s) {
        return Jose.encodeSegment(Jose.sha256(s.getBytes(StandardCharsets.UTF_8)));
    }

    // ---- paths

    static void validatePath(List<?> path) throws JoseException {
        if (path == null || path.isEmpty()) {
            throw invalid("empty path");
        }
        for (Object el : path) {
            if (!(el instanceof String) && !(el instanceof Integer i && i >= 0)) {
                throw invalid("path has an element that is not a string or a non-negative int");
            }
        }
    }

    /** The value at {@code path}, wrapped so a JSON null differs from absent. */
    static Optional<Object[]> lookup(Object v, List<?> path) {
        for (Object el : path) {
            if (el instanceof String k && v instanceof Map<?, ?> m && m.containsKey(k)) {
                v = m.get(k);
            } else if (el instanceof Integer i && v instanceof List<?> a && i >= 0 && i < a.size()) {
                v = a.get(i);
            } else {
                return Optional.empty();
            }
        }
        return Optional.of(new Object[] {v});
    }

    /** Longer first, then element by element: a name before an index, names by bytes, indexes by value. */
    private static int comparePaths(List<?> p, List<?> q) {
        if (p.size() != q.size()) {
            return q.size() - p.size();
        }
        for (int i = 0; i < p.size(); i++) {
            Object a = p.get(i);
            Object b = q.get(i);
            int c;
            if (a instanceof String x && b instanceof String y) {
                c = Jose.compareUtf8(x, y);
            } else if (a instanceof String) {
                c = -1;
            } else if (b instanceof String) {
                c = 1;
            } else {
                c = Integer.compare((Integer) a, (Integer) b);
            }
            if (c != 0) {
                return c;
            }
        }
        return 0;
    }

    // ---- concealing (issuer)

    /**
     * @param minDigests    pad every object's _sd (and every array) with decoys up to this many digests
     * @param noArrayDecoys pad objects only, so array indexes stay as issued
     */
    public record ConcealOptions(int minDigests, boolean noArrayDecoys) {
        public static final ConcealOptions NONE = new ConcealOptions(0, false);
    }

    public record Concealed(Map<String, Object> payload, List<Disclosure> disclosures) {
    }

    /** Disclosures come back deeper paths first, then by path. The input is not modified. */
    @SuppressWarnings("unchecked")
    public static Concealed conceal(Map<String, ?> claims, List<? extends List<?>> paths, ConcealOptions options)
            throws JoseException {
        ConcealOptions opts = options == null ? ConcealOptions.NONE : options;
        List<? extends List<?>> given = paths == null ? List.of() : paths;
        if (opts.minDigests() < 0 || opts.minDigests() > MAX_MIN_DIGESTS) {
            throw invalid("MinDigests " + opts.minDigests() + " is outside [0, " + MAX_MIN_DIGESTS + "]");
        }
        if (given.size() > MAX_PATHS) {
            throw invalid(given.size() + " paths, at most " + MAX_PATHS);
        }
        Map<String, Object> payload = copyClaims(claims);
        int containers = checkClaims(payload);
        if (opts.minDigests() > 0 && containers > MAX_DIGESTS / opts.minDigests()) {
            throw invalid(containers + " objects and arrays x MinDigests " + opts.minDigests() + " is over "
                    + MAX_DIGESTS + " digests");
        }
        List<List<?>> order = new ArrayList<>();
        for (List<?> p : given) {
            validatePath(p);
            // on the claims as given: once concealing starts an object holds an _sd a path could find
            if (lookup(payload, p).isEmpty()) {
                throw invalid("a path does not exist in the claims");
            }
            order.add(p);
        }
        order.sort(SdJwt::comparePaths);
        for (int i = 1; i < order.size(); i++) {
            if (comparePaths(order.get(i - 1), order.get(i)) == 0) {
                throw invalid("a path is given twice");
            }
        }
        List<Disclosure> disclosures = new ArrayList<>();
        for (List<?> p : order) {
            Object parent = lookup(payload, p.subList(0, p.size() - 1)).orElseThrow()[0];
            Object last = p.get(p.size() - 1);
            // every path below p is concealed already: complete the value before it is encoded
            Object value = finish(lookup(parent, List.of(last)).orElseThrow()[0], opts);
            byte[] saltBytes = new byte[16];
            RANDOM.nextBytes(saltBytes);
            String salt = Jose.encodeSegment(saltBytes);
            boolean element = last instanceof Integer;
            String name = element ? "" : (String) last;
            Object[] items = element ? new Object[] {salt, value} : new Object[] {salt, name, value};
            String encoded = Jose.encodeSegment(Jose.encodeJson(Arrays.asList(items)));
            Disclosure d = new Disclosure(salt, name, value, element, encoded, digest(encoded));
            disclosures.add(d);
            if (parent instanceof Map<?, ?>) {
                Map<String, Object> m = (Map<String, Object>) parent;
                m.remove(name);
                ((Digests) m.computeIfAbsent(SD, k -> new Digests())).add(d.digest());
            } else {
                ((List<Object>) parent).set((Integer) last, new ArrayDigest(d.digest()));
            }
        }
        finish(payload, opts);
        if (!given.isEmpty() || opts.minDigests() > 0) {
            payload.put(SD_ALG, SHA_256);
        }
        return new Concealed(payload, disclosures);
    }

    // While concealing, an object's _sd is a Digests and a concealed array element an ArrayDigest; finish turns
    // both into JSON. checkClaims refuses _sd and ... in the input, so neither can come from the caller.
    private static final class Digests extends ArrayList<Object> {
    }

    private record ArrayDigest(String digest) {
    }

    @SuppressWarnings("unchecked")
    private static Object finish(Object v, ConcealOptions opts) {
        if (v instanceof Map<?, ?>) {
            Map<String, Object> m = (Map<String, Object>) v;
            m.replaceAll((k, child) -> k.equals(SD) ? child : finish(child, opts));
            Object sd = m.get(SD);
            if (sd != null && !(sd instanceof Digests)) {
                return m; // finished already
            }
            List<String> digests = new ArrayList<>();
            if (sd != null) {
                ((Digests) sd).forEach(d -> digests.add((String) d));
            }
            while (digests.size() < opts.minDigests()) {
                digests.add(decoy());
            }
            if (!digests.isEmpty()) {
                digests.sort(null);
                m.put(SD, new ArrayList<Object>(digests));
            }
            return m;
        }
        if (v instanceof List<?>) {
            List<Object> a = (List<Object>) v;
            int placeholders = 0;
            for (int i = 0; i < a.size(); i++) {
                Object el = a.get(i);
                if (el instanceof ArrayDigest) {
                    placeholders++;
                } else if (el instanceof Map<?, ?> m && m.containsKey(ELLIPSIS)) {
                    return a; // finished already
                } else {
                    a.set(i, finish(el, opts));
                }
            }
            // Each decoy at a uniformly random index, so every arrangement is equally likely.
            for (; !opts.noArrayDecoys() && placeholders < opts.minDigests(); placeholders++) {
                a.add(RANDOM.nextInt(a.size() + 1), new ArrayDigest(decoy()));
            }
            a.replaceAll(el -> el instanceof ArrayDigest d
                    ? new LinkedHashMap<String, Object>(Map.of(ELLIPSIS, d.digest())) : el);
            return a;
        }
        return v;
    }

    private static String decoy() {
        byte[] b = new byte[16];
        RANDOM.nextBytes(b);
        return Jose.encodeSegment(Jose.sha256(b));
    }

    /** A deep copy through JSON: numbers become {@link JsonNumber}, depth at most 64. */
    public static Map<String, Object> copyClaims(Map<String, ?> claims) throws JoseException {
        if (claims == null) {
            return new LinkedHashMap<>();
        }
        byte[] raw = Jose.encodeJson(claims);
        try {
            return Jose.decodeJsonObject(raw);
        } catch (JoseException e) {
            throw invalid("claims: " + e.getMessage());
        }
    }

    private static int checkClaims(Object v) throws JoseException {
        int containers = 0;
        if (v instanceof Map<?, ?> m) {
            containers = 1;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (reserved((String) e.getKey())) {
                    throw invalid("claims hold the reserved name \"" + e.getKey() + "\"");
                }
                containers += checkClaims(e.getValue());
            }
        } else if (v instanceof List<?> a) {
            containers = 1;
            for (Object el : a) {
                containers += checkClaims(el);
            }
        }
        return containers;
    }

    // ---- Key Binding

    /** base64url SHA-256 of {@code <jwt>~<d1>~...~<dn>~}, trailing ~ included. */
    public static String sdHash(String sdJwt) {
        return digest(sdJwt);
    }

    /** All but {@code extra} are required; {@code issuedAt} is written in whole seconds. */
    public record KbClaims(String audience, String nonce, Instant issuedAt, String sdHash, Map<String, ?> extra) {
    }

    public static String newKbJwt(JwsSigner signer, PublicKey holder, KbClaims c) throws JoseException {
        if (signer == null || holder == null || c == null) {
            throw invalid("newKbJwt needs a signer, the holder key and the claims");
        }
        if (empty(c.audience()) || empty(c.nonce()) || empty(c.sdHash()) || c.issuedAt() == null) {
            throw invalid("KbClaims needs audience, nonce, issuedAt and sdHash");
        }
        for (String name : new String[] {"iat", "aud", "nonce", "sd_hash"}) {
            if (c.extra() != null && c.extra().containsKey(name)) {
                throw invalid("KbClaims.extra holds " + name + ", which has its own field");
            }
        }
        Map<String, Object> claims = copyClaims(c.extra());
        claims.put("iat", c.issuedAt().getEpochSecond());
        claims.put("aud", c.audience());
        claims.put("nonce", c.nonce());
        claims.put("sd_hash", c.sdHash());
        return Jws.sign(signer, holder, Map.of("typ", TYP_KB), Jose.encodeJson(claims));
    }

    /**
     * {@code maxAge} must be positive and a {@code clockSkew} of zero (or null) allows none; {@code now} null is
     * the current time; {@code allowedAlgs} null or empty is ES256 and ES256K.
     */
    public record KbVerifyParams(String audience, String nonce, String sdHash, Instant now, Duration maxAge,
            Duration clockSkew, Collection<String> allowedAlgs) {
    }

    /** Verifies with the key the SD-JWT binds and returns every claim. Nonce single use is the caller's job. */
    public static Map<String, Object> verifyKbJwt(String kb, PublicKey holder, KbVerifyParams p) throws JoseException {
        // The caller's inputs are judged before the token, so their class never depends on what the holder sends.
        if (holder == null || p == null) {
            throw invalid("verifyKbJwt needs the holder key and parameters");
        }
        if (empty(p.audience()) || empty(p.nonce()) || empty(p.sdHash())) {
            throw invalid("KbVerifyParams needs audience, nonce and sdHash");
        }
        Duration skew = p.clockSkew() == null ? Duration.ZERO : p.clockSkew();
        if (p.maxAge() == null || p.maxAge().isZero() || p.maxAge().isNegative() || skew.isNegative()) {
            throw invalid("KbVerifyParams needs a positive maxAge and a clockSkew that is not negative");
        }
        Jwk.alg(holder);
        Instant now = p.now() == null ? Instant.now() : p.now();

        Jws.Verified v;
        try {
            v = Jws.verify(kb, holder, p.allowedAlgs());
        } catch (JoseException e) {
            if (e.is(Code.UNSUPPORTED_ALG)) {
                throw e;
            }
            throw kbInvalid(e.getMessage(), e);
        }
        if (!v.header().typIs(TYP_KB)) {
            throw kbInvalid("typ is not " + TYP_KB, null);
        }
        Map<String, Object> claims;
        Instant iat;
        try {
            claims = Jose.decodeJsonObject(v.payload());
            iat = Jwt.dateClaim(claims, "iat");
        } catch (JoseException e) {
            throw kbInvalid(e.getMessage(), e);
        }
        if (iat == null) {
            throw kbInvalid("iat is missing", null);
        }
        if (iat.isBefore(Jwt.shift(Jwt.shift(now, p.maxAge().negated()), skew.negated()))
                || iat.isAfter(Jwt.shift(now, skew))) {
            throw kbInvalid("iat " + iat + " is outside the accepted window", null);
        }
        stringClaim(claims, "aud", p.audience(), Code.KB_AUDIENCE);
        stringClaim(claims, "nonce", p.nonce(), Code.KB_NONCE);
        stringClaim(claims, "sd_hash", p.sdHash(), Code.KB_SD_HASH);
        try {
            Jwt.checkExpNbf(claims, now, skew);
        } catch (JoseException e) {
            throw kbInvalid(e.getMessage(), e);
        }
        return claims;
    }

    private static void stringClaim(Map<String, Object> claims, String name, String want, Code mismatch)
            throws JoseException {
        if (!(claims.get(name) instanceof String s)) {
            throw kbInvalid(name + " is missing or not a string", null);
        }
        if (!s.equals(want)) {
            throw new JoseException(mismatch, "sdjwt: key binding JWT " + name + " differs from the expected value");
        }
    }

    private static JoseException kbInvalid(String m, JoseException cause) {
        return new JoseException(Code.KB_INVALID, "sdjwt: key binding JWT invalid: " + m, cause);
    }

    private static boolean empty(String s) {
        return s == null || s.isEmpty();
    }

    static JoseException invalid(String m) {
        return new JoseException(Code.INVALID_ARGUMENT, "jose: invalid argument: sdjwt: " + m);
    }
}
