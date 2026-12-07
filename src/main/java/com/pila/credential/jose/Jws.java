package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Compact JWS with ES256 and ES256K (Go {@code jose/jws}). */
public final class Jws {
    public static final String ES256 = "ES256";
    public static final String ES256K = "ES256K";

    private static final int MAX_HEADER_BYTES = 64 << 10;
    private static final int MAX_HEADER_SEGMENT = (4 * MAX_HEADER_BYTES + 2) / 3;
    private static final String SUPPORTED = "the SDK supports ES256 and ES256K";

    private Jws() {
    }

    /** A decoded JOSE header. Everything in it is untrusted until {@link #verify} succeeds. */
    public record Header(Map<String, Object> members) {
        public String alg() {
            return str("alg");
        }

        public String typ() {
            return str("typ");
        }

        public String kid() {
            return str("kid");
        }

        /** Explicit typing: ASCII case ignored, "application/" implied, parameters never match. */
        public boolean typIs(String mediaType) {
            String a = fullMediaType(typ());
            String b = fullMediaType(mediaType);
            return a != null && b != null && lowerAscii(a).equals(lowerAscii(b));
        }

        private String str(String name) {
            return members.get(name) instanceof String s ? s : "";
        }

        private static String fullMediaType(String v) {
            if (v == null || v.isEmpty() || v.indexOf(';') >= 0) {
                return null;
            }
            return v.indexOf('/') < 0 ? "application/" + v : v;
        }

        private static String lowerAscii(String s) {
            char[] c = s.toCharArray();
            for (int i = 0; i < c.length; i++) {
                if (c[i] >= 'A' && c[i] <= 'Z') {
                    c[i] += 'a' - 'A';
                }
            }
            return new String(c);
        }
    }

    public record Verified(Header header, byte[] payload) {
    }

    static boolean supported(String alg) {
        return ES256.equals(alg) || ES256K.equals(alg);
    }

    static void checkAlg(String alg) throws JoseException {
        if (!supported(alg)) {
            throw new JoseException(Code.UNSUPPORTED_ALG,
                    "jose: unsupported alg: " + Jose.quote(String.valueOf(alg)) + "; " + SUPPORTED);
        }
    }

    /**
     * Signs {@code payload} as given. Everything is checked before the signer is called (a remote signer costs
     * money), and the result must verify with {@code pub} or SELF_CHECK is thrown and no token returned.
     */
    public static String sign(JwsSigner signer, PublicKey pub, Map<String, ?> header, byte[] payload)
            throws JoseException {
        EcKeys.Point key = EcKeys.point(pub, Code.BAD_KEY);
        if (signer == null) {
            throw invalid("nil signer");
        }
        String alg = signer.alg();
        checkAlg(alg);
        if (!key.curve().alg.equals(alg)) {
            throw new JoseException(Code.ALG_KEY_MISMATCH,
                    "jws: alg does not match the key: signer alg " + alg + ", key on " + key.curve().crv);
        }
        Map<String, Object> h = new LinkedHashMap<>();
        if (header != null) {
            h.putAll(header);
        }
        if (h.containsKey("alg") && !alg.equals(h.get("alg"))) {
            throw invalid("header alg differs from \"" + alg + "\", the alg of the signer");
        }
        checkExtensions(h);
        h.put("alg", alg);
        byte[] headerJson = Jose.encodeJson(h);
        if (headerJson.length > MAX_HEADER_BYTES) {
            throw invalid("header is " + headerJson.length + " bytes; verify reads at most " + MAX_HEADER_BYTES);
        }
        try {
            Jose.decodeJsonObject(headerJson);
        } catch (JoseException e) {
            throw invalid("header: " + e.getMessage()); // not also MALFORMED
        }
        String input = Jose.encodeSegment(headerJson) + "."
                + Jose.encodeSegment(payload == null ? new byte[0] : payload);
        byte[] sig;
        try {
            sig = signer.sign(input.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new JoseException(Code.SIGNER_FAILED, "jws: signer failed: " + e.getMessage(), e);
        }
        String token = input + "." + Jose.encodeSegment(sig == null ? new byte[0] : sig);
        try {
            verify(token, pub, List.of(alg));
        } catch (JoseException e) {
            // no cause: the signer's fault must not look like a bad received signature
            throw new JoseException(Code.SELF_CHECK,
                    "jws: signature does not verify with the signer's key: " + e.getMessage());
        }
        return token;
    }

    /** @param allowed null or empty allows ES256 and ES256K. The key is never taken from the header. */
    public static Verified verify(String compact, PublicKey key, Collection<String> allowed) throws JoseException {
        if (allowed != null) {
            for (String a : allowed) {
                checkAlg(a);
            }
        }
        Parsed t = parse(compact);
        String alg = t.header.alg();
        if (!supported(alg)) {
            throw new JoseException(Code.ALG_NOT_ALLOWED, "jws: alg not allowed: " + Jose.quote(alg) + "; " + SUPPORTED);
        }
        if (allowed != null && !allowed.isEmpty() && !allowed.contains(alg)) {
            throw new JoseException(Code.ALG_NOT_ALLOWED,
                    "jws: alg not allowed: " + Jose.quote(alg) + " is not in the allowed list");
        }
        EcKeys.Point p = EcKeys.point(key, Code.BAD_KEY);
        if (!p.curve().alg.equals(alg)) {
            throw new JoseException(Code.ALG_KEY_MISMATCH,
                    "jws: alg does not match the key: header alg " + alg + ", key on " + p.curve().crv);
        }
        if (t.sig.length != 64) {
            throw new JoseException(Code.BAD_SIGNATURE,
                    "jws: bad signature: " + t.sig.length + " bytes, want 64-byte r||s");
        }
        if (!EcKeys.verify(p, Jose.sha256(t.signingInput.getBytes(StandardCharsets.US_ASCII)), t.sig)) {
            throw new JoseException(Code.BAD_SIGNATURE, "jws: bad signature");
        }
        return new Verified(t.header, t.payload);
    }

    /** The header with no signature check, to choose a key by. Untrusted. */
    public static Header unverifiedHeader(String compact) throws JoseException {
        return parse(compact).header;
    }

    /** The payload with no signature check. Untrusted. */
    public static byte[] unverifiedPayload(String compact) throws JoseException {
        return parse(compact).payload;
    }

    private record Parsed(Header header, byte[] payload, byte[] sig, String signingInput) {
    }

    private static Parsed parse(String compact) throws JoseException {
        String[] parts = compact == null ? new String[0] : compact.split("\\.", 4);
        if (parts.length != 3) {
            throw Jose.malformed("a compact JWS has three parts");
        }
        if (parts[0].length() > MAX_HEADER_SEGMENT) {
            throw Jose.malformed("header is over " + MAX_HEADER_BYTES + " bytes");
        }
        byte[] headerJson = Jose.decodeSegment(parts[0]);
        byte[] payload = Jose.decodeSegment(parts[1]);
        byte[] sig = Jose.decodeSegment(parts[2]);
        Map<String, Object> header = Jose.decodeJsonObject(headerJson);
        if (!(header.get("alg") instanceof String)) {
            throw Jose.malformed("header alg must be a string");
        }
        checkExtensions(header);
        return new Parsed(new Header(header), payload, sig,
                compact.substring(0, parts[0].length() + 1 + parts[1].length()));
    }

    private static void checkExtensions(Map<String, ?> h) throws JoseException {
        for (String name : new String[] {"crit", "b64"}) {
            if (h.containsKey(name)) {
                throw new JoseException(Code.UNSUPPORTED_HEADER, "jws: unsupported header: " + name);
            }
        }
    }

    private static JoseException invalid(String m) {
        return new JoseException(Code.INVALID_ARGUMENT, "jose: invalid argument: " + m);
    }
}
