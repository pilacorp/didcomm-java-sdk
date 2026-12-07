package com.pila.credential.digitalcredential.statuslist;

import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jwt;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.SdJwt;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.DeflaterOutputStream;

/**
 * The Status List of a Token Status List (draft-ietf-oauth-status-list-21): bit array, {@code lst} encoding and
 * token issuance. {@link StatusListChecker} reads them. Caller mistakes are INVALID_ARGUMENT, bad received data
 * MALFORMED.
 */
public final class StatusList {
    static final String TYP = "statuslist+jwt";
    private static final int MAX_LIST_BYTES = 16 << 20;
    private final int bits;
    private final byte[] b;

    private StatusList(int bits, byte[] b) {
        this.bits = bits;
        this.b = b;
    }

    public static StatusList create(int size, int bits) throws JoseException {
        if (!validBits(bits)) {
            throw invalid("bits " + bits + ", want 1, 2, 4 or 8");
        }
        if (size < 0 || size > MAX_LIST_BYTES * 8 / bits) {
            throw invalid("size " + size + " out of range for " + bits + "-bit entries");
        }
        return new StatusList(bits, new byte[(size * bits + 7) / 8]);
    }

    public static StatusList fromBytes(byte[] bytes, int bits) throws JoseException {
        if (!validBits(bits)) {
            throw invalid("bits " + bits + ", want 1, 2, 4 or 8");
        }
        if (bytes.length > MAX_LIST_BYTES) {
            throw invalid(bytes.length + " bytes, want at most " + MAX_LIST_BYTES);
        }
        return new StatusList(bits, Arrays.copyOf(bytes, bytes.length));
    }

    public int bits() {
        return bits;
    }

    public int entries() {
        return b.length * 8 / bits;
    }

    public byte[] bytes() {
        return Arrays.copyOf(b, b.length);
    }

    public int get(int i) throws JoseException {
        int[] p = position(i);
        return (b[p[0]] >> p[1]) & mask();
    }

    public void set(int i, int v) throws JoseException {
        int[] p = position(i);
        if (v < 0 || v > mask()) {
            throw invalid("value " + v + " does not fit in " + bits + " bits");
        }
        b[p[0]] = (byte) ((b[p[0]] & ~(mask() << p[1])) | (v << p[1]));
    }

    /** base64url of the zlib stream at best compression. */
    public String encode() {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Deflater def = new Deflater(Deflater.BEST_COMPRESSION);
        try (DeflaterOutputStream out = new DeflaterOutputStream(buf, def)) {
            out.write(b);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } finally {
            def.end();
        }
        return Jose.encodeSegment(buf.toByteArray());
    }

    public static StatusList decode(String lst, int bits) throws JoseException {
        if (!validBits(bits)) {
            throw malformed("bits " + bits + ", want 1, 2, 4 or 8");
        }
        byte[] raw = Jose.decodeSegment(lst);
        if (raw.length >= 2 && (raw[1] & 0x20) != 0) {
            throw malformed("lst uses a preset dictionary");
        }
        ByteArrayOutputStream inflated = new ByteArrayOutputStream();
        try (InflaterInputStream in = new InflaterInputStream(new ByteArrayInputStream(raw))) {
            byte[] chunk = new byte[4096];
            int n;
            int total = 0;
            while ((n = in.read(chunk)) >= 0) {
                total += n;
                if (total > MAX_LIST_BYTES) {
                    throw malformed("lst inflates past " + MAX_LIST_BYTES + " bytes");
                }
                inflated.write(chunk, 0, n);
            }
        } catch (IOException e) {
            throw malformed("lst is not a zlib stream: " + e.getMessage());
        }
        return new StatusList(bits, inflated.toByteArray());
    }

    /**
     * Claims of a Status List Token. {@code sub} and {@code issuedAt} are required; {@code expiry}, {@code ttl} and
     * {@code other} may be null.
     */
    public record TokenClaims(String sub, Instant issuedAt, Instant expiry, Duration ttl, Map<String, ?> other) {
    }

    /** Signs this list as a {@code statuslist+jwt}. */
    public String issueToken(TokenClaims c, SigningKey key) throws JoseException {
        if (c == null || key == null) {
            throw invalid("issueToken needs claims and a key");
        }
        if (c.sub() == null || !Uris.check(c.sub())) {
            throw invalid("sub is not a URI");
        }
        if (c.issuedAt() == null) {
            throw invalid("issuedAt is required");
        }
        if (c.ttl() != null && c.ttl().isNegative()) {
            throw invalid("ttl is negative");
        }
        Map<String, Object> claims;
        try {
            claims = SdJwt.copyClaims(c.other());
        } catch (JoseException e) {
            throw invalid("other: " + e.getMessage());
        }
        for (String name : List.of("sub", "iat", "exp", "ttl", "status_list")) {
            if (claims.containsKey(name)) {
                throw invalid("other holds \"" + name + "\", which TokenClaims or the list writes");
            }
        }
        if (claims.containsKey("nbf")) {
            try {
                Jwt.numericDate(claims.get("nbf"));
            } catch (JoseException e) {
                throw invalid("other nbf: " + e.getMessage());
            }
        }
        claims.put("sub", c.sub());
        claims.put("iat", c.issuedAt().getEpochSecond());
        if (c.expiry() != null) {
            claims.put("exp", c.expiry().getEpochSecond());
        }
        if (c.ttl() != null && !c.ttl().isZero()) {
            String ttl = BigDecimal.valueOf(c.ttl().getSeconds()).add(BigDecimal.valueOf(c.ttl().getNano(), 9))
                    .stripTrailingZeros().toPlainString();
            claims.put("ttl", Jose.decodeJson(ttl.getBytes(StandardCharsets.US_ASCII)));
        }
        Map<String, Object> list = new LinkedHashMap<>();
        list.put("bits", bits);
        list.put("lst", encode());
        claims.put("status_list", list);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", TYP);
        if (key.kid() != null && !key.kid().isEmpty()) {
            header.put("kid", key.kid());
        }
        return Jws.sign(key.signer(), key.publicKey(), header, Jose.encodeJson(claims));
    }

    private int[] position(int i) throws JoseException {
        int n = entries();
        if (i < 0 || i >= n) {
            throw invalid("index " + i + " outside [0, " + n + ")");
        }
        int perByte = 8 / bits;
        return new int[] { i / perByte, (i % perByte) * bits };
    }

    private int mask() {
        return (1 << bits) - 1;
    }

    private static boolean validBits(int bits) {
        return bits == 1 || bits == 2 || bits == 4 || bits == 8;
    }

    private static JoseException invalid(String m) {
        return new JoseException(JoseException.Code.INVALID_ARGUMENT, "statuslist: " + m);
    }

    private static JoseException malformed(String m) {
        return new JoseException(JoseException.Code.MALFORMED, "statuslist: " + m);
    }
}
