package com.pila.credential.common.sdjwt;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * SD-JWT string helpers, disclosure hashing, and presentation envelope.
 */
public final class SDJWT {
    public static final String ALG_SHA256 = "sha-256";
    public static final String ALG_SHA384 = "sha-384";
    public static final String ALG_SHA512 = "sha-512";
    public static final String DEFAULT_HASH_ALGORITHM = ALG_SHA256;

    private static final Pattern JWT_PATTERN =
            Pattern.compile("^[A-Za-z0-9\\-_]+\\.[A-Za-z0-9\\-_]+(\\.[A-Za-z0-9\\-_]+)?$");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final Map<String, Boolean> SUPPORTED = Map.of(
            ALG_SHA256, true,
            ALG_SHA384, true,
            ALG_SHA512, true);

    private SDJWT() {
    }

    public static boolean isSupportedHashAlgorithm(String alg) {
        return alg != null && Boolean.TRUE.equals(SUPPORTED.get(alg));
    }

    public static boolean isJWT(String s) {
        if (s == null) {
            return false;
        }
        String trimmed = trimSpace(s);
        if (trimmed.endsWith(".")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return JWT_PATTERN.matcher(trimmed).matches();
    }

    public static boolean isSDJWT(String raw) {
        if (raw == null || raw.isEmpty()) {
            return false;
        }
        String s = unwrap(raw);
        int idx = s.indexOf('~');
        if (idx < 0) {
            return false;
        }
        return isJWT(s.substring(0, idx));
    }

    /** Go {@code strings.TrimSpace(strings.Trim(raw, "\""))}: every outer quote first, then white space. */
    private static String unwrap(String raw) {
        int from = 0;
        int to = raw.length();
        while (from < to && raw.charAt(from) == '"') {
            from++;
        }
        while (to > from && raw.charAt(to - 1) == '"') {
            to--;
        }
        return trimSpace(raw.substring(from, to));
    }

    /** Go {@code strings.TrimSpace}: Unicode White_Space, so NBSP goes and other control characters stay. */
    static String trimSpace(String s) {
        int from = 0;
        int to = s.length();
        while (from < to && isSpace(s.charAt(from))) {
            from++;
        }
        while (to > from && isSpace(s.charAt(to - 1))) {
            to--;
        }
        return s.substring(from, to);
    }

    private static boolean isSpace(char c) {
        return (c >= '\t' && c <= '\r') || c == 0x85 || Character.isSpaceChar(c);
    }

    public static ParsedSDJWT parse(String raw) throws Exception {
        if (!isSDJWT(raw)) {
            throw new Exception("invalid SD-JWT format");
        }
        String s = unwrap(raw);
        String[] parts = s.split("~", -1);
        if (parts.length < 2) {
            throw new Exception("invalid SD-JWT: missing disclosures or terminator");
        }
        String issuer = parts[0];
        List<String> disclosures = new ArrayList<>();
        for (int i = 1; i < parts.length; i++) {
            String seg = trimSpace(parts[i]);
            if (seg.isEmpty()) {
                continue;
            }
            if (i == parts.length - 1 && isJWT(seg) && i > 1) {
                throw new Exception("SD-JWT carries a key binding JWT, which this SDK does not verify yet; "
                        + "present the credential without it");
            }
            disclosures.add(seg);
        }
        List<DecodedDisclosure> decoded;
        try {
            decoded = decodeDisclosures(disclosures);
        } catch (Exception e) {
            throw new Exception("failed to decode disclosures: " + e.getMessage(), e);
        }
        return new ParsedSDJWT(issuer, disclosures, decoded);
    }

    /** Decodes disclosure strings so a holder can see which claims they reveal. */
    public static List<DecodedDisclosure> decodeDisclosures(List<String> disclosures) throws Exception {
        List<DecodedDisclosure> out = new ArrayList<>();
        if (disclosures == null) {
            return out;
        }
        for (String d : disclosures) {
            if (d == null || d.isEmpty()) {
                continue;
            }
            out.add(new DecodedDisclosure(d, parseDisclosure(d)));
        }
        return out;
    }

    public static String buildSDJWTPresentation(String issuerSignedJWT, List<String> selectedDisclosures) {
        StringBuilder out = new StringBuilder(issuerSignedJWT);
        if (selectedDisclosures != null) {
            for (String sel : selectedDisclosures) {
                if (sel == null || sel.isEmpty()) {
                    continue;
                }
                out.append('~').append(sel);
            }
        }
        return out + "~";
    }

    public static String hashDisclosure(String sdAlg, String disclosure) throws Exception {
        byte[] bytes = disclosure.getBytes(StandardCharsets.UTF_8);
        MessageDigest digest;
        switch (sdAlg) {
            case ALG_SHA256 -> digest = MessageDigest.getInstance("SHA-256");
            case ALG_SHA384 -> digest = MessageDigest.getInstance("SHA-384");
            case ALG_SHA512 -> digest = MessageDigest.getInstance("SHA-512");
            default -> throw new Exception("unsupported sd_alg \"" + sdAlg + "\"");
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest(bytes));
    }

    public static String randomSalt() {
        byte[] buf = new byte[16];
        RANDOM.nextBytes(buf);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
    }

    static DisclosureInfo parseDisclosure(String disc) throws Exception {
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(disc);
            // Go's jose.DecodeSegment: raw base64url, no "=" padding and no stray trailing bits
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(disc)) {
                throw new IllegalArgumentException("not strict base64url");
            }
        } catch (IllegalArgumentException e) {
            throw new Exception("failed to decode disclosure \"" + disc + "\"");
        }
        List<?> arr;
        try {
            // As Go's Unmarshal: nothing after the array, no byte order mark, bad UTF-8 replaced.
            arr = MAPPER.readerFor(new TypeReference<List<?>>() {
            }).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readValue(new String(decoded, StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new Exception("failed to unmarshal disclosure: " + e.getMessage());
        }
        if (arr == null) {
            throw new Exception("failed to unmarshal disclosure: not an array");
        }
        if (arr.size() != 2 && arr.size() != 3) {
            throw new Exception(
                    "invalid disclosure structure: expected 2 or 3 elements, got " + arr.size());
        }
        if (!(arr.get(0) instanceof String salt)) {
            throw new Exception("disclosure salt must be a string");
        }
        if (arr.size() == 3) {
            if (!(arr.get(1) instanceof String fieldName)) {
                throw new Exception("disclosure field name must be a string");
            }
            return new DisclosureInfo(disc, salt, fieldName, arr.get(2), false);
        }
        return new DisclosureInfo(disc, salt, "", arr.get(1), true);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> deepCopyMap(Map<String, Object> source) throws Exception {
        byte[] bytes = MAPPER.writeValueAsBytes(source);
        return MAPPER.readValue(bytes, new TypeReference<Map<String, Object>>() {
        });
    }

    static Map<String, Object> newDisclosurePlaceholder(String digest) {
        Map<String, Object> placeholder = new HashMap<>();
        placeholder.put("...", digest);
        return placeholder;
    }
}
