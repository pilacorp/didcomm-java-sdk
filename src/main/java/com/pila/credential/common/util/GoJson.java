package com.pila.credential.common.util;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.didv2.Rfc8785;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON the way Go's {@code encoding/json} writes and reads it, for the places where the bytes are observable
 * (JWT segments, contents) or where accept/refuse must match.
 */
public final class GoJson {
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private GoJson() {
    }

    /**
     * Creates a Jackson parser that refuses a leading UTF-8 BOM or UTF-16/UTF-32 auto-detection and replaces
     * invalid UTF-8 bytes one-for-one with U+FFFD, matching Go's {@code encoding/json}.
     */
    public static JsonParser createParser(byte[] json) throws IOException {
        if (json.length >= 3 && (json[0] & 0xff) == 0xEF && (json[1] & 0xff) == 0xBB && (json[2] & 0xff) == 0xBF) {
            throw new JsonParseException(null, "invalid character 'ï' looking for beginning of value");
        }
        return MAPPER.getFactory().createParser(
                new java.io.InputStreamReader(new java.io.ByteArrayInputStream(goUtf8(json)), StandardCharsets.UTF_8));
    }

    /**
     * One JSON object and nothing after it (Go {@code json.Unmarshal} into a map); null for the literal null.
     * Like Go: an invalid UTF-8 byte is U+FFFD (one per byte), {@code -0} is negative zero, and a number
     * float64 cannot hold is an error (Jackson would make it Infinity).
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(byte[] json) throws IOException {
        try (JsonParser p = createParser(json)) {
            JsonToken t = p.nextToken();
            Map<String, Object> out = null;
            if (t == JsonToken.START_OBJECT) {
                out = (Map<String, Object>) value(p);
            } else if (t != JsonToken.VALUE_NULL) {
                throw new JsonParseException(p, "json: cannot unmarshal " + t + " into Go value of type map[string]interface {}");
            }
            if (p.nextToken() != null) {
                throw new JsonParseException(p, "invalid character after top-level value");
            }
            return out;
        }
    }

    private static Object value(JsonParser p) throws IOException {
        switch (p.currentToken()) {
            case START_OBJECT: {
                Map<String, Object> m = new LinkedHashMap<>();
                while (p.nextToken() == JsonToken.FIELD_NAME) {
                    String k = p.currentName();
                    p.nextToken();
                    m.put(k, value(p));
                }
                return m;
            }
            case START_ARRAY: {
                List<Object> l = new ArrayList<>();
                while (p.nextToken() != JsonToken.END_ARRAY) {
                    l.add(value(p));
                }
                return l;
            }
            case VALUE_NUMBER_INT: {
                if ("-0".equals(p.getText())) {
                    return -0.0;
                }
                Number n = p.getNumberValue();
                if (Double.isInfinite(n.doubleValue())) {
                    throw new JsonParseException(p, "json: cannot unmarshal number " + p.getText() + " into float64");
                }
                return n;
            }
            case VALUE_NUMBER_FLOAT: {
                double d = p.getDoubleValue();
                if (Double.isInfinite(d) || Double.isNaN(d)) {
                    throw new JsonParseException(p, "json: cannot unmarshal number " + p.getText() + " into float64");
                }
                return d;
            }
            case VALUE_STRING:
                return p.getText();
            case VALUE_TRUE:
                return Boolean.TRUE;
            case VALUE_FALSE:
                return Boolean.FALSE;
            default:
                return null;
        }
    }

    /** utf8.DecodeRune's rules: each byte that does not start or continue a valid sequence becomes U+FFFD. */
    private static byte[] goUtf8(byte[] b) {
        java.io.ByteArrayOutputStream out = null;
        for (int i = 0; i < b.length; ) {
            int c = b[i] & 0xff;
            int n = c < 0x80 ? 1 : 0;
            if (c >= 0xC2 && c <= 0xDF) {
                n = cont(b, i + 1, 0x80, 0xBF) ? 2 : 0;
            } else if (c >= 0xE0 && c <= 0xEF) {
                n = cont(b, i + 1, c == 0xE0 ? 0xA0 : 0x80, c == 0xED ? 0x9F : 0xBF) && cont(b, i + 2, 0x80, 0xBF) ? 3 : 0;
            } else if (c >= 0xF0 && c <= 0xF4) {
                n = cont(b, i + 1, c == 0xF0 ? 0x90 : 0x80, c == 0xF4 ? 0x8F : 0xBF) && cont(b, i + 2, 0x80, 0xBF)
                        && cont(b, i + 3, 0x80, 0xBF) ? 4 : 0;
            }
            if (n == 0) {
                if (out == null) {
                    out = new java.io.ByteArrayOutputStream(b.length + 8);
                    out.write(b, 0, i);
                }
                out.write(0xEF);
                out.write(0xBF);
                out.write(0xBD);
                i++;
            } else {
                if (out != null) {
                    out.write(b, i, n);
                }
                i += n;
            }
        }
        return out == null ? b : out.toByteArray();
    }

    private static boolean cont(byte[] b, int i, int lo, int hi) {
        return i < b.length && (b[i] & 0xff) >= lo && (b[i] & 0xff) <= hi;
    }

    /** Go {@code json.Marshal}: compact, keys in byte order, {@code < > & U+2028 U+2029} escaped. */
    public static byte[] marshal(Object value) throws Exception {
        StringBuilder out = new StringBuilder();
        write(out, value);
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void write(StringBuilder out, Object v) throws Exception {
        if (v == null) {
            out.append("null");
        } else if (v instanceof String s) {
            writeString(out, s);
        } else if (v instanceof Boolean) {
            out.append(v);
        } else if (v instanceof Double || v instanceof Float) {
            double d = ((Number) v).doubleValue();
            // ES6 and Go agree on the form except for negative zero.
            out.append(d == 0 && Double.doubleToRawLongBits(d) < 0 ? "-0" : Rfc8785.numberToJson(d));
        } else if (v instanceof Number n) {
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new IllegalArgumentException("json: unsupported value: " + v);
            }
            if (v instanceof java.math.BigInteger || v instanceof java.math.BigDecimal) {
                out.append(d == 0 && Double.doubleToRawLongBits(d) < 0 ? "-0" : Rfc8785.numberToJson(d));
            } else {
                out.append(v);
            }
        } else if (v instanceof Map<?, ?> m) {
            String[] keys = m.keySet().stream().map(String::valueOf).toArray(String[]::new);
            Arrays.sort(keys, (a, b) -> Arrays.compareUnsigned(a.getBytes(StandardCharsets.UTF_8),
                    b.getBytes(StandardCharsets.UTF_8)));
            out.append('{');
            for (int i = 0; i < keys.length; i++) {
                if (i > 0) {
                    out.append(',');
                }
                writeString(out, keys[i]);
                out.append(':');
                write(out, m.get(keys[i]));
            }
            out.append('}');
        } else if (v instanceof Collection<?> c) {
            out.append('[');
            boolean first = true;
            for (Object e : c) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                write(out, e);
            }
            out.append(']');
        } else {
            // arrays, POJOs, java.time values: whatever Jackson makes of them, then written as above
            write(out, MAPPER.convertValue(v, Object.class));
        }
    }

    private static void writeString(StringBuilder out, String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == 0x2028 || c == 0x2029) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    /**
     * Go's {@code strings.EqualFold} (simple Unicode folding, so the Kelvin sign folds to k and the long s
     * to s). Java's {@code equalsIgnoreCase} also folds U+0130 {@code İ} and U+0131 {@code ı} to ASCII {@code i},
     * which Go's {@code encoding/json} and {@code strings.EqualFold} do not.
     */
    public static boolean equalFold(String a, String b) {
        int[] x = a.codePoints().toArray();
        int[] y = b.codePoints().toArray();
        if (x.length != y.length) {
            return false;
        }
        for (int i = 0; i < x.length; i++) {
            if (x[i] != y[i] && (!foldable(x[i]) || !foldable(y[i]) || fold(x[i]) != fold(y[i]))) {
                return false;
            }
        }
        return true;
    }

    private static boolean foldable(int cp) {
        return cp != 0x130 && cp != 0x131;
    }

    private static int fold(int cp) {
        return Character.toLowerCase(Character.toUpperCase(cp));
    }
}
