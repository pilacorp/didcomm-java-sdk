package com.pila.credential.common.util;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.didv2.Rfc8785;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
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

    /** One JSON object and nothing after it (Go {@code json.Unmarshal} into a map); null for the literal null. */
    public static Map<String, Object> parseObject(byte[] json) throws IOException {
        return MAPPER.readValue(json, new TypeReference<LinkedHashMap<String, Object>>() {
        });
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
        } else if (v instanceof Number) {
            out.append(v);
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
}
