package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Strict base64url and strict JSON shared by the jose classes (Go package {@code jose}). The JSON reader is
 * written here because Jackson keeps the last duplicate key and accepts input Go refuses.
 */
public final class Jose {
    public static final int MAX_JSON_DEPTH = 64;
    /** encoding/json's own nesting limit, which is what {@link #decodeJsonStringMember} applies. */
    private static final int MAX_SYNTAX_DEPTH = 10000;

    private Jose() {
    }

    // ---- base64url

    public static String encodeSegment(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Refuses padding, line breaks, stray characters and non-zero trailing bits: one spelling per byte string. */
    public static byte[] decodeSegment(String s) throws JoseException {
        try {
            byte[] b = Base64.getUrlDecoder().decode(s);
            if (!encodeSegment(b).equals(s)) {
                throw malformed("base64url is not in canonical form");
            }
            return b;
        } catch (IllegalArgumentException e) {
            throw malformed("base64url: " + e.getMessage());
        }
    }

    static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- reading

    /** Exactly one JSON value: Map (insertion order), List, String, {@link JsonNumber}, Boolean or null. */
    public static Object decodeJson(byte[] data) throws JoseException {
        Reader r = new Reader(utf8(data));
        Object v = r.value(0);
        r.end();
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> decodeJsonObject(byte[] data) throws JoseException {
        if (decodeJson(data) instanceof Map<?, ?> m) {
            return (Map<String, Object>) m;
        }
        throw malformed("JSON value is not an object");
    }

    /**
     * The top-level string member {@code name} of a JSON object, or null when absent, building no other value.
     * Duplicate keys inside other members and {@link #MAX_JSON_DEPTH} are left to {@link #decodeJson}.
     */
    public static String decodeJsonStringMember(byte[] data, String name) throws JoseException {
        Reader r = new Reader(utf8(data));
        r.skip(); // syntax check of the whole input
        r.end();
        r.i = 0;
        r.space();
        if (r.s.charAt(r.i) != '{') {
            throw malformed("JSON value is not an object");
        }
        r.i++;
        int member = -1;
        r.space();
        while (r.s.charAt(r.i) != '}') {
            boolean isName = r.string().equals(name);
            r.expect(':');
            r.space();
            if (isName) {
                if (member >= 0) {
                    throw malformed("JSON: duplicate key " + quote(name));
                }
                member = r.i;
            }
            r.skip();
            r.space();
            if (r.s.charAt(r.i) == ',') {
                r.i++;
                r.space();
            }
        }
        if (member < 0) {
            return null;
        }
        if (r.s.charAt(member) != '"') {
            throw malformed("JSON: member " + quote(name) + " is not a string");
        }
        r.i = member;
        return r.string();
    }

    private static String utf8(byte[] data) throws JoseException {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e) {
            throw malformed("JSON is not valid UTF-8");
        }
    }

    static JoseException malformed(String m) {
        return new JoseException(Code.MALFORMED, "jose: malformed: " + m);
    }

    private static final class Reader {
        final String s;
        int i;

        Reader(String s) {
            this.s = s;
        }

        void space() {
            while (i < s.length() && " \t\n\r".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
        }

        void end() throws JoseException {
            space();
            if (i < s.length()) {
                throw malformed("JSON: data after the value");
            }
        }

        private char peek() throws JoseException {
            if (i >= s.length()) {
                throw malformed("JSON: unexpected end of input");
            }
            return s.charAt(i);
        }

        void expect(char c) throws JoseException {
            space();
            if (peek() != c) {
                throw malformed("JSON: expected '" + c + "'");
            }
            i++;
        }

        Object value(int depth) throws JoseException {
            space();
            char c = peek();
            if (c == '{' || c == '[') {
                if (depth >= MAX_JSON_DEPTH) {
                    throw malformed("JSON: nesting deeper than " + MAX_JSON_DEPTH);
                }
                i++;
                return c == '{' ? object(depth) : array(depth);
            }
            return scalar();
        }

        private Map<String, Object> object(int depth) throws JoseException {
            Map<String, Object> m = new LinkedHashMap<>();
            space();
            if (peek() == '}') {
                i++;
                return m;
            }
            do {
                space();
                String k = string();
                if (m.containsKey(k)) {
                    throw malformed("JSON: duplicate key " + quote(k));
                }
                expect(':');
                m.put(k, value(depth + 1));
            } while (more('}'));
            return m;
        }

        private List<Object> array(int depth) throws JoseException {
            List<Object> a = new ArrayList<>();
            space();
            if (peek() == ']') {
                i++;
                return a;
            }
            do {
                a.add(value(depth + 1));
            } while (more(']'));
            return a;
        }

        /** True after a ',', false after the closing bracket. */
        private boolean more(char close) throws JoseException {
            space();
            char c = peek();
            i++;
            if (c == ',') {
                return true;
            }
            if (c == close) {
                return false;
            }
            throw malformed("JSON: expected ',' or '" + close + "'");
        }

        private Object scalar() throws JoseException {
            char c = peek();
            if (c == '"') {
                return string();
            }
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            int start = i;
            if (c == '-') {
                i++;
            }
            if (i < s.length() && s.charAt(i) == '0') {
                i++;
            } else {
                digits();
            }
            if (i < s.length() && s.charAt(i) == '.') {
                i++;
                digits();
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
                    i++;
                }
                digits();
            }
            return new JsonNumber(s.substring(start, i));
        }

        private void digits() throws JoseException {
            int start = i;
            while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                i++;
            }
            if (i == start) {
                throw malformed("JSON: invalid value");
            }
        }

        String string() throws JoseException {
            if (peek() != '"') {
                throw malformed("JSON: expected a string");
            }
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = peek();
                i++;
                if (c == '"') {
                    break;
                }
                if (c < 0x20) {
                    throw malformed("JSON: control character in string");
                }
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                char e = peek();
                i++;
                switch (e) {
                    case '"', '\\', '/' -> b.append(e);
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> b.append(hex4());
                    default -> throw malformed("JSON: invalid escape");
                }
            }
            // encoding/json reads an escaped surrogate that is not half of a pair as U+FFFD.
            for (int k = 0; k < b.length(); k++) {
                char c = b.charAt(k);
                if (Character.isHighSurrogate(c) && k + 1 < b.length() && Character.isLowSurrogate(b.charAt(k + 1))) {
                    k++;
                } else if (Character.isSurrogate(c)) {
                    b.setCharAt(k, '�');
                }
            }
            return b.toString();
        }

        private char hex4() throws JoseException {
            int r = 0;
            for (int k = 0; k < 4; k++) {
                char c = peek();
                i++;
                int d = c < 128 ? Character.digit(c, 16) : -1;
                if (d < 0) {
                    throw malformed("JSON: invalid unicode escape");
                }
                r = r << 4 | d;
            }
            return (char) r;
        }

        /** Checks the syntax of one value without building it and without recursion. */
        void skip() throws JoseException {
            StringBuilder open = new StringBuilder(); // the closing bracket of every open container
            while (true) {
                space();
                char c = peek();
                if (c == '{' || c == '[') {
                    i++;
                    open.append(c == '{' ? '}' : ']');
                    if (open.length() > MAX_SYNTAX_DEPTH) {
                        throw malformed("JSON: exceeded max depth");
                    }
                    space();
                    if (peek() != open.charAt(open.length() - 1)) {
                        if (c == '{') {
                            string();
                            expect(':');
                        }
                        continue;
                    }
                    i++; // empty container
                    open.setLength(open.length() - 1);
                } else {
                    scalar();
                }
                while (open.length() > 0 && !more(open.charAt(open.length() - 1))) {
                    open.setLength(open.length() - 1);
                }
                if (open.length() == 0) {
                    return;
                }
                if (open.charAt(open.length() - 1) == '}') {
                    space();
                    string();
                    expect(':');
                }
            }
        }
    }

    // ---- writing

    /**
     * Compact JSON as Go's encoder with HTML escaping off: keys sorted by UTF-8 bytes, non-ASCII raw, U+2028 and
     * U+2029 escaped, unpaired surrogates written as U+FFFD escapes.
     */
    public static byte[] encodeJson(Object v) throws JoseException {
        StringBuilder b = new StringBuilder();
        write(b, v, 0);
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void write(StringBuilder b, Object v, int depth) throws JoseException {
        if (depth > 1000) {
            throw unencodable("value nests too deeply (a cycle?)");
        }
        if (v == null) {
            b.append("null");
        } else if (v instanceof String s) {
            writeString(b, s);
        } else if (v instanceof Boolean || v instanceof Integer || v instanceof Long || v instanceof Short
                || v instanceof Byte || v instanceof BigInteger || v instanceof BigDecimal || v instanceof JsonNumber) {
            b.append(v);
        } else if (v instanceof Double || v instanceof Float) {
            writeFloat(b, (Number) v);
        } else if (v instanceof Map<?, ?> m) {
            TreeMap<String, Object> sorted = new TreeMap<>(Jose::compareUtf8);
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!(e.getKey() instanceof String k)) {
                    throw unencodable("object key is not a string");
                }
                sorted.put(k, e.getValue());
            }
            b.append('{');
            String sep = "";
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                b.append(sep);
                sep = ",";
                writeString(b, e.getKey());
                b.append(':');
                write(b, e.getValue(), depth + 1);
            }
            b.append('}');
        } else if (v instanceof Collection<?> || v instanceof Object[]) {
            b.append('[');
            String sep = "";
            for (Object el : v instanceof Object[] a ? Arrays.asList(a) : (Collection<?>) v) {
                b.append(sep);
                sep = ",";
                write(b, el, depth + 1);
            }
            b.append(']');
        } else {
            throw unencodable("unsupported type " + v.getClass().getName());
        }
    }

    /** encoding/json's float form: plain between 1e-6 and 1e21, else exponent. */
    private static void writeFloat(StringBuilder b, Number v) throws JoseException {
        double d = v.doubleValue();
        if (!Double.isFinite(d)) {
            throw unencodable("unsupported value " + d);
        }
        BigDecimal dec = d == 0 || !(v instanceof Double)
                ? new BigDecimal(v.toString()).stripTrailingZeros()
                : com.pila.credential.common.processor.Processor.shortestDecimal(Math.abs(d)); // not Double.toString: JDK 17 is not shortest
        if (d < 0 && v instanceof Double) {
            dec = dec.negate();
        }
        double abs = Math.abs(d);
        if (abs != 0 && (abs < 1e-6 || abs >= 1e21)) {
            int exp = dec.precision() - 1 - dec.scale();
            b.append(dec.movePointLeft(exp).toPlainString()).append(exp < 0 ? "e" : "e+").append(exp);
        } else {
            b.append(d == 0 && 1 / d < 0 ? "-0" : dec.toPlainString());
        }
    }

    /** Byte order of the UTF-8 forms, which is code point order. */
    static int compareUtf8(String a, String b) {
        for (int i = 0, j = 0; i < a.length() && j < b.length(); ) {
            int x = a.codePointAt(i);
            int y = b.codePointAt(j);
            if (x != y) {
                return Integer.compare(x, y);
            }
            i += Character.charCount(x);
            j += Character.charCount(y);
        }
        return Integer.compare(a.length(), b.length());
    }

    private static void writeString(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x2028 || c == 0x2029) {
                        b.append(String.format("\\%c%04x", 'u', (int) c));
                    } else if (Character.isHighSurrogate(c) && i + 1 < s.length()
                            && Character.isLowSurrogate(s.charAt(i + 1))) {
                        b.append(c).append(s.charAt(++i));
                    } else if (Character.isSurrogate(c)) {
                        b.append('\\').append("ufffd");
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        b.append('"');
    }

    private static JoseException unencodable(String m) {
        return new JoseException(Code.INVALID_ARGUMENT, "jose: invalid argument: encode JSON: " + m);
    }

    /** A value taken from a token, quoted and cut to 32 UTF-8 bytes at a character boundary, for error text. */
    public static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        int bytes = 0;
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
            if (bytes > 32) {
                break;
            }
            if (cp == '"' || cp == '\\') {
                b.append('\\').appendCodePoint(cp);
            } else if (Character.isISOControl(cp)) {
                b.append(String.format("\\x%02x", cp));
            } else {
                b.appendCodePoint(cp);
            }
            i += Character.charCount(cp);
        }
        return b.append(i < s.length() ? "\"..." : "\"").toString();
    }
}
