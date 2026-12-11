package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.pila.credential.jose.JoseTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** Cases JO-001..027, JO-078..093, JO-162 (and the JO-A01..A05, A15..A17 API). */
class JoseJsonTest {

    @Test // JO-001..004, JO-A01
    void base64url() throws Exception {
        for (byte[] b : List.of(new byte[0], new byte[] {0}, new byte[] {(byte) 0xff, (byte) 0xfe}, utf8("héllo"))) {
            String s = Jose.encodeSegment(b);
            assertFalse(s.contains("="));
            assertArrayEquals(b, Jose.decodeSegment(s));
        }
        for (String bad : List.of("QR", "QQ\n", "Q\rQ", "QQ==", "+A", "/A", "Q", "Q Q")) {
            fails(Code.MALFORMED, () -> Jose.decodeSegment(bad));
        }
    }

    private static void rejects(String json) {
        fails(Code.MALFORMED, () -> Jose.decodeJson(utf8(json)));
    }

    @Test // JO-005..014, JO-A02
    void strictDecode() throws Exception {
        rejects("{\"a\":1,\"a\":2}");
        rejects("{\"x\":{\"a\":1,\"a\":2}}");
        rejects("[{\"a\":1,\"a\":2}]");
        rejects("{\"a\":1,\"\\u0061\":2}");
        for (String bad : List.of("{}x", "{}{}", "{}1", "1true", "01", "1.", ".5", "+1", "-", "\"a\tb\"",
                "{\"a\":1,}", "[1,]", "\"\\x\"", "\"\\u12\"", "tru", "truex", "\uFEFF{}", "", "NaN")) {
            rejects(bad);
        }
        assertEquals(Map.of(), Jose.decodeJson(utf8(" {} \r\n\t")));
        fails(Code.MALFORMED, () -> Jose.decodeJson(new byte[] {'"', (byte) 0xff, '"'}));
        fails(Code.MALFORMED, () -> Jose.decodeJson(new byte[] {'"', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"'}));
        assertEquals("12345678901234567890123", Jose.decodeJson(utf8("12345678901234567890123")).toString());
        for (String bad : List.of("[]", "\"s\"", "1", "")) {
            fails(Code.MALFORMED, () -> Jose.decodeJsonObject(utf8(bad)));
        }
        assertEquals(List.of(), Jose.decodeJson(utf8("[]")));
        Jose.decodeJson(utf8("[".repeat(64) + "]".repeat(64)));
        Jose.decodeJson(utf8("{\"a\":".repeat(64) + "1" + "}".repeat(64)));
        rejects("[".repeat(65) + "]".repeat(65));
        rejects("[".repeat(1 << 20));
    }

    private static String member(String json, String name) throws Exception {
        return Jose.decodeJsonStringMember(utf8(json), name);
    }

    @Test // JO-015..023, JO-A03 (expected values from Go v1.14.1)
    void stringMember() throws Exception {
        fails(Code.MALFORMED, () -> member("{\"iss\":\"a\",\"iss\":\"b\"}", "iss"));
        fails(Code.MALFORMED, () -> member("{\"iss\":\"a\",\"\\u0069ss\":\"b\"}", "iss"));
        assertEquals("top", member(" {\"x\":\"iss\",\"o\":{\"iss\":\"no\"},\"a\":[{\"iss\":1}],\"\\u0069ss\" : \"top\" } ", "iss"));
        for (String bad : List.of("{\"iss\":\"a\"", "{\"iss\":\"a\",}", "{}x", "[\"iss\"]", "{\"a\":[1}", "{\"a\" 1}")) {
            fails(Code.MALFORMED, () -> member(bad, "iss"));
        }
        fails(Code.MALFORMED, () -> member("{\"iss\":[" + "1,".repeat(100000) + "1]}", "iss"));
        StringBuilder big = new StringBuilder("{");
        for (int i = 0; i < (1 << 17); i++) {
            big.append("\"k").append(i).append("\":{},");
        }
        assertEquals("v", member(big.append("\"iss\":\"v\"}").toString(), "iss"));
        assertNull(member("{\"a\":1,\"b\":[],\"c\":{}}", "iss"));
        // JO-021: other members are not checked here
        assertEquals("i", member("{\"a\":{\"x\":1,\"x\":2},\"iss\":\"i\"}", "iss"));
        assertEquals("i", member("{\"a\":" + "[".repeat(100) + "]".repeat(100) + ",\"iss\":\"i\"}", "iss"));
        fails(Code.MALFORMED, () -> member("{\"a\":" + "[".repeat(10000) + "]".repeat(10000) + "}", "iss"));
        fails(Code.MALFORMED, () -> Jose.decodeJsonStringMember(new byte[] {'{', '"', (byte) 0xff, '"', ':', '1', '}'}, "iss"));
        assertEquals("v", member("{\"\\ud800\":\"v\"}", "\uFFFD"));
        assertEquals("\uFFFDx", member("{\"iss\":\"\\udc00x\"}", "iss"));
    }

    @Test // JO-024..027, JO-A04: bytes produced by Go's jose.EncodeJSON
    void encodeMatchesGo() throws Exception {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("b", "<a&b>é\u2028\u2029\u0001\u007f\t\b\f");
        m.put("a", Arrays.asList(1.0, 100.0, 1e21, 1e-7, -0.0, 0.5, 123456789012345.0, 1e-6));
        m.put("\uE000", 1);
        m.put("\uD83D\uDE00", 2);
        m.put("n", Jose.decodeJson(utf8("1.50")));
        m.put("z", null);
        m.put("e", List.of());
        m.put("o", Map.of());
        assertEquals("{\"a\":[1,100,1e+21,1e-7,-0,0.5,123456789012345,0.000001],"
                + "\"b\":\"<a&b>é\\u2028\\u2029\\u0001\u007f\\t\\b\\f\",\"e\":[],\"n\":1.50,\"o\":{},\"z\":null,"
                + "\"\uE000\":1,\"\uD83D\uDE00\":2}", new String(Jose.encodeJson(m), "UTF-8"));
        for (Object bad : Arrays.asList(Double.NaN, Float.POSITIVE_INFINITY, new Object(), Map.of(1, 2))) {
            fails(Code.INVALID_ARGUMENT, () -> Jose.encodeJson(bad));
        }
        Map<String, Object> cycle = new LinkedHashMap<>();
        cycle.put("c", cycle);
        fails(Code.INVALID_ARGUMENT, () -> Jose.encodeJson(cycle));
    }

    private static Map<String, Object> claims(String json) throws Exception {
        return Jose.decodeJsonObject(utf8(json));
    }

    @Test // JO-078..082, JO-A15
    void numericDate() throws Exception {
        assertEquals(Instant.ofEpochSecond(1, 500_000_000), Jwt.numericDate(Jose.decodeJson(utf8("1.5"))));
        assertEquals(Instant.ofEpochSecond(1000), Jwt.numericDate(Jose.decodeJson(utf8("1e3"))));
        for (Object bad : Arrays.asList("1", Double.NaN, Double.POSITIVE_INFINITY, null, true, 1e300, -1e300)) {
            fails(Code.MALFORMED, () -> Jwt.numericDate(bad));
        }
        String huge = "9".repeat(500);
        assertFalse(fails(Code.MALFORMED, () -> Jwt.numericDate(Jose.decodeJson(utf8(huge + "e999"))))
                .getMessage().contains(huge));
        assertNull(Jwt.dateClaim(claims("{}"), "exp"));
        fails(Code.MALFORMED, () -> Jwt.dateClaim(claims("{\"exp\":\"1\"}"), "exp"));
    }

    @Test // JO-083..087, JO-A16
    void expNbf() throws Exception {
        Instant now = Instant.ofEpochSecond(1000);
        Duration skew = Duration.ofSeconds(10);
        Jwt.checkExpNbf(claims("{}"), now, skew);
        Jwt.checkExpNbf(claims("{\"exp\":991}"), now, skew);
        fails(Code.EXPIRED, () -> Jwt.checkExpNbf(claims("{\"exp\":990}"), now, skew));
        Jwt.checkExpNbf(claims("{\"nbf\":1010}"), now, skew);
        fails(Code.NOT_YET_VALID, () -> Jwt.checkExpNbf(claims("{\"nbf\":1011}"), now, skew));
        fails(Code.MALFORMED, () -> Jwt.checkExpNbf(claims("{\"exp\":\"2000\"}"), now, skew));
        fails(Code.INVALID_ARGUMENT, () -> Jwt.checkExpNbf(claims("{}"), now, Duration.ofNanos(-1)));
        fails(Code.INVALID_ARGUMENT, () -> Jwt.checkExpNbf(claims("{}"), now, Duration.ofSeconds(Long.MIN_VALUE)));
        // a huge skew saturates instead of wrapping
        Jwt.checkExpNbf(claims("{\"exp\":1,\"nbf\":9999999999}"), now, Duration.ofSeconds(Long.MAX_VALUE));
    }

    @Test // JO-088..093, JO-A17
    void audience() throws Exception {
        Jwt.checkAud(claims("{}"), "");
        Jwt.checkAud(claims("{\"aud\":[\"x\",\"me\"]}"), "me");
        Jwt.checkAud(claims("{\"aud\":\"me\"}"), "me");
        fails(Code.AUDIENCE, () -> Jwt.checkAud(claims("{\"aud\":\"x\"}"), "me"));
        fails(Code.AUDIENCE, () -> Jwt.checkAud(claims("{\"aud\":[]}"), "me"));
        fails(Code.AUDIENCE, () -> Jwt.checkAud(claims("{\"aud\":\"\"}"), ""));
        fails(Code.MALFORMED, () -> Jwt.checkAud(claims("{\"aud\":[\"me\",1]}"), "me"));
        fails(Code.MALFORMED, () -> Jwt.checkAud(claims("{\"aud\":{}}"), "me"));
    }

    @Test // JO-162, JO-A05
    void errorTextIsBounded() {
        assertEquals("\"" + "a".repeat(32) + "\"...", Jose.quote("a".repeat(33)));
        assertEquals("\"" + "a".repeat(31) + "\"...", Jose.quote("a".repeat(31) + "é"));
        assertEquals("\"x\\x00\"", Jose.quote("x\0"));
        String alg = "A".repeat(500);
        String token = seg("{\"alg\":\"" + alg + "\"}") + ".." ;
        assertFalse(fails(Code.ALG_NOT_ALLOWED, () -> Jws.verify(token, null, null)).getMessage()
                .contains(alg.substring(0, 40)));
    }
}
