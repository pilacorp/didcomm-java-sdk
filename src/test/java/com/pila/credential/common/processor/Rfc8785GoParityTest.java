package com.pila.credential.common.processor;

import com.pila.credential.didv2.Rfc8785;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Expected values observed by running go-credential-sdk's jsoncanonicalizer.Transform. */
class Rfc8785GoParityTest {

    private static String jcs(String in) throws Exception {
        return new String(Rfc8785.transform(in.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
    }

    // DI-235, DI-236, DI-237, DI-238, DI-239, DI-240, DI-241
    @Test
    void acceptsAndRefusesLikeGo() throws Exception {
        // members sorted by UTF-16 code units (U+1F600 sorts before U+FB33), no whitespace
        assertEquals("{\"\\r\":2,\"1\":5,\"\u0080\":6,\"\u00f6\":[true,false,null],\"\u20ac\":1,\"\ud83d\ude00\":3,\"\ufb33\":4}",
                jcs(" { \"\\u20ac\" : 1 , \"\\r\" : 2 , \"\\ud83d\\ude00\" : 3 , \"\\ufb33\" : 4 , \"1\" : 5 ,"
                        + " \"\\u0080\" : 6 , \"\\u00f6\" : [ true , false , null ] } "));
        assertEquals("{\"a\":\"\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f/\u00e9\u00e9\u007f\u2028<>&\"}",
                jcs("{\"a\":\"\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\\/\u00e9\\u00e9\\u007f\\u2028<>&\"}"));
        assertEquals("{\"a\":\"\ufffd\"}", jcs("{\"a\":\"\\ud800\\u0041\"}"));
        assertEquals("{\"a\":[0,0,1e+21,100000000000000000000,0.000001,1e-7,333333333.3333333,1e+30,4.5,0.002,1e-27,"
                + "9007199254740992]}", jcs("{\"a\":[-0,-0.0,1e21,1e20,0.000001,1e-7,333333333.33333329,1E30,4.50,2e-3,"
                + "0.000000000000000000000000001,9007199254740993]}"));
        assertEquals("[]", jcs("\t[ ]\r\n"));
        String[][] refused = {
            {"{\"a\":\"\\ud800x\"}", "Missing surrogate"},
            {"{\"a\":\"\\ud800\\n\"}", "Missing surrogate"},
            {"{\"a\":\"\\x\"}", "Unexpected escape"},
            {"{\"a\":\"\n\"}", "Unterminated string"},
            {"{\"a\":\"\\u12\"}", "escape"},
            {"{\"a\":\"\\u+041\"}", "escape"},
            {"{\"a\":NaN}", "NaN"},
            {"{\"a\":Infinity}", "Infinity"},
            {"{\"a\":-Infinity}", "Infinity"},
            {"{\"a\":1e999}", "Invalid JSON number"},
            {"1", "Expected '{'"},
            {"true", "Expected '{'"},
            {"", "EOF"},
            {"{}x", "Improperly terminated"},
            {"{} {}", "Improperly terminated"},
            {"[],", "Improperly terminated"},
            {"{\u00e9:1}", "non-ASCII"},
            {"{\"a\":\u00e9}", "non-ASCII"},
            {"{\"a\":}", "Missing argument"},
            {"[1,]", "Missing argument"},
            {"{\"a\":1,}", "Expected '\"'"},
            {"{\"a\" 1}", "Expected ':'"},
            {"{\"a\":1", "EOF"},
            {"{\"a\":1,\"a\":1}", "Duplicate key"},
            {"{\"a\":tru}", "tru"},
        };
        for (String[] c : refused) {
            Exception e = assertThrows(Exception.class, () -> jcs(c[0]), c[0]);
            org.junit.jupiter.api.Assertions.assertTrue(e.getMessage().contains(c[1]), c[0] + ": " + e.getMessage());
        }
        for (double d : new double[] {Double.NaN, Double.POSITIVE_INFINITY}) {
            assertThrows(Exception.class, () -> Rfc8785.numberToJson(d));
        }
    }

    @Test
    void numbersFollowEs6LikeGo() throws Exception {
        assertEquals("{\"a\":10000000}", jcs("{\"a\":1e7}"));
        assertEquals("{\"a\":12345678}", jcs("{\"a\":12345678}"));
        assertEquals("{\"a\":0.0001}", jcs("{\"a\":1e-4}"));
        assertEquals("{\"a\":1e+21}", jcs("{\"a\":1e21}"));
        assertEquals("{\"a\":1.2345678e+25}", jcs("{\"a\":1.2345678e25}"));
        assertEquals("{\"a\":0.000001}", jcs("{\"a\":0.000001}"));
        assertEquals("{\"a\":1e-7}", jcs("{\"a\":1e-7}"));
        assertEquals("{\"a\":0}", jcs("{\"a\":-0}"));
        assertEquals("{\"a\":100,\"b\":1.5}", jcs("{\"a\":100,\"b\":1.5}"));
        assertEquals("{\"a\":0.1,\"b\":123456789012345680000}", jcs("{\"a\":0.1,\"b\":123456789012345678901}"));
        assertEquals("{\"a\":1e+300,\"c\":5e-324}", jcs("{\"a\":1e300,\"c\":5e-324}"));
    }

    @Test
    void rejectsWhatGoRejects() {
        assertThrows(Exception.class, () -> jcs("{\"a\":1,\"a\":2}")); // duplicate key
        assertThrows(Exception.class, () -> jcs("1")); // top-level scalar
        assertThrows(Exception.class, () -> jcs("\"x\""));
        assertThrows(Exception.class, () -> jcs("{\"a\":\"\\ud800\"}")); // lone surrogate
    }

    @Test
    void capsNestingDepthAt1000() throws Exception {
        assertEquals("[".repeat(1000) + "]".repeat(1000), jcs("[".repeat(1000) + "]".repeat(1000)));
        assertThrows(Exception.class, () -> jcs("[".repeat(1001) + "]".repeat(1001)));
        assertThrows(Exception.class, () -> jcs("{\"a\":".repeat(1001) + "1" + "}".repeat(1001)));
        assertThrows(Exception.class, () -> jcs("[".repeat(1_000_000))); // must not StackOverflowError
    }

    @Test
    void sortsAndEscapesLikeGo() throws Exception {
        assertEquals("[3,1,{\"a\":2,\"b\":1}]", jcs("[3,1,{\"b\":1,\"a\":2}]"));
        assertEquals("{\"a\":\"\u20ac\\n\",\"b\":\"\u00e9\"}", jcs("{\"b\":\"\\u00e9\",\"a\":\"\\u20ac\\n\"}"));
        assertEquals("{\"a\":\"\uD83D\uDE00\"}", jcs("{\"a\":\"\\ud83d\\ude00\"}"));
    }
}
