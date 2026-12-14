package com.pila.credential.common.sdjwt;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.common.util.Base64Url;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Go's common/sdjwt and common/jwt decode with the non-strict {@code base64.RawURLEncoding}: no "=" padding, but
 * CR/LF are skipped and stray trailing bits are accepted. (Go's separate jose package is strict.)
 */
class DisclosureStrictTest {
    // ["a","b","c"]
    static final String RAW = "WyJhIiwiYiIsImMiXQ";

    @Test
    void acceptsWhatGoRawUrlEncodingAccepts() throws Exception {
        assertNotNull(SDJWT.parseDisclosure(RAW));
        assertNotNull(SDJWT.parseDisclosure(RAW.substring(0, 4) + "\r\n" + RAW.substring(4)));
        assertNotNull(SDJWT.parseDisclosure(RAW.substring(0, RAW.length() - 1) + "R"));
        assertArrayEquals("hi".getBytes(StandardCharsets.UTF_8), Base64Url.decode("a\nG\rk"));
    }

    @Test
    void refusesPadding() {
        String padded = Base64.getUrlEncoder().encodeToString("[\"a\",\"b\",\"c\"]".getBytes(StandardCharsets.UTF_8));
        assertTrue(padded.endsWith("="), padded);
        assertThrows(Exception.class, () -> SDJWT.parseDisclosure(padded));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode(padded));
    }
}
