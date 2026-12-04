package com.pila.credential.common.sdjwt;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Go's jose.DecodeSegment is raw base64url: no padding, no stray trailing bits. */
class DisclosureStrictTest {
    static final String JSON = "[\"salt\",\"name\",\"v\"]";

    @Test
    void acceptsRawBase64url() throws Exception {
        String d = Base64.getUrlEncoder().withoutPadding().encodeToString(JSON.getBytes(StandardCharsets.UTF_8));
        assertNotNull(SDJWT.parseDisclosure(d));
    }

    @Test
    void refusesPaddingAndStrayBits() {
        String padded = Base64.getUrlEncoder().encodeToString("[\"a\",\"b\",\"c\"]".getBytes(StandardCharsets.UTF_8));
        assertTrue(padded.endsWith("="), padded);
        assertThrows(Exception.class, () -> SDJWT.parseDisclosure(padded));
        // "WyJhIiwiYiIsImMiXQ" is the raw form; flipping the unused low bits of the last char keeps the bytes
        String raw = padded.replace("=", "");
        char last = raw.charAt(raw.length() - 1);
        String stray = raw.substring(0, raw.length() - 1) + (char) (last == 'Q' ? 'R' : last + 1);
        assertThrows(Exception.class, () -> SDJWT.parseDisclosure(stray));
    }
}
