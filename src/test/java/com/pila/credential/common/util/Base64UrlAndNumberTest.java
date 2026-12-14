package com.pila.credential.common.util;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.didv2.Rfc8785;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

class Base64UrlAndNumberTest {
    @Test
    void paddingIsRefusedLikeGoRawUrlEncoding() {
        assertArrayEquals(new byte[] {'a'}, Base64Url.decode("YQ"));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("YQ=="));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("a+b/"));
    }

    @Test
    void longNonNumberFailsFast() throws Exception {
        byte[] json = ("{\"a\":" + "1".repeat(200_000) + "x}").getBytes(StandardCharsets.UTF_8);
        long t0 = System.nanoTime();
        assertThrows(Exception.class, () -> Rfc8785.transform(json));
        assertTrue((System.nanoTime() - t0) / 1e9 < 3, "quadratic backtracking");
        assertEquals("{\"a\":1.5}", new String(Rfc8785.transform("{\"a\":1.50}".getBytes()), StandardCharsets.UTF_8));
    }
}
