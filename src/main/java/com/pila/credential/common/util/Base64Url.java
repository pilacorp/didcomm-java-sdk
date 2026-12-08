package com.pila.credential.common.util;

import java.util.Base64;

/**
 * Go's {@code base64.RawURLEncoding}: URL alphabet, no "=" padding (the JDK decoder would take padding) and CR/LF
 * skipped (the JDK decoder would refuse them).
 */
public final class Base64Url {
    private Base64Url() {
    }

    /** @throws IllegalArgumentException on padding or a character outside the URL alphabet */
    public static byte[] decode(String s) {
        if (s.indexOf('=') >= 0) {
            throw new IllegalArgumentException("illegal base64url data: padding");
        }
        return Base64.getUrlDecoder().decode(s.replace("\r", "").replace("\n", ""));
    }
}
