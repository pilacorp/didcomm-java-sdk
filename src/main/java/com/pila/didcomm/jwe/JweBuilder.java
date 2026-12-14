package com.pila.didcomm.jwe;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public final class JweBuilder {
    private JweBuilder() {}

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final String PROTECTED = base64url(
            "{\"alg\":\"ECDH-ES\",\"crv\":\"secp256k1\",\"enc\":\"A256GCM\",\"typ\":\"application/didcomm-encrypted+json\"}"
                    .getBytes(StandardCharsets.UTF_8));

    public static String base64url(byte[] input) {
        return URL_ENCODER.encodeToString(input);
    }

    /** The envelope exactly as Go writes it (2-space indent); every value is base64url, so nothing needs escaping. */
    public static String build(byte[] iv, byte[] ciphertext, byte[] tag) {
        return "{\n  \"protected\": \"" + PROTECTED
                + "\",\n  \"iv\": \"" + base64url(iv)
                + "\",\n  \"ciphertext\": \"" + base64url(ciphertext)
                + "\",\n  \"tag\": \"" + base64url(tag) + "\"\n}";
    }
}
