package com.pila.didcomm;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

public final class Decryptor {
    private Decryptor() {}

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    /**
     * Opens the envelope with the shared secret (Go {@code didcomm.DecryptJWE}); {@code protected} is ignored.
     * Go's second attempt for "old" messages is not ported: it repeats the first one and always fails.
     *
     * @throws IllegalArgumentException on a malformed envelope, a bad key or a failed authentication
     */
    public static String decrypt(String jweStr, byte[] sharedKey) {
        JsonNode jwe;
        try {
            jwe = MAPPER.readTree(jweStr);
        } catch (Exception e) {
            throw new IllegalArgumentException("unmarshal error: " + e.getMessage(), e);
        }
        if (jwe == null || !jwe.isObject()) {
            throw new IllegalArgumentException("unmarshal error: not a JSON object");
        }
        byte[] iv = field(jwe, "iv");
        byte[] ciphertext = field(jwe, "ciphertext");
        byte[] tag = field(jwe, "tag");
        if (iv.length != 12 || tag.length != 16) {
            throw new IllegalArgumentException("decryption failed: iv must be 12 bytes and tag 16 bytes");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(sharedKey, "AES"), new GCMParameterSpec(128, iv));
            cipher.update(ciphertext);
            return new String(cipher.doFinal(tag), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("decryption failed: " + e.getMessage(), e);
        }
    }

    /** Unpadded base64url, as Go's RawURLEncoding (the JDK decoder alone would accept padding). */
    private static byte[] field(JsonNode jwe, String name) {
        JsonNode n = jwe.get(name);
        if (n == null || !n.isTextual() || n.asText().indexOf('=') >= 0) {
            throw new IllegalArgumentException("base64url decode error: " + name);
        }
        try {
            return Base64.getUrlDecoder().decode(n.asText());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("base64url decode error: " + name + ": " + e.getMessage(), e);
        }
    }
}
