package com.pila.didcomm;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.pila.credential.common.util.Base64Url;
import com.pila.credential.common.util.GoJson;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Decryptor {
    private Decryptor() {}

    private static final List<String> NAMES = List.of("protected", "iv", "ciphertext", "tag");

    /**
     * Opens the envelope with the shared secret (Go {@code didcomm.DecryptJWE}) and returns the raw plaintext
     * bytes unchanged; {@code protected} is ignored. Go's second attempt for "old" messages (retrying with
     * {@code sharedKey[:16]} as the GCM authentication tag) is not ported because an unauthenticated fixed prefix
     * of the key can never match a valid AES-GCM tag unless forged.
     *
     * @throws IllegalArgumentException on a malformed envelope, a bad key or a failed authentication
     */
    public static byte[] decryptBytes(String jweStr, byte[] sharedKey) {
        // Go json.Unmarshal into struct{Protected, IV, Ciphertext, Tag string}: keys match exactly, else
        // case-folded (the long s and Kelvin sign fold too; dotless/dotted I do not), the last match wins,
        // null leaves a member empty, and a leading UTF-8 BOM is refused.
        Map<String, String> got = new HashMap<>();
        try (JsonParser p = GoJson.createParser(jweStr.getBytes(StandardCharsets.UTF_8))) {
            if (p.nextToken() != JsonToken.START_OBJECT) {
                throw new IllegalArgumentException("unmarshal error: not a JSON object");
            }
            while (p.nextToken() == JsonToken.FIELD_NAME) {
                String name = field(p.currentName());
                JsonToken t = p.nextToken();
                if (name != null && t == JsonToken.VALUE_STRING) {
                    got.put(name, p.getText());
                } else if (name != null && t != JsonToken.VALUE_NULL) {
                    throw new IllegalArgumentException("unmarshal error: " + name + " is not a string");
                }
                p.skipChildren();
            }
            if (p.nextToken() != null) {
                throw new IllegalArgumentException("unmarshal error: invalid character after top-level value");
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("unmarshal error: " + e.getMessage(), e);
        }
        byte[] iv = decode(got, "iv");
        byte[] ciphertext = decode(got, "ciphertext");
        byte[] tag = decode(got, "tag");
        if (iv.length != 12) { // Go's gcm.Open panics on another nonce size
            throw new IllegalArgumentException("decryption failed: iv must be 12 bytes");
        }
        try {
            // Go opens ciphertext||tag in one piece, so where the two fields split does not matter
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(sharedKey, "AES"), new GCMParameterSpec(128, iv));
            byte[] sealed = Arrays.copyOf(ciphertext, ciphertext.length + tag.length);
            System.arraycopy(tag, 0, sealed, ciphertext.length, tag.length);
            return cipher.doFinal(sealed);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("decryption failed: " + e.getMessage(), e);
        }
    }

    /**
     * Opens the envelope with the shared secret (Go {@code didcomm.DecryptJWE}) and decodes the plaintext as UTF-8
     * (malformed sequences become U+FFFD, since a Java {@code String} holds UTF-16 code units rather than raw bytes);
     * use {@link #decryptBytes(String, byte[])} for arbitrary binary plaintexts.
     *
     * @throws IllegalArgumentException on a malformed envelope, a bad key or a failed authentication
     */
    public static String decrypt(String jweStr, byte[] sharedKey) {
        return new String(decryptBytes(jweStr, sharedKey), StandardCharsets.UTF_8);
    }

    /** encoding/json's field choice: the exact name, else the one the key case-folds to. */
    private static String field(String key) {
        if (NAMES.contains(key)) {
            return key;
        }
        for (String name : NAMES) {
            if (GoJson.equalFold(name, key)) {
                return name;
            }
        }
        return null;
    }

    /** A missing or null member is "", which decodes to no bytes; no padding, CR and LF skipped, like RawURLEncoding. */
    private static byte[] decode(Map<String, String> got, String name) {
        try {
            return Base64Url.decode(got.getOrDefault(name, ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("base64url decode error: " + name + ": " + e.getMessage(), e);
        }
    }
}
