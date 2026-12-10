package com.pila.didcomm;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.util.Base64Url;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Decryptor {
    private Decryptor() {}

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> NAMES = List.of("protected", "iv", "ciphertext", "tag");

    /**
     * Opens the envelope with the shared secret (Go {@code didcomm.DecryptJWE}); {@code protected} is ignored.
     * Go's second attempt for "old" messages is not ported: it repeats the first one and always fails.
     * Go returns the plaintext bytes unchanged; a Java String cannot hold invalid UTF-8, so a plaintext that is
     * not UTF-8 is refused instead of being rewritten with U+FFFD.
     *
     * @throws IllegalArgumentException on a malformed envelope, a bad key or a failed authentication
     */
    public static String decrypt(String jweStr, byte[] sharedKey) {
        // Go json.Unmarshal into struct{Protected, IV, Ciphertext, Tag string}: keys match exactly, else
        // case-folded (the long s and Kelvin sign fold too), the last match wins, null leaves a member empty.
        Map<String, String> got = new HashMap<>();
        try (JsonParser p = MAPPER.getFactory().createParser(jweStr)) {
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
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(cipher.doFinal(sealed))).toString();
        } catch (GeneralSecurityException | CharacterCodingException e) {
            throw new IllegalArgumentException("decryption failed: " + e.getMessage(), e);
        }
    }

    /** encoding/json's field choice: the exact name, else the one the key case-folds to. */
    private static String field(String key) {
        if (NAMES.contains(key)) {
            return key;
        }
        String folded = key.replace('ſ', 's').replace('K', 'k');
        for (String name : NAMES) {
            if (name.equalsIgnoreCase(folded)) {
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
