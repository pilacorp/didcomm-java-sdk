package com.pila.didcomm;

import com.pila.didcomm.ecdh.Secp256k1;
import com.pila.didcomm.jwe.JweBuilder;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/** DIDComm parity; expected values come from go-credential-sdk v1.14.1. */
class DidcommTest {
    private static final String PUB = "039c2283702214062a04efb6707db8308ff566c38f93adb93193b175d4f9b354b7";
    private static final String PRIV = "2c79686425aee8002cb189bf294f2d52ca43851797c7b6e78a7dc361c4373e46";
    private static final byte[] KEY = HexFormat.of()
            .parseHex("880002a55d85e2b186353f29687a633be899dc4e87391513e90feb0be074ca9d");
    private static final String TEXT = "héllo <world> & 😀";
    private static final String GO_ENVELOPE = "{\n  \"protected\": \"eyJhbGciOiJFQ0RILUVTIiwiY3J2Ijoic2VjcDI1NmsxIiwiZW5jIjoiQTI1NkdDTSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24ifQ\",\n  \"iv\": \"akXok9xL1a1mFCC8\",\n  \"ciphertext\": \"BO_JVHauBXSQsUroIQMdzEnv1tOr\",\n  \"tag\": \"S8v8qComxYB6XCZtuR4UEQ\"\n}";

    private static String secret(String pub, String priv) {
        return HexFormat.of().formatHex(Secp256k1.deriveSharedSecret(pub, priv));
    }

    private static byte[] b64(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    @Test // DM-001, DM-002, DM-003
    void keyAgreement() {
        assertArrayEquals(KEY, Secp256k1.deriveSharedSecret(PUB, PRIV));
        var spec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256k1");
        String a = "01".repeat(32);
        String b = "02".repeat(32);
        var pa = spec.getG().multiply(new java.math.BigInteger(a, 16)).normalize();
        var pb = spec.getG().multiply(new java.math.BigInteger(b, 16)).normalize();
        String expected = secret(HexFormat.of().formatHex(pb.getEncoded(true)), a);
        assertEquals(expected, secret(HexFormat.of().formatHex(pa.getEncoded(true)), b));
        byte[] uncompressed = pb.getEncoded(false);
        assertEquals(expected, secret(HexFormat.of().formatHex(uncompressed), a));
        uncompressed[0] = (byte) (6 + (uncompressed[64] & 1));
        assertEquals(expected, secret(HexFormat.of().formatHex(uncompressed), a));
    }

    @Test // DM-004, DM-005
    void keyInputs() {
        for (String bad : new String[] { "0x" + PUB, "02ff", "", "00", PUB + "00", "zz" }) {
            assertThrows(IllegalArgumentException.class, () -> secret(bad, PRIV), bad);
        }
        for (String bad : new String[] { "zz", "0x" + PRIV, "abc", "", "00".repeat(32) }) {
            assertThrows(IllegalArgumentException.class, () -> secret(PUB, bad), bad);
        }
        assertEquals(PUB.substring(2), secret(PUB, "01"));
        assertEquals(PUB.substring(2),
                secret(PUB, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142"));
        assertEquals(secret(PUB, PRIV), secret(PUB, PRIV + "ff"));
        assertEquals("4ed5c61d01a5fe4c534b600616cd247dc1bac0631ea6e11b564e82186e487c86",
                secret(PUB, "ff".repeat(32)));
    }

    @Test // DM-006, DM-007, DM-008, DM-009, DM-A02..DM-A05
    void envelopeIsByteCompatibleWithGo() {
        assertEquals(TEXT, Decryptor.decrypt(GO_ENVELOPE, KEY));
        assertEquals(GO_ENVELOPE, JweBuilder.build(b64("akXok9xL1a1mFCC8"), b64("BO_JVHauBXSQsUroIQMdzEnv1tOr"),
                b64("S8v8qComxYB6XCZtuR4UEQ")));
        String one = Encryptor.encrypt(KEY, TEXT);
        String two = Encryptor.encrypt(KEY, TEXT);
        assertNotEquals(one, two);
        assertTrue(one.matches("(?s)\\{\n  \"protected\": \"[\\w-]+\",\n  \"iv\": \"[\\w-]{16}\",\n"
                + "  \"ciphertext\": \"[\\w-]*\",\n  \"tag\": \"[\\w-]{22}\"\n}"), one);
        assertEquals(TEXT, Decryptor.decrypt(one, KEY));
    }

    private static void fails(String envelope, byte[] key, String prefix) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Decryptor.decrypt(envelope, key), envelope);
        assertTrue(e.getMessage().startsWith(prefix), e.getMessage());
    }

    @Test // DM-010, DM-011, DM-012, DM-013, DM-014, DM-015, DM-016, DM-017
    void decryptRejections() {
        fails("not json", KEY, "unmarshal error");
        fails(GO_ENVELOPE + "x", KEY, "unmarshal error");
        fails("[]", KEY, "unmarshal error");
        fails(GO_ENVELOPE, new byte[32], "decryption failed");
        fails(GO_ENVELOPE.replace("akXok", "bkXok"), KEY, "decryption failed");
        fails(GO_ENVELOPE.replace("BO_JV", "CO_JV"), KEY, "decryption failed");
        fails(GO_ENVELOPE.replace("S8v8q", "T8v8q"), KEY, "decryption failed");
        assertEquals(TEXT, Decryptor.decrypt(GO_ENVELOPE.replaceFirst("eyJ", "abc"), KEY));
        assertEquals(TEXT, Decryptor.decrypt(GO_ENVELOPE.replaceFirst("\"protected\": \"[^\"]+\",", ""), KEY));
        fails(GO_ENVELOPE, new byte[31], "decryption failed");
        fails(GO_ENVELOPE.replace("S8v8qComxYB6XCZtuR4UEQ", "S8v8qComxYB6XCZtuR4UEQ=="), KEY, "base64url");
        fails(GO_ENVELOPE.replace("akXok9xL1a1mFCC8", "!!"), KEY, "base64url");
        fails("{}", KEY, "decryption failed"); // no iv: Go gcm.Open would panic on an empty nonce
        fails(GO_ENVELOPE.replace("akXok9xL1a1mFCC8", "akXok9xL"), KEY, "decryption failed");
        assertThrows(RuntimeException.class, () -> Encryptor.encrypt(new byte[31], TEXT));
        // legacy shape: the tag field holds key[:16]
        fails(GO_ENVELOPE.replace("S8v8qComxYB6XCZtuR4UEQ",
                JweBuilder.base64url(java.util.Arrays.copyOf(KEY, 16))), KEY, "decryption failed");
    }

    /** Go decodes into a struct and opens ciphertext||tag: these envelopes decrypt there (probe-verified). */
    @Test
    void envelopeIsReadLikeGosStruct() {
        String ct = "BO_JVHauBXSQsUroIQMdzEnv1tOr";
        String tag = "S8v8qComxYB6XCZtuR4UEQ";
        String iv = "akXok9xL1a1mFCC8";
        byte[] whole = new byte[b64(ct).length + 16];
        System.arraycopy(b64(ct), 0, whole, 0, b64(ct).length);
        System.arraycopy(b64(tag), 0, whole, b64(ct).length, 16);
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String all = enc.encodeToString(whole);
        String head = enc.encodeToString(java.util.Arrays.copyOf(whole, whole.length - 5));
        String rest = enc.encodeToString(java.util.Arrays.copyOfRange(whole, whole.length - 5, whole.length));
        String ivPart = "{\"iv\":\"" + iv + "\",";
        // the tag may be empty, missing, null or split off at any byte
        assertEquals(TEXT, Decryptor.decrypt(ivPart + "\"ciphertext\":\"" + all + "\",\"tag\":\"\"}", KEY));
        assertEquals(TEXT, Decryptor.decrypt(ivPart + "\"ciphertext\":\"" + all + "\"}", KEY));
        assertEquals(TEXT, Decryptor.decrypt(ivPart + "\"ciphertext\":\"" + all + "\",\"tag\":null}", KEY));
        assertEquals(TEXT, Decryptor.decrypt(ivPart + "\"ciphertext\":\"" + head + "\",\"tag\":\"" + rest + "\"}", KEY));
        // member names fold case (the long s and Kelvin sign too, but NOT dotless/dotted I) and the last match wins; null changes nothing
        assertEquals(TEXT, Decryptor.decrypt("{\"IV\":\"" + iv + "\",\"CipherText\":\"" + ct + "\",\"TAG\":\"" + tag + "\"}", KEY));
        assertEquals(TEXT, Decryptor.decrypt("{\"iv\":\"!!\",\"IV\":\"" + iv + "\",\"ciphertext\":\"" + ct + "\","
                + "\"tag\":\"" + tag + "\",\"Tag\":null,\"Key\":5}", KEY));
        assertEquals(TEXT, Decryptor.decrypt("{\"iv\":\"" + iv + "\",\"İV\":\"!!\",\"ıv\":\"!!\",\"ciphertext\":\"" + ct + "\",\"tag\":\"" + tag + "\"}", KEY));
        fails("{\"iv\":\"" + iv + "\",\"IV\":\"!!\",\"ciphertext\":\"" + ct + "\",\"tag\":\"" + tag + "\"}", KEY, "base64url");
        fails("{\"iv\":5}", KEY, "unmarshal error");
        fails("\uFEFF" + GO_ENVELOPE, KEY, "unmarshal error"); // leading UTF-8 BOM refused like Go
        // RawURLEncoding skips CR and LF
        assertEquals(TEXT, Decryptor.decrypt("{\"iv\":\"akXok9xL\\r\\n1a1mFCC8\",\"ciphertext\":\"" + ct + "\",\"tag\":\"" + tag + "\"}", KEY));
    }

    /** Go returns the plaintext bytes unchanged; decryptBytes returns the exact bytes and decrypt decodes as UTF-8. */
    @Test
    void nonUtf8PlaintextBytesAreReturnedUnchanged() throws Exception {
        byte[] iv = new byte[12];
        byte[] rawPlaintext = {(byte) 0xff, (byte) 0xfe, (byte) 0xfd, 0x00, (byte) 0x80, 'a'};
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        c.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(KEY, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, iv));
        byte[] sealed = c.doFinal(rawPlaintext);
        String env = JweBuilder.build(iv, java.util.Arrays.copyOf(sealed, rawPlaintext.length),
                java.util.Arrays.copyOfRange(sealed, rawPlaintext.length, sealed.length));
        assertArrayEquals(rawPlaintext, Decryptor.decryptBytes(env, KEY));
        assertEquals(new String(rawPlaintext, java.nio.charset.StandardCharsets.UTF_8), Decryptor.decrypt(env, KEY));
    }
}
