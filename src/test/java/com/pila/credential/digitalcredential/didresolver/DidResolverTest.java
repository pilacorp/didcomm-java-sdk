package com.pila.credential.digitalcredential.didresolver;

import com.pila.credential.digitalcredential.issuerkey.IssuerKey;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.digitalcredential.didresolver.DidResolver.*;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

class DidResolverTest {
    static final String DID = "did:example:abc";
    // P-256 Multikey from the W3C CID spec examples.
    static final String MB = "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

    static DidResolver resolver(String json) {
        return new DidResolver(d -> json.getBytes(StandardCharsets.UTF_8), null);
    }

    static String doc(String vmExtra) {
        return "{\"id\":\"" + DID + "\",\"verificationMethod\":[{\"id\":\"" + DID + "#k1\",\"controller\":\"" + DID
                + "\",\"type\":\"Multikey\",\"publicKeyMultibase\":\"" + MB + "\"" + vmExtra + "}],"
                + "\"assertionMethod\":[\"#k1\"]}";
    }

    @Test
    void readsAssertionKey() throws Exception {
        List<IssuerKey> keys = resolver(doc("")).keys(DID);
        assertEquals(1, keys.size());
        assertEquals(DID + "#k1", keys.get(0).kid());
    }

    @Test
    void revokedKeyCompromiseOrNoReasonIsDropped_softReasonKept() throws Exception {
        String rev = ",\"revoked\":\"2020-01-01T00:00:00Z\"";
        assertTrue(resolver(doc(rev)).keys(DID).isEmpty());
        assertTrue(resolver(doc(rev + ",\"revocationReason\":\"keyCompromise\"")).keys(DID).isEmpty());
        assertEquals(1, resolver(doc(rev + ",\"revocationReason\":\"superseded\"")).keys(DID).size());
        assertTrue(resolver(doc(",\"expires\":\"2020-01-01T00:00:00Z\"")).keys(DID).isEmpty());
        assertTrue(resolver(doc(",\"revoked\":\"garbage\"")).keys(DID).isEmpty());
    }

    @Test
    void refusesWhatGoRefuses() {
        assertThrows(IssuerNotSupportedException.class, () -> resolver(doc("")).keys("https://x.example"));
        assertThrows(IssuerNotSupportedException.class, () -> resolver(doc("")).keys("did:example:a/b"));
        assertThrows(NoUsableKeyException.class, () -> resolver(doc("").replace(DID + "\",\"v", "did:other:x\",\"v")).keys(DID));
        assertThrows(NoUsableKeyException.class, () -> resolver("{\"didDocumentMetadata\":{\"deactivated\":true}}").keys(DID));
        assertThrows(IssuerNotSupportedException.class, () -> resolver(
                "{\"didResolutionMetadata\":{\"error\":{\"type\":\"https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED\"}}}").keys(DID));
        // a method of another controller does not belong to this document
        assertThrows(Exception.class, () -> { // duplicate keys in the JSON are refused
            resolver("{\"id\":\"" + DID + "\",\"id\":\"x\"}").keys(DID);
        });
    }

    @Test
    void foreignControllerSkipped() throws Exception {
        String d = doc("").replace("\"controller\":\"" + DID + "\"", "\"controller\":\"did:other:z\"");
        assertTrue(resolver(d).keys(DID, Instant.now()).isEmpty());
    }

    // ---- key material and JSON reader, as Go's jwk.ToPublicKey and jose.DecodeJSONObject

    static Map<String, Object> jwk(String alg) throws Exception {
        java.security.KeyPairGenerator g = alg.equals("secp256k1")
                ? java.security.KeyPairGenerator.getInstance("EC", "BC")
                : java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec(alg.equals("secp256k1") ? "secp256k1" : "secp256r1"));
        return new java.util.LinkedHashMap<>(com.pila.credential.jose.Jwk.fromPublicKey(g.generateKeyPair().getPublic()));
    }

    static String jwkDoc(Map<String, Object> jwk) {
        StringBuilder b = new StringBuilder("{");
        jwk.forEach((k, v) -> b.append(b.length() > 1 ? "," : "").append('"').append(k).append("\":")
                .append(v instanceof String str && !str.startsWith("[") ? '"' + str.replace("\n", "\\n") + '"' : v));
        String vm = "{\"id\":\"" + DID + "#k1\",\"controller\":\"" + DID + "\",\"type\":\"JsonWebKey\",\"publicKeyJwk\":"
                + b + "}}";
        return "{\"id\":\"" + DID + "\",\"verificationMethod\":[" + vm + "],\"assertionMethod\":[\"#k1\"]}";
    }

    static int keys(Map<String, Object> jwk) throws Exception {
        return resolver(jwkDoc(jwk)).keys(DID).size();
    }

    @Test
    void keyMaterialIsAsStrictAsGoJwkToPublicKey() throws Exception {
        assertEquals(1, keys(jwk("P-256")));
        assertEquals(1, keys(jwk("secp256k1")));
        Map<String, Object> m = jwk("P-256");
        m.put("d", "AQ"); // Go's "JWK with d" case: a private key is refused
        assertEquals(0, keys(m));
        for (Object[] member : new Object[][] {{"alg", "ES256"}, {"use", "enc"}, {"key_ops", "[\"sign\"]"}}) {
            Map<String, Object> k = jwk("secp256k1");
            k.put((String) member[0], member[1]);
            assertEquals(0, keys(k), member[0].toString());
        }
        Map<String, Object> ok = jwk("secp256k1");
        ok.put("alg", "ES256K");
        ok.put("use", "sig");
        ok.put("key_ops", "[\"verify\"]");
        assertEquals(1, keys(ok));

        Map<String, Object> shortX = jwk("P-256");
        byte[] x = java.util.Base64.getUrlDecoder().decode((String) shortX.get("x"));
        shortX.put("x", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.Arrays.copyOfRange(x, 1, 32)));
        assertEquals(0, keys(shortX)); // 31 bytes: Go wants exactly 32
        Map<String, Object> lf = jwk("P-256");
        lf.put("x", ((String) lf.get("x")).substring(0, 10) + "\n" + ((String) lf.get("x")).substring(10));
        assertEquals(0, keys(lf));
        Map<String, Object> pad = jwk("P-256");
        String xs = (String) pad.get("x");
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        pad.put("x", xs.substring(0, 42) + alphabet.charAt(alphabet.indexOf(xs.charAt(42)) ^ 1)); // stray low bit set
        assertEquals(0, keys(pad));
    }

    @Test
    void publicKeyHexOnlyStripsALowerCaseZeroX() throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC", "BC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256k1"));
        byte[] point = ((org.bouncycastle.jce.interfaces.ECPublicKey) g.generateKeyPair().getPublic()).getQ().getEncoded(true);
        String hex = com.pila.credential.didv2.Hex.encode(point);
        for (String h : new String[] {hex, "0x" + hex, "0X" + hex}) {
            String d = "{\"id\":\"" + DID + "\",\"verificationMethod\":[{\"id\":\"" + DID + "#k1\",\"controller\":\"" + DID
                    + "\",\"type\":\"EcdsaSecp256k1VerificationKey2019\",\"publicKeyHex\":\"" + h + "\"}],\"assertionMethod\":[\"#k1\"]}";
            assertEquals(h.startsWith("0X") ? 0 : 1, resolver(d).keys(DID).size(), h);
        }
    }

    @Test
    void jsonReaderIsAsStrictAsJoseDecodeJson() throws Exception {
        String good = doc("");
        byte[] bom = ("\uFEFF" + good).getBytes(StandardCharsets.UTF_8);
        assertThrows(NoUsableKeyException.class, () -> new DidResolver(d -> bom, null).keys(DID));
        // 64 levels in all are read, a 65th is not (Go caps at 64)
        String deep = "{\"id\":\"" + DID + "\",\"x\":" + "[".repeat(63) + "]".repeat(63) + "}";
        assertEquals(0, resolver(deep).keys(DID).size());
        String tooDeep = "{\"id\":\"" + DID + "\",\"x\":" + "[".repeat(64) + "]".repeat(64) + "}";
        assertThrows(NoUsableKeyException.class, () -> resolver(tooDeep).keys(DID));
        // encoded lone surrogate bytes ED A0 80
        byte[] head = ("{\"id\":\"" + DID + "\",\"x\":\"").getBytes(StandardCharsets.UTF_8);
        byte[] bad = new byte[head.length + 5];
        System.arraycopy(head, 0, bad, 0, head.length);
        bad[head.length] = (byte) 0xED;
        bad[head.length + 1] = (byte) 0xA0;
        bad[head.length + 2] = (byte) 0x80;
        bad[head.length + 3] = '"';
        bad[head.length + 4] = '}';
        assertThrows(NoUsableKeyException.class, () -> new DidResolver(d -> bad, null).keys(DID));
    }

    /** jose.DecodeJSONObject reads an escaped lone surrogate as U+FFFD before it looks for duplicate keys. */
    @Test
    void duplicatesAreFoundAfterSurrogatesBecomeReplacementCharacters() {
        assertThrows(NoUsableKeyException.class, () -> resolver(
                "{\"id\":\"" + DID + "\",\"z\\ud800\":1,\"z\\udbff\":2}").keys(DID));
        // two methods whose ids differ only in a lone surrogate are one id
        String a = "{\"id\":\"" + DID + "#k\\ud800\",\"controller\":\"" + DID + "\",\"type\":\"Multikey\",\"publicKeyMultibase\":\"" + MB + "\"}";
        String b = a.replace("ud800", "udbff").replace(MB, "z" + "1".repeat(10));
        assertThrows(NoUsableKeyException.class, () -> resolver("{\"id\":\"" + DID + "\",\"verificationMethod\":[" + a + "," + b
                + "],\"assertionMethod\":[\"" + DID + "#k\\ud800\"]}").keys(DID));
    }

    /** Numbers are kept as text (json.Number): 1.0 and 1.00 are two definitions of one id. */
    @Test
    void numbersAreComparedAsText() {
        String a = "{\"id\":\"#k1\",\"controller\":\"" + DID + "\",\"type\":\"Multikey\",\"publicKeyMultibase\":\"" + MB + "\",\"n\":1.0}";
        String b = a.replace("1.0", "1.00");
        assertThrows(NoUsableKeyException.class, () -> resolver("{\"id\":\"" + DID + "\",\"verificationMethod\":[" + a + "," + b
                + "],\"assertionMethod\":[\"#k1\"]}").keys(DID));
    }
}
