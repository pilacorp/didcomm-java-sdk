package com.pila.credential.common;

import com.pila.credential.common.jsonmap.JSONMap;
import com.pila.credential.common.jwt.JWTSigner;
import com.pila.credential.common.jwt.JWTVerifier;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.StrictPurposeCheck;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodMaterial;
import com.pila.credential.common.verificationmethod.VerificationMethods;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Purpose, revocation and suite cases shared by docs/parity/03 and 04. */
class ParitySuitesTest {

    private static final String DID = "did:example:suite";
    private static final String VM = DID + "#key-1";

    private static JSONMap document() {
        JSONMap m = new JSONMap();
        m.put("@context", new ArrayList<>(List.of("https://www.w3.org/ns/credentials/v2",
                Map.of("@vocab", "https://example.org/vocab#"))));
        m.put("id", "urn:uuid:suite");
        m.put("type", new ArrayList<>(List.of("VerifiableCredential")));
        m.put("issuer", DID);
        m.put("credentialSubject", new LinkedHashMap<>(Map.of("id", "did:example:s", "n", 30)));
        return m;
    }

    private static DIDDocument secpDoc() throws Exception {
        return VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newSecp256k1VM(DID, "key-1", Vectors.load().get("secpPublic")));
    }

    private static DIDDocument p256Doc(P256SignerProvider signer) throws Exception {
        return VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newP256VM(DID, "key-1", (ECPublicKey) signer.getPublic()));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> proof(JSONMap m) {
        return (Map<String, Object>) m.get("proof");
    }

    private static void refused(JSONMap signed, StaticDocumentResolver r, String key, Object value) {
        JSONMap copy = new JSONMap(signed);
        Map<String, Object> p = new LinkedHashMap<>(proof(signed));
        p.put(key, value);
        copy.put("proof", p);
        boolean ok;
        try {
            ok = copy.verifyProof(r);
        } catch (Exception e) {
            ok = false;
        }
        assertFalse(ok, key + "=" + value);
    }

    /** DI-001, DI-021 to DI-027, DI-044 to DI-046 */
    @Test
    void rdfcProofOptionsAreSigned() throws Exception {
        P256SignerProvider signer = new P256SignerProvider("11".repeat(32));
        StaticDocumentResolver r = new StaticDocumentResolver(p256Doc(signer));
        JSONMap m = document();
        m.addECDSAProofByProvider(signer, VM, "assertionMethod");
        assertTrue(((String) proof(m).get("proofValue")).startsWith("z"));
        assertTrue(m.hasMultibaseProof());
        assertTrue(m.verifyProof(r));
        refused(m, r, "created", "2020-01-01T00:00:00Z");
        refused(m, r, "proofPurpose", "authentication");
        refused(m, r, "nonce", "n");
        refused(m, r, "undefinedByContext:x y", "v");
        refused(m, r, "cryptosuite", "other");
        refused(m, r, "proofValue", "z0OIl");
        refused(m, r, "proofValue", "z2g");
        assertThrows(Exception.class, () -> new JSONMap(m).verifyProof(new StaticDocumentResolver(secpDoc())));

        JSONMap bare = document();
        JSONMap signed = document();
        signed.addECDSAProofByProvider(signer, VM, "assertionMethod");
        assertDoesNotThrow(() -> bare.verifyDetachedProof(r, JSONMap.parseRawToProof(proof(signed))));
        assertFalse(bare.containsKey("proof"));
    }

    /** DI-068, DI-070 to DI-076, DI-078 to DI-082 */
    @Test
    void secp256k1SuiteRefusals() throws Exception {
        DefaultSignerProvider signer = new DefaultSignerProvider(Vectors.SECP_KEY); // returns 65 bytes
        StaticDocumentResolver r = new StaticDocumentResolver(secpDoc());
        var pub = VerificationMethodMaterial.secp256k1PubFromHex(Vectors.load().get("secpPublic"));
        JSONMap m = document();
        m.addEcdsaSecp256k1ProofByProvider(signer, VM, "assertionMethod", null, pub);
        String jws = (String) proof(m).get("jws");
        String[] parts = jws.split("\\.\\.");
        assertEquals("{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"]}",
                new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
        assertTrue(m.verifyProof(r));

        byte[] sig = Base64.getUrlDecoder().decode(parts[1]);
        assertEquals(64, sig.length);
        var n = org.bouncycastle.asn1.sec.SECNamedCurves.getByName("secp256k1").getN();
        byte[] highS = sig.clone();
        System.arraycopy(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32,
                n.subtract(new java.math.BigInteger(1, sig, 32, 32))), 0, highS, 32, 32);
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        refused(m, r, "jws", parts[0] + ".." + b64.encodeToString(highS));
        refused(m, r, "jws", parts[0] + ".." + b64.encodeToString(java.util.Arrays.copyOf(sig, 65)));
        refused(m, r, "jws", jws + "=");
        refused(m, r, "jws", jws.replace("..", "."));
        for (String header : List.of("{\"alg\":\"ES256\",\"b64\":false,\"crit\":[\"b64\"]}",
                "{\"alg\":\"ES256K\",\"crit\":[\"b64\"]}", "{\"alg\":\"ES256K\",\"b64\":false}",
                "{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"],\"kid\":\"added\"}")) {
            refused(m, r, "jws", b64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + ".." + parts[1]);
        }
        refused(m, r, "created", "2020-01-01T00:00:00Z");
        refused(m, r, "proofValue", "added");

        P256SignerProvider other = new P256SignerProvider("11".repeat(32));
        assertThrows(Exception.class, () -> m.verifyProof(new StaticDocumentResolver(p256Doc(other))));
        JSONMap fresh = document();
        assertThrows(Exception.class, () -> fresh.addEcdsaSecp256k1ProofByProvider(signer, VM, "assertionMethod",
                null, other.getPublic()));
        assertThrows(Exception.class, () -> fresh.addEcdsaSecp256k1ProofByProvider(
                new DefaultSignerProvider("22".repeat(32)), VM, "assertionMethod", null, pub));
        assertEquals(document(), fresh);
    }

    /** DI-057 to DI-066 */
    @Test
    void strictPurposeCheck() throws Exception {
        DIDDocument doc = secpDoc();
        VerificationMethodEntry vm = doc.getVerificationMethod().get(0);
        doc.setAssertionMethod(List.of("#key-1"));
        doc.setAuthentication(List.of());
        assertDoesNotThrow(() -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", "not a time"));
        assertThrows(Exception.class, () -> StrictPurposeCheck.enforce(doc, vm, "authentication", ""));
        assertThrows(Exception.class, () -> StrictPurposeCheck.enforce(doc, vm, "keyAgreement", ""));
        // a JSON null in a purpose array reads as "" in Go and is skipped, not a NullPointerException
        doc.setAssertionMethod(java.util.Arrays.asList(null, "#key-1"));
        assertDoesNotThrow(() -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", "not a time"));
        assertTrue(com.pila.credential.common.verificationmethod.Selector.idInPurposeArray("did:x#key-1", "did:x",
                java.util.Arrays.asList(null, "#key-1")));
        doc.setAssertionMethod(List.of("#key-1"));
        vm.setRevoked("2026-01-02T00:00:00Z");
        vm.setRevocationReason("superseded");
        assertDoesNotThrow(() -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", "2026-01-01T00:00:00Z"));
        for (String created : List.of("2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z", "not a time")) {
            assertThrows(Exception.class, () -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", created));
        }
        vm.setRevocationReason("keyCompromise");
        assertThrows(Exception.class,
                () -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", "2026-01-01T00:00:00Z"));
        vm.setRevoked(null);
        assertThrows(Exception.class,
                () -> StrictPurposeCheck.enforce(doc, vm, "assertionMethod", "2026-01-01T00:00:00Z"));
    }

    private static String jwt(String payload) throws Exception {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String header = "{\"alg\":\"ES256K\",\"kid\":\"" + VM + "\",\"typ\":\"vc+jwt\"}";
        String input = b64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        return input + "." + new JWTSigner(Vectors.SECP_KEY).signString(input);
    }

    /** CM-064, CM-072, CM-088 to CM-094 */
    @Test
    void jwtRevocationUsesIat() throws Exception {
        DIDDocument doc = secpDoc();
        JWTVerifier verifier = new JWTVerifier(new StaticDocumentResolver(doc));
        String base = "{\"iss\":\"" + DID + "\",\"exp\":1";
        long before = java.time.Instant.parse("2026-01-01T00:00:00Z").getEpochSecond();
        String plain = jwt(base + "}");
        assertDoesNotThrow(() -> verifier.verifyJWT(plain)); // exp is not checked here
        for (String bad : List.of(base + "}{}", base + ",\"iat\":\"1\"}", base + ",\"iat\":0}")) {
            String token = jwt(bad);
            assertThrows(Exception.class, () -> verifier.verifyJWT(token), bad);
        }

        VerificationMethodEntry vm = doc.getVerificationMethod().get(0);
        vm.setRevoked("2026-01-02T00:00:00Z");
        String early = jwt(base + ",\"iat\":" + before + "}");
        String late = jwt(base + ",\"iat\":" + (before + 86400) + "}");
        assertDoesNotThrow(() -> verifier.verifyJWT(early));
        assertThrows(Exception.class, () -> verifier.verifyJWT(late));
        assertThrows(Exception.class, () -> verifier.verifyJWT(plain));
        vm.setRevocationReason("keyCompromise");
        assertThrows(Exception.class, () -> verifier.verifyJWT(early));
    }
}
