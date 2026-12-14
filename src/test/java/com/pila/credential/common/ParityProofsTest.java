package com.pila.credential.common;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.crypto.Crypto;
import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.ecdsasd.EcdsaSd;
import com.pila.credential.common.ecdsasd.Pointer;
import com.pila.credential.common.jsonmap.JSONMap;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.RSASignerProvider;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.JWK;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodKeyKind;
import com.pila.credential.common.verificationmethod.VerificationMethods;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Parity cases of docs/parity/04-proofs-and-canonicalization.md; vectors come from go-credential-sdk v1.14.1. */
class ParityProofsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String DID = "did:example:rsa";
    private static final String VM = DID + "#key-1";

    private static JSONMap document(String issuer) {
        JSONMap m = new JSONMap();
        m.put("@context", new ArrayList<>(List.of("https://www.w3.org/ns/credentials/v2",
                Map.of("@vocab", "https://example.org/vocab#"))));
        m.put("id", "urn:uuid:jws");
        m.put("type", new ArrayList<>(List.of("VerifiableCredential")));
        m.put("issuer", issuer);
        m.put("credentialSubject", new LinkedHashMap<>(Map.of("id", "did:example:s", "n", 1000000)));
        return m;
    }


    /** DI-067 */
    @Test
    void suiteFollowsTheKey() throws Exception {
        assertEquals("DataIntegrityProof", JSONMap.signingSuiteForKey(VerificationMethodKeyKind.P256));
        assertEquals("EcdsaSecp256k1Signature2019", JSONMap.signingSuiteForKey(VerificationMethodKeyKind.SECP256K1));
        assertThrows(Exception.class, () -> JSONMap.signingSuiteForKey(VerificationMethodKeyKind.RSA));
    }

    /** DI-031 to DI-034, DI-049, DI-050 */
    @Test
    void proofSetAndExternalSigningInputs() throws Exception {
        JSONMap doc = document(DID);
        StaticDocumentResolver resolver = new StaticDocumentResolver();
        assertThrows(Exception.class, () -> doc.verifyProof(resolver));
        doc.put("proof", List.of(Map.of("type", "x", "verificationMethod", VM), "not an object"));
        assertThrows(IllegalArgumentException.class, () -> doc.verifyProof(resolver, VM));
        Proof proof = new Proof();
        proof.setType("DataIntegrityProof");
        proof.setCryptosuite("ecdsa-rdfc-2019");
        assertThrows(Exception.class, () -> doc.proofHashData(new byte[31], proof));
        assertEquals(64, doc.proofHashData(doc.getDocumentDigest(), proof).length);
    }


    /** DI-145, DI-150, DI-151, DI-158 */
    @Test
    void pointerArrayTokens() throws Exception {
        assertEquals(List.of("a", 1), Pointer.parsePointer("/a/01"));
        assertEquals(List.of("a", 1), Pointer.parsePointer("/a/+1"));
        assertEquals(List.of("a", "١"), Pointer.parsePointer("/a/١"));
        Map<String, Object> doc = Map.of("a", List.of("x", "y"), "o", Map.of("0", 1));
        for (String bad : List.of("/a/", "/a/-1", "/a/1a", "/a/99999999999999999999", "/a/2", "/o/0")) {
            assertThrows(Exception.class, () -> Pointer.checkPointers(doc, List.of(bad)), bad);
        }
        assertEquals(null, Pointer.selectJsonLd(doc, List.of()));
    }


    // --- JwtProof2020 binding (DI-101 to DI-105) ---------------------------

    private static String token(Map<String, Object> payload) throws Exception {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String input = b64.encodeToString("{\"alg\":\"ES256K\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(MAPPER.writeValueAsBytes(payload));
        byte[] sig = new DefaultSignerProvider(Vectors.SECP_KEY)
                .sign(MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8)));
        return input + "." + b64.encodeToString(sig);
    }

    private static DIDDocument secpDoc() throws Exception {
        return VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newSecp256k1VM(DID, "key-1", Vectors.secpPublic()));
    }

    private static boolean verify(JSONMap doc, Map<String, Object> payload) throws Exception {
        doc.put("proof", new HashMap<>(Map.of("type", "JwtProof2020", "verificationMethod", VM,
                "created", "2026-01-02T00:00:00Z", "jwt", token(payload))));
        return doc.verifyProof(new StaticDocumentResolver(secpDoc()));
    }

    private static JSONMap dated() {
        JSONMap doc = document(DID);
        doc.put("validFrom", "2026-01-01T00:00:00Z");
        return doc;
    }

    private static JSONMap with(Consumer<JSONMap> change) {
        JSONMap doc = dated();
        change.accept(doc);
        return doc;
    }

}
