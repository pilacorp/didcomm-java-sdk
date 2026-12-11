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

    /** DI-091 to DI-094, DI-096, DI-099, DI-179: byte-identical detached JWS over the legacy digest. */
    @Test
    void jsonWebSignature2020MatchesGo() throws Exception {
        Vectors v = Vectors.load();
        var priv = KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(v.get("rsaPkcs8"))));
        VerificationMethodEntry vm = new VerificationMethodEntry();
        vm.setId(VM);
        vm.setType("JsonWebKey2020");
        JWK jwk = new JWK();
        jwk.setKty("RSA");
        jwk.setN(v.get("rsaN"));
        jwk.setE(v.get("rsaE"));
        vm.setPublicKeyJwk(jwk);
        StaticDocumentResolver resolver = new StaticDocumentResolver(VerificationMethods.newDIDDocument(DID, vm));

        assertEquals(v.get("legacyDigest"), Vectors.hex(document(DID).canonicalize()));
        for (String alg : List.of("RS256", "RS384", "RS512")) {
            JSONMap doc = document(DID);
            doc.addJWSProof(new RSASignerProvider(priv, alg), VM, "assertionMethod");
            assertEquals(v.get("jws" + alg), ((Map<?, ?>) doc.get("proof")).get("jws"), alg);
            assertTrue(doc.verifyProof(resolver), alg);
            doc.put("id", "urn:uuid:other");
            assertThrows(Exception.class, () -> doc.verifyProof(resolver));
        }
        for (String alg : List.of("PS256", "PS384", "PS512")) {
            JSONMap doc = document(DID);
            doc.addJWSProof(new RSASignerProvider(priv, alg), VM, "assertionMethod");
            assertTrue(doc.verifyProof(resolver), alg);
        }
        // DI-099: an ECDSA-shaped signature under an RSA alg
        JSONMap doc = document(DID);
        assertThrows(Exception.class, () -> doc.addJWSProof(new DefaultSignerProvider(Vectors.SECP_KEY), VM,
                "assertionMethod"));
        assertFalse(doc.containsKey("proof"));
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

    /** DI-015, DI-113, DI-124 */
    @Test
    void sdBaseProofTakesNoPointers() throws Exception {
        JSONMap doc = document(DID);
        P256SignerProvider signer = new P256SignerProvider("11".repeat(32));
        assertThrows(IllegalArgumentException.class,
                () -> doc.addECDSASDBaseProof(signer, "", "assertionMethod", null));
        doc.addECDSASDBaseProof(signer, VM, "assertionMethod", null, signer.getPublic());
        assertThrows(Exception.class, () -> doc.deriveECDSASD(null)); // nothing to reveal
        String proofValue = (String) ((Map<?, ?>) doc.get("proof")).get("proofValue");
        assertTrue(proofValue.startsWith("u"));
        assertEquals("ecdsa-sd-2023", EcdsaSd.CRYPTOSUITE);

        // DI-117, DI-137: a secp256k1 issuer's 65-byte base signature passes the self-check and verifies
        JSONMap secp = document(DID);
        DefaultSignerProvider issuer = new DefaultSignerProvider(Vectors.SECP_KEY);
        var pub = com.pila.credential.common.verificationmethod.VerificationMethodMaterial
                .secp256k1PubFromHex(Vectors.load().get("secpPublic"));
        secp.addECDSASDBaseProof(issuer, VM, "assertionMethod", List.of("/issuer"), pub);
        assertTrue(secp.verifyProof(new StaticDocumentResolver(secpDoc())));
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

    /** DI-218 to DI-224 */
    @Test
    void secp256k1Primitives() throws Exception {
        Vectors v = Vectors.load();
        byte[] key = Crypto.keyToBytes(Vectors.SECP_KEY);
        assertThrows(Exception.class, () -> Crypto.keyToBytes(Vectors.SECP_KEY.substring(2)));
        assertThrows(Exception.class, () -> Crypto.parsePrivateKey(new byte[31]));
        byte[] message = "{\"a\":\"x\",\"b\":1}".getBytes(StandardCharsets.UTF_8);
        assertEquals(v.get("signMessage"), Crypto.signMessage(key, message));
        byte[] pub = org.bouncycastle.util.encoders.Hex.decode(v.get("secpPublic"));
        byte[] sig = org.bouncycastle.util.encoders.Hex.decode(v.get("signMessage"));
        assertTrue(Crypto.verifySignature(pub, message, sig));
        assertTrue(Crypto.verifySignature(pub, message, java.util.Arrays.copyOf(sig, 64)));
        assertFalse(Crypto.verifySignature(pub, new byte[0], sig));
        assertFalse(Crypto.verifySignature(pub, message, new byte[63]));
        assertTrue(Crypto.verifyJSONSignature(pub, "{\"b\": 1.0, \"a\": \"x\"}".getBytes(StandardCharsets.UTF_8), sig));
        assertFalse(Crypto.verifyJSONSignature(pub, "{".getBytes(StandardCharsets.UTF_8), sig));
        assertTrue(Crypto.verifyKeyPairFromHex(Vectors.SECP_KEY.substring(2), v.get("secpPublic")));
        assertThrows(Exception.class, () -> Crypto.verifyKeyPairFromHex(Vectors.SECP_KEY, v.get("secpPublic")));
        var priv = (java.security.interfaces.ECPrivateKey) Crypto.parsePrivateKey(key);
        var p256 = (java.security.interfaces.ECPublicKey) new P256SignerProvider("11".repeat(32)).getPublic();
        assertFalse(Crypto.verifyKeyPair(priv, p256));
        var own = new P256SignerProvider("11".repeat(32)).getPublic();
        assertThrows(Exception.class, () -> Crypto.verifyEcdsaHex(null, "00", new byte[32]));
        assertThrows(Exception.class, () -> Crypto.verifyEcdsaHex(own, "zz", new byte[32]));
        assertThrows(Exception.class, () -> Crypto.verifyEcdsaHex(own, "00".repeat(63), new byte[32]));
        assertFalse(Crypto.verifyEcdsaHex(own, "01".repeat(64), new byte[32]));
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
                VerificationMethods.newSecp256k1VM(DID, "key-1", Vectors.load().get("secpPublic")));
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

    @Test
    void jwtProofIsBoundToTheDocument() throws Exception {
        long nbf = java.time.Instant.parse("2026-01-01T00:00:00Z").getEpochSecond();
        // the whole document under vc, with agreeing registered claims
        Map<String, Object> full = Map.of("iss", DID, "jti", "urn:uuid:jws", "sub", "did:example:s", "nbf", nbf,
                "vc", dated());
        assertTrue(verify(dated(), full));
        // VC-JWT 1.1: issuer, id, subject id and the date live only in the registered claims
        Map<String, Object> folded = Map.of("iss", DID, "jti", "urn:uuid:jws", "sub", "did:example:s", "nbf", nbf,
                "vc", Map.of("@context", dated().get("@context"), "type", dated().get("type"),
                        "credentialSubject", Map.of("n", 1000000)));
        assertTrue(verify(dated(), folded));
        // the payload is the document
        assertTrue(verify(dated(), new HashMap<>(dated())));

        List<JSONMap> forged = List.of(
                with(d -> d.put("issuer", "did:example:other")),
                with(d -> d.put("id", "urn:uuid:other")),
                with(d -> d.put("validFrom", "2020-01-01T00:00:00Z")),
                with(d -> d.put("extra", "claim")),
                with(d -> d.remove("type")),
                with(d -> d.put("credentialSubject", Map.of("id", "did:example:s", "n", 2))),
                with(d -> d.put("credentialSubject", Map.of("id", "did:example:victim", "n", 1000000))));
        for (JSONMap doc : forged) {
            for (Map<String, Object> payload : List.of(full, folded, new HashMap<String, Object>(dated()))) {
                assertThrows(Exception.class, () -> verify(new JSONMap(doc), payload), doc + " " + payload);
            }
        }
        assertThrows(Exception.class, () -> verify(dated(), Map.of("iss", DID, "vc", Map.of("x", 1))));
        assertThrows(Exception.class, () -> verify(dated(), Map.of("vc", dated(), "exp", nbf)));
        assertThrows(Exception.class, () -> verify(dated(), Map.of("vc", "text")));

        // proof must be a single object
        JSONMap doc = dated();
        doc.put("proof", List.of(Map.of("type", "JwtProof2020", "verificationMethod", VM, "jwt", token(full))));
        assertThrows(Exception.class, () -> doc.verifyProof(new StaticDocumentResolver(secpDoc())));
    }
}
