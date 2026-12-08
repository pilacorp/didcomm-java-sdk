package com.pila.credential.common.jsonmap;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.processor.Processor;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.RSASignerProvider;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.util.Multibase;
import com.pila.credential.common.util.Vcdm;
import com.pila.credential.common.verificationmethod.CredentialResolver;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.JWK;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodMaterial;
import com.pila.credential.common.verificationmethod.VerificationMethods;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** docs/parity/04, jsonmap cases. Expected values observed by running go-credential-sdk v1.14.1. */
class DataIntegrityCasesTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String DID = "did:example:di";
    private static final String VM = DID + "#key-1";
    private static final String V1 = "https://www.w3.org/2018/credentials/v1";
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";
    private static final String DI = "https://w3id.org/security/data-integrity/v2";
    private static final String SECP_SUITE = "https://w3id.org/security/suites/secp256k1-2019/v1";
    private static final String SECP_KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static JSONMap doc(Object context) {
        JSONMap m = new JSONMap();
        m.put("@context", context);
        m.put("id", "urn:uuid:di");
        m.put("type", new ArrayList<>(List.of("VerifiableCredential")));
        m.put("issuer", DID);
        m.put("credentialSubject", map("id", "did:example:s", "n", 30));
        return m;
    }

    private static JSONMap doc() {
        return doc(new ArrayList<>(List.of(V2, map("@vocab", "https://example.org/v#"))));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> proof(JSONMap m) {
        return (Map<String, Object>) m.get("proof");
    }

    private static P256SignerProvider p256() throws Exception {
        return new P256SignerProvider("11".repeat(32));
    }

    private static P256SignerProvider otherP256() throws Exception {
        return new P256SignerProvider("22".repeat(32));
    }

    private static DefaultSignerProvider secp() throws Exception {
        return new DefaultSignerProvider(SECP_KEY);
    }

    private static String secpHex() {
        return org.bouncycastle.util.encoders.Hex.toHexString(
                SECNamedCurves.getByName("secp256k1").getG().multiply(new BigInteger(SECP_KEY, 16)).getEncoded(true));
    }

    private static StaticDocumentResolver p256Resolver() throws Exception {
        return new StaticDocumentResolver(VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newP256VM(DID, "key-1", (ECPublicKey) p256().getPublic())));
    }

    private static DIDDocument secpDoc() throws Exception {
        return VerificationMethods.newDIDDocument(DID, VerificationMethods.newSecp256k1VM(DID, "key-1", secpHex()));
    }

    private static void refused(String reason, org.junit.jupiter.api.function.Executable call) {
        Exception e = assertThrows(Exception.class, call);
        assertTrue(String.valueOf(e.getMessage()).contains(reason), "want \"" + reason + "\", got " + e);
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static Proof options() {
        Proof p = new Proof();
        p.setType("DataIntegrityProof");
        p.setCryptosuite("ecdsa-rdfc-2019");
        p.setCreated("2026-01-01T00:00:00Z");
        p.setVerificationMethod(VM);
        p.setProofPurpose("assertionMethod");
        return p;
    }

    // DI-002, DI-005
    @Test
    void hashDataAndSignedDigest() throws Exception {
        JSONMap m = doc();
        List<byte[]> seen = new ArrayList<>();
        P256SignerProvider key = p256();
        m.addECDSAProofByProvider(d -> {
            seen.add(d);
            return key.sign(d);
        }, VM, "assertionMethod", null, null, "", "");
        Proof p = JSONMap.parseRawToProof(proof(m));
        assertFalse(proof(m).containsKey("challenge"));
        assertFalse(proof(m).containsKey("domain"));
        Map<String, Object> cfg = m.ecdsaProofConfig(p);
        assertFalse(cfg.containsKey("challenge") || cfg.containsKey("domain"));

        JSONMap body = new JSONMap(m);
        body.remove("proof");
        byte[] hashData = new byte[64];
        System.arraycopy(sha256(Processor.canonicalizeForSd(cfg)), 0, hashData, 0, 32);
        System.arraycopy(sha256(Processor.canonicalizeForSd(body)), 0, hashData, 32, 32);
        assertArrayEquals(hashData, m.ecdsaHashData(p));
        assertArrayEquals(sha256(hashData), seen.get(0));
    }

    // DI-003, DI-004, DI-007, DI-008
    @Test
    void proofConfiguration() throws Exception {
        Map<String, Object> raw = map("type", "DataIntegrityProof", "id", "urn:p", "expires", "e", "nonce", "n",
                "previousProof", "urn:q", "challenge", "c", "domain", "d", "custom", 1, "jws", "j",
                "proofValue", "z", "@context", "urn:ignored");
        JSONMap m = doc();
        Map<String, Object> cfg = m.ecdsaProofConfig(JSONMap.parseRawToProof(raw));
        Map<String, Object> want = new LinkedHashMap<>(raw);
        want.remove("proofValue");
        want.put("@context", m.get("@context"));
        assertEquals(want, cfg);

        Object before = JSON.readValue(JSON.writeValueAsBytes(m.get("@context")), Object.class);
        @SuppressWarnings("unchecked")
        List<Object> copy = (List<Object>) cfg.get("@context");
        copy.clear();
        assertEquals(before, m.get("@context"));

        for (JSONMap noContext : List.of(new JSONMap(map("id", "urn:x")), doc(null))) {
            refused("missing the @context", () -> noContext.ecdsaProofConfig(options()));
        }
    }

    // DI-006
    @Test
    void challengeAndDomainAreSigned() throws Exception {
        JSONMap m = doc();
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod", null, null, "nonce-1", "a.example");
        assertEquals("nonce-1", proof(m).get("challenge"));
        assertEquals("a.example", proof(m).get("domain"));
        assertTrue(m.verifyProof(p256Resolver()));
        for (String key : List.of("challenge", "domain")) {
            for (String value : new String[] {"other", null}) {
                Map<String, Object> edited = new LinkedHashMap<>(proof(m));
                if (value == null) {
                    edited.remove(key);
                } else {
                    edited.put(key, value);
                }
                JSONMap copy = new JSONMap(m);
                copy.put("proof", edited);
                assertFalse(copy.verifyProof(p256Resolver()), key + " " + value);
            }
        }
    }

    // DI-009, DI-010, DI-011, DI-012 (the right-hand side is Go's ensureDataIntegrityContext output)
    @Test
    void dataIntegrityContext() throws Exception {
        String[][] cases = {
            {"{}", "[\"DI\"]"},
            {"{\"@context\":null}", "[\"DI\"]"},
            {"{\"@context\":\"V2\"}", "\"V2\""},
            {"{\"@context\":\"DI\"}", "\"DI\""},
            {"{\"@context\":[\"x\",\"V2\"]}", "[\"x\",\"V2\"]"},
            {"{\"@context\":[\"DI\",\"x\"]}", "[\"DI\",\"x\"]"},
            {"{\"@context\":\"V1\"}", "[\"V1\",\"DI\"]"},
            {"{\"@context\":[\"a\",\"b\"]}", "[\"a\",\"b\",\"DI\"]"},
            {"{\"@context\":[]}", "[\"DI\"]"},
            {"{\"@context\":[{\"@vocab\":\"u:\"},5,null,[\"z\"]]}", "[{\"@vocab\":\"u:\"},5,null,[\"z\"],\"DI\"]"},
            {"{\"@context\":{\"@vocab\":\"u:\"}}", "[{\"@vocab\":\"u:\"},\"DI\"]"},
            {"{\"@context\":42}", "42"},
        };
        var ensure = JSONMap.class.getDeclaredMethod("ensureDataIntegrityContext");
        ensure.setAccessible(true);
        for (String[] c : cases) {
            JSONMap m = JSON.readValue(names(c[0]), JSONMap.class);
            Object original = m.get("@context");
            String originalText = JSON.writeValueAsString(original);
            ensure.invoke(m);
            assertEquals(JSON.readTree(names(c[1])), JSON.valueToTree(m.get("@context")), c[0]);
            ensure.invoke(m);
            assertEquals(JSON.readTree(names(c[1])), JSON.valueToTree(m.get("@context")), "twice " + c[0]);
            assertEquals(originalText, JSON.writeValueAsString(original), "caller's list written to: " + c[0]);
        }
    }

    private static String names(String s) {
        return s.replace("\"DI\"", "\"" + DI + "\"").replace("\"V1\"", "\"" + V1 + "\"").replace("\"V2\"", "\"" + V2 + "\"");
    }

    // DI-013, DI-014, DI-016
    @Test
    void signingFailuresAttachNothing() throws Exception {
        Object v1 = new ArrayList<>(List.of(V1, map("@vocab", "https://example.org/v#")));
        for (int length : new int[] {0, 63, 65, 96, 256}) {
            JSONMap m = doc(v1);
            refused("64-byte", () -> m.addECDSAProofByProvider(d -> new byte[length], VM, "assertionMethod"));
            assertFalse(m.containsKey("proof"));
            assertEquals(v1, m.get("@context"));
        }
        JSONMap wrongKey = doc(v1);
        refused("does not verify against verification method", () -> wrongKey.addECDSAProofByProvider(p256(), VM,
                "assertionMethod", null, otherP256().getPublic()));
        assertEquals(doc(v1), wrongKey);

        SignerProvider broken = d -> {
            throw new Exception("hsm down");
        };
        JSONMap bare = new JSONMap(map("name", "x"));
        for (JSONMap m : List.of(doc(v1), bare)) {
            JSONMap before = new JSONMap(m);
            assertThrows(Exception.class, () -> m.addECDSAProofByProvider(broken, VM, "assertionMethod"));
            assertEquals(before, m);
        }
    }

    // DI-017
    @Test
    void builtInP256SignerIsLowS() throws Exception {
        BigInteger half = SECNamedCurves.getByName("secp256r1").getN().shiftRight(1);
        P256SignerProvider signer = p256();
        for (int i = 0; i < 64; i++) {
            byte[] sig = signer.sign(sha256(("m" + i).getBytes(StandardCharsets.UTF_8)));
            assertTrue(new BigInteger(1, sig, 32, 32).compareTo(half) <= 0);
        }
    }

    // DI-018
    @Test
    void proofsAppendInOrder() throws Exception {
        JSONMap m = doc();
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod", null, null, "first", null);
        assertTrue(m.get("proof") instanceof Map);
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod", null, null, "second", null);
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod", null, null, "third", null);
        List<?> proofs = (List<?>) m.get("proof");
        assertEquals(List.of("first", "second", "third"),
                proofs.stream().map(p -> ((Map<?, ?>) p).get("challenge")).toList());
        assertTrue(m.verifyProof(p256Resolver()));
    }

    // DI-028, DI-030
    @Test
    void highSAcceptedAndPurposeCheckedAfterTheSignature() throws Exception {
        JSONMap m = doc();
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod");
        byte[] sig = Multibase.decodeBase58Btc((String) proof(m).get("proofValue"));
        BigInteger n = SECNamedCurves.getByName("secp256r1").getN();
        byte[] s = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32,
                n.subtract(new BigInteger(1, sig, 32, 32)));
        System.arraycopy(s, 0, sig, 32, 32);
        assertTrue(new BigInteger(1, sig, 32, 32).compareTo(n.shiftRight(1)) > 0);
        proof(m).put("proofValue", Multibase.encodeBase58Btc(sig));
        assertTrue(m.verifyProof(p256Resolver()));

        StaticDocumentResolver notGranted = p256Resolver();
        notGranted.resolveDocument(DID).setAssertionMethod(List.of());
        refused("assertionMethod", () -> m.verifyProof(notGranted));
        sig[0] ^= 1;
        proof(m).put("proofValue", Multibase.encodeBase58Btc(sig));
        assertFalse(m.verifyProof(notGranted)); // a bad signature never reaches the purpose check
    }

    // DI-029: a hex proofValue covers the legacy digest of the body only, on any curve
    @Test
    void legacyHexProof() throws Exception {
        for (SignerProvider signer : List.of(p256(), secp())) {
            JSONMap m = doc();
            byte[] sig = signer.sign(m.canonicalize());
            m.put("proof", map("type", "DataIntegrityProof", "cryptosuite", "ecdsa-rdfc-2019",
                    "verificationMethod", VM, "proofPurpose", "assertionMethod", "created", "2026-01-01T00:00:00Z",
                    "proofValue", org.bouncycastle.util.encoders.Hex.toHexString(sig)));
            StaticDocumentResolver r = signer instanceof DefaultSignerProvider
                    ? new StaticDocumentResolver(secpDoc()) : p256Resolver();
            assertTrue(m.verifyProof(r));
            proof(m).put("created", "2020-01-01T00:00:00Z");
            proof(m).put("challenge", "never signed");
            assertTrue(m.verifyProof(r));
            m.put("id", "urn:uuid:other");
            assertFalse(m.verifyProof(r));
        }
    }

    // DI-036, DI-037
    @Test
    void mixedSuitesAndTargetVerificationMethod() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair rsa = g.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) rsa.getPublic();
        JWK jwk = new JWK();
        jwk.setKty("RSA");
        jwk.setN(B64.encodeToString(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(pub.getModulus())));
        jwk.setE(B64.encodeToString(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(pub.getPublicExponent())));
        VerificationMethodEntry key2 = new VerificationMethodEntry();
        key2.setId(DID + "#key-2");
        key2.setType("JsonWebKey2020");
        key2.setPublicKeyJwk(jwk);
        StaticDocumentResolver r = new StaticDocumentResolver(VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newP256VM(DID, "key-1", (ECPublicKey) p256().getPublic()), key2));

        JSONMap m = doc(new ArrayList<>(List.of(V2, DI)));
        m.put("credentialSubject", map("id", "did:example:s"));
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod");
        m.addJWSProof(new RSASignerProvider(rsa.getPrivate(), "RS256"), DID + "#key-2", "assertionMethod");
        m.addJWSProof(new RSASignerProvider(rsa.getPrivate(), "PS256"), DID + "#key-2", "assertionMethod");
        assertTrue(m.verifyProof(r));

        // only the first proof bound to the target is looked at
        List<?> proofs = (List<?>) m.get("proof");
        @SuppressWarnings("unchecked")
        Map<String, Object> good = (Map<String, Object>) proofs.get(0);
        Map<String, Object> bad = new LinkedHashMap<>(good);
        bad.put("created", "2020-01-01T00:00:00Z");
        m.put("proof", List.of(good, bad));
        assertTrue(m.verifyProof(r, VM));
        assertFalse(m.verifyProof(r));
        m.put("proof", List.of(bad, good));
        assertFalse(m.verifyProof(r, VM));
        refused("no proof bound to verification method", () -> m.verifyProof(r, DID + "#key-9"));
        refused("no proof bound to verification method", () -> m.verifyProof(r, VM + " "));
    }

    // DI-038, DI-039, DI-040, DI-041
    @Test
    void dispatchAndVerificationMethodResolution() throws Exception {
        List<String> asked = new ArrayList<>();
        CredentialResolver recording = did -> {
            asked.add(did);
            throw new Exception("stop");
        };
        JSONMap m = doc();
        for (Map<String, Object> p : List.of(map("type", "Ed25519Signature2020", "verificationMethod", VM),
                map("type", "DataIntegrityProof", "cryptosuite", "eddsa-rdfc-2022", "verificationMethod", VM),
                map("type", "DataIntegrityProof", "verificationMethod", VM))) {
            m.put("proof", p);
            refused("unsupported proof type", () -> m.verifyProof(new StaticDocumentResolver(secpDoc())));
        }

        String header = B64.encodeToString("{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"]}"
                .getBytes(StandardCharsets.UTF_8));
        for (String type : List.of("DataIntegrityProof", "EcdsaSecp256k1Signature2019", "JsonWebSignature2020",
                "JwtProof2020")) {
            for (String vm : new String[] {secpHex(), "https://example.org/key", ""}) {
                m.put("proof", map("type", type, "cryptosuite", "ecdsa-rdfc-2019", "verificationMethod", vm,
                        "publicKeyHex", secpHex(), "proofValue", "00".repeat(64), "jws", header + "..AA"));
                // a JwtProof2020 without a method falls back to the jws kid, and there is none
                String why = type.equals("JwtProof2020") && vm.isEmpty() ? "missing verification method" : "is not a DID URL";
                refused(why, () -> m.verifyProof(recording));
            }
        }
        assertEquals(List.of(), asked);

        for (String vm : List.of("did:example:a#key-1", "did:example:b", "did:example:c#k#2")) {
            m.put("proof", map("type", "DataIntegrityProof", "cryptosuite", "ecdsa-rdfc-2019",
                    "verificationMethod", vm));
            refused("stop", () -> m.verifyProof(recording));
        }
        assertEquals(List.of("did:example:a", "did:example:b", "did:example:c"), asked);

        // DI-040: the jws stripped, and an attacker's hex proofValue and key put in its place
        JSONMap signed = doc();
        signed.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, null);
        proof(signed).remove("jws");
        proof(signed).put("proofValue", org.bouncycastle.util.encoders.Hex.toHexString(
                new DefaultSignerProvider("33".repeat(32)).sign(signed.canonicalize())));
        proof(signed).put("publicKeyHex", "02" + "33".repeat(32));
        refused("malformed detached JWS", () -> signed.verifyProof(new StaticDocumentResolver(secpDoc())));
    }

    // DI-042, DI-043, DI-047
    @Test
    void issuerFormsMultibaseDetectionAndNullArguments() throws Exception {
        assertEquals("did:a", Vcdm.didFromField("did:a"));
        assertEquals("did:a", Vcdm.didFromField(map("id", "did:a", "name", "n")));
        for (Object none : new Object[] {null, "", 1, List.of("did:a"), map(), map("id", ""), map("id", 1)}) {
            assertNull(Vcdm.didFromField(none), String.valueOf(none));
        }

        assertFalse(new JSONMap().hasMultibaseProof());
        for (var c : Map.of("zabc", true, "uabc", true, "ab12", false, "", false, "Zabc", false).entrySet()) {
            JSONMap m = new JSONMap(map("proof", map("proofValue", c.getKey())));
            assertEquals(c.getValue(), m.hasMultibaseProof(), c.getKey());
        }
        assertFalse(new JSONMap(map("proof", List.of(map("proofValue", "ab"), map("proofValue", "zab"))))
                .hasMultibaseProof());
        assertTrue(new JSONMap(map("proof", List.of(map("proofValue", "zab"), map("proofValue", "ab"))))
                .hasMultibaseProof());

        refused("proof is null", () -> doc().verifyDetachedProof(p256Resolver(), null));
        refused("document resolver is required", () -> doc().verifyDetachedProof(null, options()));
        refused("document resolver is required", () -> doc().verifyProof((CredentialResolver) null));
    }

    // DI-052, DI-053, DI-054, DI-055 (right-hand side: Go's ProofFromMap(..).ToMap())
    @Test
    void proofObjectRoundTrip() throws Exception {
        String all = "{\"id\":\"i\",\"type\":\"t\",\"created\":\"c\",\"expires\":\"e\",\"verificationMethod\":\"v\","
                + "\"proofPurpose\":\"p\",\"cryptosuite\":\"s\",\"challenge\":\"h\",\"domain\":[\"d\"],\"nonce\":\"n\","
                + "\"previousProof\":[\"pp\"],\"proofValue\":\"z\",\"jws\":\"j\"}";
        String[][] cases = {
            {all, all.replace("[\"d\"]", "\"d\"").replace("[\"pp\"]", "\"pp\"")},
            {"{\"type\":\"T\",\"domain\":[\"a\",\"b\"],\"previousProof\":[\"urn:q\",\"urn:r\"]}", null},
            {"{\"type\":\"T\",\"domain\":\"a\",\"previousProof\":\"urn:q\"}", null},
            {"{\"type\":\"T\",\"domain\":5,\"previousProof\":{\"x\":1},\"created\":7,\"custom\":[1,{\"a\":null}],"
                    + "\"nonce\":\"n\"}", null},
            {"{\"type\":\"T\",\"previousProof\":null,\"domain\":null,\"nonce\":null,\"x\":null}",
                "{\"type\":\"T\",\"x\":null}"},
            {"{\"type\":\"\",\"domain\":\"\",\"previousProof\":[],\"nonce\":\"\",\"x\":\"\"}",
                "{\"domain\":\"\",\"x\":\"\"}"},
            {"{\"type\":\"T\",\"domain\":[\"\"],\"previousProof\":\"\"}",
                "{\"type\":\"T\",\"domain\":\"\",\"previousProof\":\"\"}"},
        };
        for (String[] c : cases) {
            Proof p = JSONMap.parseRawToProof(JSON.readValue(c[0], Map.class));
            assertEquals(JSON.readTree(c[1] == null ? c[0] : c[1]), JSON.valueToTree(p.toMap()), c[0]);
        }
        Proof parsed = JSONMap.parseRawToProof(JSON.readValue(all, Map.class));
        assertEquals(List.of("d"), parsed.getDomain());
        assertEquals(List.of("pp"), parsed.getPreviousProof());
        assertEquals("v", parsed.getVerificationMethod());
        assertEquals("h", parsed.getChallenge());
        // a wrongly typed property does not stop the others being decoded
        Proof odd = JSONMap.parseRawToProof(map("previousProof", 5, "nonce", "n", "type", "T"));
        assertEquals("n", odd.getNonce());
        assertEquals("T", odd.getType());
    }

    // DI-069
    @Test
    void secp256k1SigningInput() throws Exception {
        JSONMap m = doc();
        List<byte[]> seen = new ArrayList<>();
        DefaultSignerProvider key = secp();
        m.addEcdsaSecp256k1ProofByProvider(d -> {
            seen.add(d);
            return key.sign(d);
        }, VM, "assertionMethod", null, null);
        String header = "eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ";
        byte[] hashData = m.ecdsaHashData(JSONMap.parseRawToProof(proof(m)));
        byte[] input = Arrays.copyOf((header + ".").getBytes(StandardCharsets.US_ASCII), header.length() + 65);
        System.arraycopy(hashData, 0, input, header.length() + 1, 64);
        assertArrayEquals(sha256(input), seen.get(0));
    }

    // DI-077: every signature here is good over its own header, so only the header or shape can refuse it
    @Test
    void secp256k1HeaderRules() throws Exception {
        JSONMap m = doc();
        m.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, null);
        StaticDocumentResolver r = new StaticDocumentResolver(secpDoc());
        byte[] hashData = m.ecdsaHashData(JSONMap.parseRawToProof(proof(m)));
        String good = "{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"]}";
        String[][] cases = {
            {good, null},
            {"{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"x\",\"b64\"]}", null},
            {"{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\",null]}", null},
            {"{\"alg\":\"ES256\",\"b64\":false,\"crit\":[\"b64\"]}", "alg must be ES256K"},
            {"{\"b64\":false,\"crit\":[\"b64\"]}", "alg"},
            {"{\"alg\":\"ES256K\",\"crit\":[\"b64\"]}", "b64 must be false"},
            {"{\"alg\":\"ES256K\",\"b64\":true,\"crit\":[\"b64\"]}", "b64 must be false"},
            {"{\"alg\":\"ES256K\",\"b64\":\"false\",\"crit\":[\"b64\"]}", "b64 must be false"},
            {"{\"alg\":\"ES256K\",\"b64\":false}", "crit must include b64"},
            {"{\"alg\":\"ES256K\",\"b64\":false,\"crit\":\"b64\"}", "crit must include b64"},
            {"{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\",1]}", "crit must include b64"},
        };
        for (String[] c : cases) {
            String header = B64.encodeToString(c[0].getBytes(StandardCharsets.UTF_8));
            byte[] sig = Arrays.copyOf(secp().sign(sha256(JwsDetached.signingInput(header, hashData))), 64);
            proof(m).put("jws", header + ".." + B64.encodeToString(sig));
            if (c[1] == null) {
                assertTrue(m.verifyProof(r), c[0]);
            } else {
                refused(c[1], () -> m.verifyProof(r));
            }
        }
        String header = B64.encodeToString(good.getBytes(StandardCharsets.UTF_8));
        for (String shape : List.of(header + ".AA", header + ".x.AA", header + "..", "..AA", header)) {
            proof(m).put("jws", shape);
            refused("malformed detached JWS", () -> m.verifyProof(r));
        }
    }

    // DI-083: a secp256k1 key object that is not BouncyCastle's is judged by its curve
    @Test
    void foreignSecp256k1KeyObject() throws Exception {
        ECPublicKey bc = (ECPublicKey) VerificationMethodMaterial.secp256k1PubFromHex(secpHex());
        ECPublicKey foreign = (ECPublicKey) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {ECPublicKey.class}, (proxy, method, args) -> method.invoke(bc, args));
        JSONMap m = doc();
        m.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, foreign);
        assertTrue(m.verifyProof(new StaticDocumentResolver(secpDoc())));
    }

    // DI-084, DI-085, DI-086, DI-087, DI-089, DI-090
    @Test
    void secp256k1SuiteContext() throws Exception {
        JSONMap vc2 = doc(V2);
        vc2.put("credentialStatus", map("id", "urn:s#1", "type", "BitstringStatusListEntry",
                "statusPurpose", "revocation", "statusListIndex", "1", "statusListCredential", "urn:s"));
        Object status = vc2.get("credentialStatus");
        vc2.put("credentialSubject", map("id", "did:example:s"));
        vc2.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, null);
        assertEquals(List.of(V2, SECP_SUITE), vc2.get("@context"));
        assertEquals(status, vc2.get("credentialStatus"));
        assertTrue(vc2.verifyProof(new StaticDocumentResolver(secpDoc())));

        for (String defines : List.of(V1, V1 + ".jsonld", "https://w3id.org/security/v2", SECP_SUITE)) {
            Object vocab = map("@vocab", "https://example.org/v#");
            Object context = defines.startsWith(V1) ? List.of(defines, vocab)
                    : defines.equals(SECP_SUITE) ? List.of(V2, defines) : List.of(defines, vocab);
            JSONMap m = doc(context);
            if (defines.equals(SECP_SUITE)) {
                m.put("credentialSubject", map("id", "did:example:s"));
            }
            JSONMap want = new JSONMap(m);
            m.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, null);
            assertEquals(context, m.get("@context"), defines);
            JSONMap body = new JSONMap(m);
            body.remove("proof");
            assertEquals(want, body, defines);
        }
        for (String string : List.of(V1, V1 + ".jsonld")) {
            JSONMap m = doc(string);
            m.put("issuanceDate", "2026-01-01T00:00:00Z");
            m.put("credentialSubject", map("id", "did:example:s"));
            m.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null, null);
            assertEquals(string, m.get("@context"));
        }

        // absolute IRIs canonicalize without a context, so the refusal is the missing context itself
        JSONMap none = new JSONMap(map("@id", "urn:x", "http://example.org/p", "v"));
        refused("has no @context", () -> none.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null,
                null));
        assertFalse(none.containsKey("@context") || none.containsKey("proof"));

        JSONMap object = new JSONMap(map("@context", map("@vocab", "https://example.org/v#"), "@id", "urn:x",
                "a", "v"));
        refused("unexpected type", () -> object.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null,
                null));

        JSONMap undefined = doc(V2);
        refused("canonicalize", () -> undefined.addEcdsaSecp256k1ProofByProvider(secp(), VM, "assertionMethod", null,
                null));
        assertEquals(doc(V2), undefined);

        for (SignerProvider failing : List.<SignerProvider>of(d -> {
            throw new Exception("hsm down");
        }, d -> new byte[10])) {
            JSONMap m = doc();
            assertThrows(Exception.class, () -> m.addEcdsaSecp256k1ProofByProvider(failing, VM, "assertionMethod",
                    null, null));
            assertEquals(doc(), m);
        }
    }

    // Go (json-gold) accepts v2 followed by data-integrity/v2, which redefines protected terms identically
    @Test
    void v2WithDataIntegrityContext() throws Exception {
        Map<String, Object> both = doc(List.of(V2, DI, map("@vocab", "https://example.org/v#")));
        Map<String, Object> v2 = doc(List.of(V2, map("@vocab", "https://example.org/v#")));
        assertArrayEquals(Processor.canonicalizeForSd(v2), Processor.canonicalizeForSd(both));
        assertArrayEquals(Processor.canonicalizeDocument(v2), Processor.canonicalizeDocument(both));
        JSONMap m = new JSONMap(both);
        m.addECDSAProofByProvider(p256(), VM, "assertionMethod");
        assertTrue(m.verifyProof(p256Resolver()));
        // v1 already defines the secp256k1 suite differently: still a protected redefinition, as in Go
        refused("canonicalize", () -> new JSONMap(doc(List.of(V1, SECP_SUITE))).getDocumentDigest());
    }

    // DI-097, DI-098
    @Test
    void jsonWebSignature2020Refusals() throws Exception {
        JSONMap m = doc();
        JWK jwk = new JWK();
        jwk.setKty("RSA");
        jwk.setN("AQAB");
        jwk.setE("AQAB");
        VerificationMethodEntry vm = new VerificationMethodEntry();
        vm.setId(VM);
        vm.setType("JsonWebKey2020");
        StaticDocumentResolver r = new StaticDocumentResolver(VerificationMethods.newDIDDocument(DID, vm));
        m.put("proof", map("type", "JsonWebSignature2020", "verificationMethod", VM, "jws", "e30..AA"));
        refused("has no publicKeyJwk", () -> m.verifyProof(r));
        vm.setPublicKeyJwk(jwk);
        vm.setType("EcdsaSecp256k1VerificationKey2019");
        refused("expected JsonWebKey2020", () -> m.verifyProof(r));
        vm.setType("JsonWebKey2020");
        for (String alg : List.of("ES256K", "HS256", "none", "")) {
            String header = B64.encodeToString(("{\"alg\":\"" + alg + "\",\"b64\":false,\"crit\":[\"b64\"]}")
                    .getBytes(StandardCharsets.UTF_8));
            proof(m).put("jws", header + "..AA");
            refused("unsupported JsonWebSignature2020 alg", () -> m.verifyProof(r));
        }
    }

    // DI-114, DI-115, DI-116, DI-122, DI-125, DI-129
    @Test
    void sdBaseAndDerivedDocuments() throws Exception {
        JSONMap m = doc();
        m.put("credentialSubject", map("name", "Alice", "dob", "1990")); // blank node subject
        JSONMap original = new JSONMap(m);
        m.addECDSASDBaseProof(p256(), VM, "assertionMethod", List.of("/issuer"));
        assertTrue(m.get("proof") instanceof Map);
        JSONMap body = new JSONMap(m);
        body.remove("proof");
        assertEquals(original, body, "no skolem ids persisted");
        assertTrue(m.verifyProof(p256Resolver()));

        Map<String, Object> baseProof = new LinkedHashMap<>(proof(m));
        refused("already carries a proof", () -> m.addECDSASDBaseProof(p256(), VM, "assertionMethod", null));
        assertEquals(baseProof, m.get("proof"));

        JSONMap derived = m.deriveECDSASD(List.of("/credentialSubject/name"));
        Map<String, Object> derivedProof = new LinkedHashMap<>(proof(derived));
        assertFalse(derivedProof.get("proofValue").equals(baseProof.get("proofValue")));
        derivedProof.put("proofValue", baseProof.get("proofValue"));
        assertEquals(baseProof, derivedProof);
        assertEquals(baseProof, m.get("proof"));
        assertTrue(derived.verifyProof(p256Resolver()));

        JSONMap tampered = new JSONMap(m);
        tampered.put("credentialSubject", map("name", "Mallory", "dob", "1990"));
        refused("statement signature invalid", () -> tampered.verifyProof(p256Resolver()));

        refused("no ecdsa-sd-2023 proof", () -> doc().deriveECDSASD(null));
        JSONMap rdfc = doc();
        rdfc.addECDSAProofByProvider(p256(), VM, "assertionMethod");
        refused("no ecdsa-sd-2023 proof", () -> rdfc.deriveECDSASD(null));
        Object other = rdfc.get("proof");
        rdfc.put("proof", List.of(other, baseProof)); // only the first proof counts
        refused("no ecdsa-sd-2023 proof", () -> rdfc.deriveECDSASD(null));

        // an immutable type list (List.of) is read, never written
        JSONMap immutable = doc();
        immutable.put("type", List.of("VerifiableCredential"));
        immutable.addECDSASDBaseProof(p256(), VM, "assertionMethod", List.of("/issuer"));
        assertTrue(immutable.deriveECDSASD(List.of("/credentialSubject/n")).verifyProof(p256Resolver()));

        JSONMap v1 = doc(new ArrayList<>(List.of(V1)));
        v1.put("credentialSubject", map("id", "did:example:s"));
        JSONMap before = new JSONMap(v1);
        refused("hsm down", () -> v1.addECDSASDBaseProof(d -> {
            throw new Exception("hsm down");
        }, VM, "assertionMethod", null));
        assertEquals(before, v1);
    }
}
