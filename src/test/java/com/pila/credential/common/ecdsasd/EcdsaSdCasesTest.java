package com.pila.credential.common.ecdsasd;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.crypto.Crypto;
import com.pila.credential.common.processor.Processor;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.util.Multibase;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** docs/parity/04, ecdsa-sd-2023 and JSON Pointer cases: W3C vectors and go-credential-sdk v1.14.1 output. */
class EcdsaSdCasesTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final BigInteger N = SECNamedCurves.getByName("secp256r1").getN();

    private static byte[] fixture(String name) throws Exception {
        try (var in = EcdsaSdCasesTest.class.getResourceAsStream("/ecdsasd-w3c/" + name)) {
            return in.readAllBytes();
        }
    }

    private static Map<String, Object> json(String text) throws Exception {
        return JSON.readValue(text, new TypeReference<Map<String, Object>>() {
        });
    }

    private static Map<String, Object> file(String name) throws Exception {
        return json(new String(fixture(name), StandardCharsets.UTF_8));
    }

    private static Object at(Object o, String... path) {
        for (String p : path) {
            o = ((Map<?, ?>) o).get(p);
        }
        return o;
    }

    private static Map<String, Object> config(Map<String, Object> doc) throws Exception {
        Map<String, Object> cfg = new LinkedHashMap<>(json(JSON.writeValueAsString(at(file("expected.json"),
                "proofConfig"))));
        cfg.put("@context", doc.get("@context"));
        return cfg;
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static BigInteger scalar(String pair) throws Exception {
        return ((org.bouncycastle.jce.interfaces.ECPrivateKey) Keys.decodeP256PrivMultibase(
                (String) at(file("keys.json"), pair, "secretKeyMultibase"))).getD();
    }

    /** RFC 6979 with the raw S, as the reference suite signs. */
    private static byte[] deterministic(BigInteger d, byte[] digest) {
        var curve = SECNamedCurves.getByName("secp256r1");
        ECDSASigner s = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
        s.init(true, new ECPrivateKeyParameters(d,
                new ECDomainParameters(curve.getCurve(), curve.getG(), curve.getN())));
        BigInteger[] rs = s.generateSignature(digest);
        byte[] out = new byte[64];
        System.arraycopy(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, rs[0]), 0, out, 0, 32);
        System.arraycopy(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, rs[1]), 0, out, 32, 32);
        return out;
    }

    private static PublicKey multikey(String pair) throws Exception {
        return Keys.ecPubFromMultikeyBytes(Multibase.decodeBase58Btc(
                (String) at(file("keys.json"), pair, "publicKeyMultibase")));
    }

    private static byte[] hmacKey() throws Exception {
        return HexFormat.of().parseHex((String) file("keys.json").get("hmacKeyString"));
    }

    // DI-106
    @Test
    void w3cBaseProofByteExact() throws Exception {
        Map<String, Object> cred = file("credential.json");
        BigInteger issuer = scalar("baseKeyPair");
        BigInteger eph = scalar("proofKeyPair");
        String got = Sign.createBaseProof(cred, config(cred), List.of("/issuer"), d -> deterministic(issuer, d), null,
                hmacKey(), multikey("proofKeyPair"), nq -> deterministic(eph, sha256(nq.getBytes(StandardCharsets.UTF_8))));
        assertEquals(file("expected.json").get("baseProofValue"), got);
    }

    // DI-107, DI-108, DI-109, DI-110, DI-111
    @Test
    void w3cIntermediateValues() throws Exception {
        Map<String, Object> exp = file("expected.json");
        Map<String, Object> cred = file("credential.json");
        String base = (String) exp.get("baseProofValue");
        ProofValue.SpecBaseProof bp = ProofValue.parseBaseProofValue(base);
        assertEquals(exp.get("baseSignature"), HexFormat.of().formatHex(bp.baseSignature));
        assertEquals(exp.get("proofPublicKey"), Multibase.encodeBase58Btc(bp.publicKey));
        assertEquals(List.of("/issuer"), bp.mandatoryPointers);
        assertEquals(base, ProofValue.serializeBaseProofValue(bp));
        assertArrayEquals(new byte[] {(byte) 0xd9, 0x5d, 0x00},
                Arrays.copyOf(java.util.Base64.getUrlDecoder().decode(base.substring(1)), 3));

        var canon = Processor.canonicalizeWithIdMap(cred);
        assertEquals(new String(fixture("canonical.nq"), StandardCharsets.UTF_8), String.join("", canon.nquads()));
        var mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(hmacKey(), "HmacSHA256"));
        Map<String, String> labels = new LinkedHashMap<>();
        for (String c14n : canon.idMap().values()) {
            String label = c14n.replace("_:", "");
            labels.put(label, "u" + java.util.Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(label.getBytes(StandardCharsets.UTF_8))));
        }
        assertEquals(exp.get("hmacLabels"), labels);

        var grouped = LabelMap.canonicalizeAndGroup(cred, hmacKey(), Map.of("mandatory", List.of("/issuer")));
        assertEquals(24, grouped.hmacNQuads.size());
        assertEquals(grouped.hmacNQuads.stream().sorted().toList(), grouped.hmacNQuads);
        for (String hmac : labels.values()) {
            assertTrue(grouped.hmacNQuads.stream().anyMatch(q -> q.contains("_:" + hmac)), hmac);
        }
        var mandatory = grouped.groups.get("mandatory").matching;
        assertEquals(List.of(0, 12, 13, 17), Helpers.sortedIndexes(mandatory));

        byte[] proofHash = Hashes.hashProofConfig(config(cred));
        byte[] mandatoryHash = Hashes.hashMandatory(mandatory);
        assertArrayEquals(sha256(Processor.canonicalizeForSd(config(cred))), proofHash);
        assertArrayEquals(sha256((mandatory.get(0) + mandatory.get(12) + mandatory.get(13) + mandatory.get(17))
                .getBytes(StandardCharsets.UTF_8)), mandatoryHash);
        assertEquals(exp.get("proofHash"), HexFormat.of().formatHex(proofHash));
        assertEquals(exp.get("mandatoryHash"), HexFormat.of().formatHex(mandatoryHash));

        var signed = new java.io.ByteArrayOutputStream();
        signed.write(proofHash);
        assertEquals(35, bp.publicKey.length);
        signed.write(bp.publicKey);
        signed.write(mandatoryHash);
        assertTrue(Crypto.verifyEcdsaRaw(multikey("baseKeyPair"), sha256(signed.toByteArray()), bp.baseSignature));
    }

    // DI-112
    @Test
    void freshKeysPerIssuanceAndLowSStatements() throws Exception {
        Map<String, Object> cred = file("credential.json");
        P256SignerProvider issuer = new P256SignerProvider("11".repeat(32));
        var a = ProofValue.parseBaseProofValue(EcdsaSd.createBaseProof(cred, config(cred), List.of("/issuer"), issuer));
        var b = ProofValue.parseBaseProofValue(EcdsaSd.createBaseProof(cred, config(cred), List.of("/issuer"), issuer));
        assertEquals(32, a.hmacKey.length);
        assertNotEquals(HexFormat.of().formatHex(a.hmacKey), HexFormat.of().formatHex(b.hmacKey));
        assertNotEquals(Multibase.encodeBase58Btc(a.publicKey), Multibase.encodeBase58Btc(b.publicKey));
        assertEquals(20, a.signatures.size());
        var nonMandatory = Helpers.orderedValues(LabelMap.canonicalizeAndGroup(cred, a.hmacKey,
                Map.of("mandatory", List.of("/issuer"))).groups.get("mandatory").nonMatching);
        PublicKey eph = Keys.ecPubFromMultikeyBytes(a.publicKey);
        for (int i = 0; i < a.signatures.size(); i++) {
            byte[] sig = a.signatures.get(i);
            assertEquals(64, sig.length);
            assertTrue(new BigInteger(1, sig, 32, 32).compareTo(N.shiftRight(1)) <= 0);
            assertTrue(nonMandatory.get(i).endsWith("\n"));
            assertTrue(Crypto.verifyEcdsaRaw(eph, sha256(nonMandatory.get(i).getBytes(StandardCharsets.UTF_8)), sig));
        }
    }

    // DI-118, DI-119
    @Test
    void proofConfigurationHash() throws Exception {
        for (String bad : List.of("{\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"ecdsa-sd-2023\"}",
                "{\"@context\":[],\"type\":\"DataIntegrityProof\"}",
                "{\"@context\":{\"x\":\"urn:x\"},\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"ecdsa-sd-2023\"}")) {
            assertThrows(Exception.class, () -> Hashes.hashProofConfig(json(bad)), bad);
        }
        Map<String, Object> cred = file("credential.json");
        String hash = HexFormat.of().formatHex(Hashes.hashProofConfig(config(cred)));
        for (var change : Map.of("proofPurpose", "authentication", "verificationMethod", "did:example:other#k",
                "created", "2024-01-01T00:00:00Z").entrySet()) {
            Map<String, Object> cfg = config(cred);
            cfg.put(change.getKey(), change.getValue());
            assertNotEquals(hash, HexFormat.of().formatHex(Hashes.hashProofConfig(cfg)), change.getKey());
        }
    }

    // DI-120, DI-126
    @Test
    @SuppressWarnings("unchecked")
    void w3cDerivedByteExact() throws Exception {
        Map<String, Object> exp = file("expected.json");
        Map<String, Object> cred = file("credential.json");
        List<String> selective = (List<String>) at(exp, "derived", "selectivePointers");
        String base = (String) exp.get("baseProofValue");
        var dd = Disclose.createDisclosureData(cred, base, selective);
        assertEquals(at(exp, "derived", "adjMandatoryIndexes"), dd.mandatoryIndexes);
        assertEquals(at(exp, "derived", "labelMap"), dd.labelMap);
        assertEquals(6, dd.signatures.size());
        String derived = EcdsaSd.deriveProofPair(cred, base, selective).proofValue();
        assertEquals(at(exp, "derived", "derivedProofValue"), derived);
        assertArrayEquals(new byte[] {(byte) 0xd9, 0x5d, 0x01},
                Arrays.copyOf(java.util.Base64.getUrlDecoder().decode(derived.substring(1)), 3));

        Exception e = assertThrows(Exception.class, () -> EcdsaSd.deriveProofPair(cred, derived, selective));
        assertTrue(e.getMessage().contains("wrong header"), e.getMessage());
    }

    private static void refused(String reason, org.junit.jupiter.api.function.Executable call) {
        Exception e = assertThrows(Exception.class, call);
        assertTrue(String.valueOf(e.getMessage()).contains(reason), "want \"" + reason + "\", got " + e);
    }

    private static String edit(String proofValue, Consumer<com.upokecenter.cbor.CBORObject> change) {
        byte[] raw = java.util.Base64.getUrlDecoder().decode(proofValue.substring(1));
        var array = com.upokecenter.cbor.CBORObject.DecodeFromBytes(Arrays.copyOfRange(raw, 3, raw.length));
        change.accept(array);
        byte[] body = array.EncodeToBytes();
        byte[] out = Arrays.copyOf(raw, 3 + body.length);
        System.arraycopy(body, 0, out, 3, body.length);
        return "u" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(out);
    }

    private static byte[] highS(byte[] sig) {
        byte[] out = sig.clone();
        BigInteger s = new BigInteger(1, sig, 32, 32);
        if (s.compareTo(N.shiftRight(1)) <= 0) {
            s = N.subtract(s);
        }
        System.arraycopy(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, s), 0, out, 32, 32);
        return out;
    }

    // DI-127, DI-131, DI-132, DI-134, DI-135, DI-138
    @Test
    @SuppressWarnings("unchecked")
    void verificationRefusals() throws Exception {
        Map<String, Object> exp = file("expected.json");
        Map<String, Object> cred = file("credential.json");
        PublicKey issuer = multikey("baseKeyPair");
        String base = (String) exp.get("baseProofValue");
        var derived = EcdsaSd.deriveProofPair(cred, base, (List<String>) at(exp, "derived", "selectivePointers"));
        Map<String, Map<String, Object>> documents = new LinkedHashMap<>();
        documents.put(base, cred);
        documents.put(derived.proofValue(), derived.revealDoc());

        for (var c : documents.entrySet()) {
            String pv = c.getKey();
            Map<String, Object> doc = c.getValue();
            Map<String, Object> cfg = config(doc);
            assertDoesNotThrow(() -> EcdsaSd.verifyProof(doc, cfg, pv, issuer));
            int statements = pv.equals(base) ? 3 : 2;

            refused("5 elements", () -> EcdsaSd.verifyProof(doc, cfg, edit(pv, a -> a.RemoveAt(4)), issuer));
            refused("5 elements", () -> EcdsaSd.verifyProof(doc, cfg, edit(pv, a -> a.Add(1)), issuer));
            refused("signature count", () -> EcdsaSd.verifyProof(doc, cfg,
                    edit(pv, a -> a.get(statements).RemoveAt(0)), issuer));
            refused("signature count", () -> EcdsaSd.verifyProof(doc, cfg,
                    edit(pv, a -> a.get(statements).Add(a.get(statements).get(0))), issuer));
            refused("base signature invalid", () -> EcdsaSd.verifyProof(doc, cfg, pv,
                    new P256SignerProvider("11".repeat(32)).getPublic()));
            refused("base signature invalid", () -> EcdsaSd.verifyProof(doc, cfg, pv,
                    com.pila.credential.common.verificationmethod.VerificationMethodMaterial.secp256k1PubFromHex(
                            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")));

            String flipped = edit(pv, a -> {
                a.set(0, com.upokecenter.cbor.CBORObject.FromObject(highS(a.get(0).GetByteString())));
                var sigs = a.get(statements);
                for (int i = 0; i < sigs.size(); i++) {
                    sigs.set(i, com.upokecenter.cbor.CBORObject.FromObject(highS(sigs.get(i).GetByteString())));
                }
            });
            assertDoesNotThrow(() -> EcdsaSd.verifyProof(doc, cfg, flipped, issuer));

            for (String bad : new String[] {"z" + pv.substring(1), pv.substring(1), "", "u!!!!", "u2V0CgA", "uAAAA"}) {
                refused("unrecognized proof value header", () -> EcdsaSd.verifyProof(doc, cfg, bad, issuer));
            }
        }
    }

    private static final String DOC = "{\"@context\":[\"c\"],\"id\":\"urn:d\",\"type\":[\"T\"],\"a~b\":1,\"c/d\":2,"
            + "\"~1\":3,\"o\":{\"id\":\"urn:o\",\"type\":\"O\",\"x\":1,\"y\":{\"id\":\"_:b0\",\"z\":2,\"w\":3}},"
            + "\"arr\":[{\"id\":\"urn:0\",\"n\":\"zero\",\"s\":\"s0\"},{\"id\":\"urn:1\",\"n\":\"one\",\"s\":\"s1\"},"
            + "{\"n\":\"two\",\"s\":\"s2\"}],\"l\":[\"p\",\"q\",\"r\"]}";

    // DI-139, DI-140, DI-141, DI-142, DI-143, DI-144, DI-146, DI-147, DI-153, DI-154, DI-155
    @Test
    void pointerSelectionLikeGo() throws Exception {
        String head = "\"@context\":[\"c\"],\"id\":\"urn:d\",\"type\":[\"T\"]";
        String wholeO = "\"o\":{\"id\":\"urn:o\",\"type\":\"O\",\"x\":1,\"y\":{\"id\":\"_:b0\",\"w\":3,\"z\":2}}";
        String s0s2 = "\"arr\":[{\"id\":\"urn:0\",\"s\":\"s0\"},{\"s\":\"s2\"}]";
        Object[][] cases = {
            {List.of("/o/y/z"), "\"o\":{\"id\":\"urn:o\",\"type\":\"O\",\"y\":{\"z\":2}}"},
            {List.of("/arr/0/n", "/arr/2/n"), "\"arr\":[{\"id\":\"urn:0\",\"n\":\"zero\"},{\"n\":\"two\"}]"},
            {List.of("/arr/2/n", "/arr/2/s"), "\"arr\":[{\"n\":\"two\",\"s\":\"s2\"}]"},
            {List.of("/o/x", "/o/x"), "\"o\":{\"id\":\"urn:o\",\"type\":\"O\",\"x\":1}"},
            {List.of("/o", "/o/y/z"), wholeO},
            {List.of("/o/y/z", "/o"), wholeO},
            {List.of("/a~0b", "/c~1d"), "\"a~b\":1,\"c/d\":2"},
            {List.of("/~01"), "\"~1\":3"},
            {List.of("/l/2"), "\"l\":[\"r\"]"},
            {List.of("/l/1", "/l/0"), "\"l\":[\"p\",\"q\"]"},
            {List.of("/l/2", "/l/0"), "\"l\":[\"p\",\"r\"]"},
            {List.of("/arr/2/s", "/arr/0/s"), s0s2},
            {List.of("/arr/0/s", "/arr/2/s"), s0s2},
            {List.of("/type/0"), ""},
        };
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked")
            List<String> pointers = (List<String>) c[0];
            Map<String, Object> doc = json(DOC);
            String want = "{" + head + (((String) c[1]).isEmpty() ? "" : "," + c[1]) + "}";
            assertEquals(json(want), Pointer.selectJsonLd(doc, pointers), pointers.toString());
            assertEquals(json(DOC), doc, "source changed by " + pointers);
        }
        Map<String, Object> doc = json(DOC);
        Map<String, Object> whole = Pointer.selectJsonLd(doc, List.of(""));
        assertEquals(doc, whole);
        ((List<?>) whole.get("arr")).clear();
        assertEquals(json(DOC), doc, "the root selection is a deep copy");

        for (List<String> bad : List.of(List.of("/o", "/o/nope"), List.of("/nope"), List.of("/o/nope"))) {
            refused("does not match document", () -> Pointer.selectJsonLd(json(DOC), bad));
            refused("does not match document", () -> Pointer.checkPointers(json(DOC), bad));
        }

        // an immutable source is read only
        Map<String, Object> immutable = Map.of("type", List.of("T"), "a", "b");
        assertEquals(Map.of("type", List.of("T"), "a", "b"),
                Pointer.selectJsonLd(immutable, new ArrayList<>(List.of("/a"))));
    }
}
