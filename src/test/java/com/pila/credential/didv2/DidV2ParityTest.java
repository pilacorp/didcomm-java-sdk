package com.pila.credential.didv2;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.did.VerificationPurpose;
import com.pila.credential.didv2.did.DIDDocumentOps;
import com.pila.credential.didv2.subdid.GenerateSubDID;
import com.pila.credential.didv2.subdid.Merkle;
import com.pila.credential.didv2.subdid.SubDIDDocuments;
import com.pila.credential.didv2.subdid.SubDIDException;
import com.pila.credential.didv2.subdid.SubDIDKeys;
import com.pila.credential.didv2.subdid.SubDIDSignatures;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** DID v2 parity cases not covered by the other didv2 tests. Expected values come from go-credential-sdk v1.14.1. */
class DidV2ParityTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Signer ISSUER = new DefaultProvider("0x" + "1".repeat(64));
    private static final Signer KEY = new DefaultProvider("2".repeat(64));
    private static final String PUB = "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";
    private static final String CAP_ID = "0xab" + "0".repeat(60) + "01";
    private static final String HASH = "0x1aa3a8129076c7d3dfdf341053a6aad61eeef96604cd57ff849217d26baf7ae0";

    private static DIDGenerator generator() {
        return new DIDGenerator(Config.withRPC(""), Config.withIssuerSignerProvider(ISSUER),
                Config.withDIDSignerProvider(KEY), Config.withCapID(CAP_ID), Config.withEpoch(3), Config.withNonce(7));
    }

    private static DIDGenerator.DIDTxResult didTx() throws Exception {
        Map<String, Object> md = new LinkedHashMap<>();
        md.put("n", 9007199254740993L);
        md.put("f", 1e21);
        md.put("g", 1e-7);
        md.put("s", "é<>& ");
        md.put("z", null);
        md.put("a", List.of(1.5, true));
        return generator().generateDIDTX(DIDType.ITEM, PUB, "0xhash", md);
    }

    @Test // D2-015, D2-043, D2-057, D2-063, D2-098, D2-099: document, hash, tx bytes and wire shape equal Go
    void didTxEqualsGo() throws Exception {
        DIDGenerator.DIDTxResult r = didTx();
        assertEquals("did:nda:0x1563915e194d8cfba1943570603f7606a3115508", r.did);
        assertEquals(HASH, Documents.hashDIDDocument(r.document));
        assertNull(r.secret);
        JsonNode j = MAPPER.readTree(MAPPER.writeValueAsString(r));
        List<String> names = new ArrayList<>();
        j.fieldNames().forEachRemaining(names::add);
        assertEquals(List.of("did", "secret", "document", "transaction"), names);
        assertTrue(j.get("secret").isNull());
        assertEquals("0x797fdcf5cf900e7643dc2d047d07c465830df378d0bf68ddadf89fd4ea48e706",
                j.get("transaction").get("TxHash").asText());
        assertTrue(j.get("transaction").get("TxHex").asText().startsWith("f90147078083030d40"));
        assertFalse(j.get("document").get("verificationMethod").get(0).has("publicKeyJwk"));
        assertEquals("did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a", j.get("document").get("controller").asText());
    }

    @Test // D2-094, D2-097, D2-100, D2-101: capability signature and update transactions equal Go
    void capabilitySignatureAndUpdateTxEqualGo() throws Exception {
        DIDGenerator g = generator();
        Issuer.IssuerSignature sig = g.generateIssuerSignature(Types.DID_TYPE_ITEM, KEY.getAddress(), ISSUER.getAddress());
        assertEquals("{\"V\":27,\"R\":30400196846812574759191240284802763668593058954446847162257188306271206070714,"
                + "\"S\":56833087529452649143607710709457099677422514824925012784891987864048253137184}",
                MAPPER.writeValueAsString(sig));
        Issuer.IssuerSignature big = g.generateIssuerSignature(Types.DID_TYPE_ACTIVITY, KEY.getAddress(),
                ISSUER.getAddress(), Config.withEpoch(Long.MIN_VALUE + 5));
        assertEquals("56146871257532775396010820764918472979296363406352169819697893654843211652744",
                big.r.toString());
        assertEquals("0x892627fd03d92ebecc46c24cbd783dee83336043bb657c62c829b00a2f85fb7d",
                g.generateSetDocumentHashTransaction(HASH, KEY.getAddress(), sig).txHash);
        assertEquals("0x4fb9438de3b4c6b4974eb9c0c5d19a6d93711d5917c69bc913bc9275820bbfaf",
                g.generateSetDocumentHashByIssuerTransaction(HASH, KEY.getAddress()).txHash);
    }

    @Test // D2-013, D2-014, D2-016, D2-020, D2-021
    void generatorRejects() throws Exception {
        DIDGenerator none = new DIDGenerator(Config.withRPC(""));
        assertEquals("issuer signer is required",
                assertThrows(Exception.class, () -> none.generateDIDTX(DIDType.ITEM, PUB, "", null)).getMessage());
        assertEquals("tx signer is required", assertThrows(Exception.class,
                () -> generator().generateDIDTX(DIDType.ITEM, PUB, "", null, Config.withDIDSignerProvider(null)))
                .getMessage());
        Documents.VmSpec dup = Documents.newSpec(Documents.newSecp256k1VM("did:x", "#key-1", PUB));
        Documents.VmSpec dupOfPrimary = Documents.newSpec(Documents.newSecp256k1VM(
                "did:nda:0x1563915e194d8cfba1943570603f7606a3115508", "#key-1", PUB));
        assertTrue(assertThrows(Exception.class, () -> generator().generateDIDTX(DIDType.ITEM, PUB, "", null,
                Config.withVerificationMethods(dup, dupOfPrimary))).getMessage().startsWith("invalid DID document: "));
        assertThrows(Exception.class, () -> generator().generateSetDocumentHashTransaction(HASH, KEY.getAddress(), null));
        assertThrows(Exception.class, () -> none.generateSetDocumentHashByIssuerTransaction(HASH, KEY.getAddress()));
    }

    @Test // D2-002, D2-003, D2-004, D2-008, D2-103
    void configuration() {
        assertThrows(IllegalArgumentException.class, () -> new DIDGenerator(Config.withDIDAddressSMC("0x12")));
        assertThrows(IllegalArgumentException.class, () -> new DIDGenerator(Config.withDIDChainID(0)));
        Contract offline = new Contract(Config.apply(Config.withRPC("")));
        assertThrows(Exception.class, () -> offline.contract.getCapabilityEpoch(ISSUER.getAddress()));
        assertThrows(Exception.class, () -> offline.contract.getCapabilityEpoch(""));
        assertThrows(Exception.class, () -> offline.contract.getNonce(ISSUER.getAddress()));
        assertNotEquals(Issuer.generateCapID(), Issuer.generateCapID());
        assertTrue(Issuer.generateCapID().matches("0x[0-9a-f]{64}"));
    }

    @Test // D2-001, D2-006, D2-007, D2-010, D2-011, D2-012
    void generateDidAndOptionAccumulation() throws Exception {
        Documents.VmSpec spec = Documents.newSpec(Documents.newSecp256k1VM("did:x", "#a", PUB));
        Config cfg = Config.apply(Config.withVerificationMethods(spec), Config.withVerificationMethods(spec));
        assertEquals(2, cfg.extraVMs.size());
        Config defaults = Config.defaults();
        assertTrue(defaults.epoch == 0 && defaults.nonce == 0 && !defaults.syncEpoch && !defaults.syncNonce
                && defaults.extraVMs.isEmpty() && !defaults.enableP256VM);

        DIDGenerator g = new DIDGenerator(Config.withRPC(""), Config.withIssuerSignerProvider(ISSUER));
        DIDGenerator.DIDTxResult plain = g.generateDID(DIDType.ITEM, "", null, Config.withDIDSignerProvider(KEY));
        assertEquals(1, plain.document.getVerificationMethod().size());
        assertNull(plain.document.getVerificationMethod().get(0).getPublicKeyMultibase());
        assertFalse(plain.document.getContext().contains("https://www.w3.org/ns/cid/v1"));
        assertEquals(plain.secretPrivateKeyHex, plain.secret.privateKeyHex);
        // the caller's DID signer is replaced: the transaction is signed by the new DID key
        assertEquals(plain.did, "did:nda:" + new DefaultProvider(plain.secret.privateKeyHex).getAddress());

        DIDGenerator.DIDTxResult p256 = g.generateDID(DIDType.ITEM, "", null, Config.withP256VerificationMethod());
        assertEquals(p256.did + "#key-2", p256.document.getVerificationMethod().get(1).getId());
        assertEquals("Multikey", p256.document.getVerificationMethod().get(1).getType());
        assertTrue(p256.document.getContext().contains("https://www.w3.org/ns/cid/v1"));
        // per-call options did not leak into the generator
        assertEquals(1, g.generateDID(DIDType.ITEM, "", null).document.getVerificationMethod().size());
    }

    private static final class Contract {
        final com.pila.credential.didv2.didcontract.Contract contract;

        Contract(Config c) {
            this.contract = c.contract();
        }
    }

    @Test // D2-023, D2-024, D2-025, D2-028, D2-092, D2-093, D2-A10
    void keysAndIdentifiers() throws Exception {
        KeyPair kp = Documents.generateECDSAKeyPair();
        assertTrue(kp.getPrivateKeyHex().matches("0x[0-9a-f]{64}"));
        assertTrue(kp.getPublicKeyHex().matches("0x0[23][0-9a-f]{64}"));
        assertEquals("did:nda:" + kp.getAddress(), kp.getDID("DID:nda"));
        assertEquals("", kp.getDID(""));
        KeyPair empty = new KeyPair();
        assertEquals("", empty.getAddress() + empty.getPublicKeyHex() + empty.getPrivateKeyHex() + empty.getDID("did:x"));
        assertEquals("did:nda:0xab", Types.toDID("did:NDA", "0xAB"));
        assertEquals("unknown", Types.didTypeString(9));
        assertThrows(RuntimeException.class, () -> new DefaultProvider("zz"));
        byte[] sig = KEY.sign(new byte[32]);
        assertEquals(65, sig.length);
        assertTrue(sig[64] == 0 || sig[64] == 1);
        assertThrows(Exception.class, () -> KEY.sign(new byte[31]));
    }

    @Test // D2-030, D2-031
    void p256VmRefusesOtherCurves() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC");
        g.initialize(new ECGenParameterSpec("secp256k1"));
        ECPublicKey secp = (ECPublicKey) g.generateKeyPair().getPublic();
        assertThrows(Exception.class, () -> Documents.newP256MultikeyVM("did:x", "#key-2", secp));
        assertThrows(Exception.class,
                () -> Documents.newP256MultikeyVM("did:x", "#key-2", (ECPublicKey) null));
    }

    @Test // D2-059, D2-060
    void parsedDocumentHashEqualsGo() throws Exception {
        DIDDocument d = MAPPER.readValue("{\"id\":\"did:nda:0x1\",\"service\":[1],"
                + "\"verificationMethod\":[{\"id\":\"a\",\"extra\":1,\"publicKeyHex\":\"\"}]}", DIDDocument.class);
        assertEquals("0xd6a2897e49e60a870ea1a0e23193b6b1e08a3d5f06e0af8e1133bab948de7009", Documents.hashDIDDocument(d));
        d.setController(List.of("did:x"));
        assertThrows(Exception.class, () -> Documents.hashDIDDocument(d));
    }

    private static String jcs(String in) throws Exception {
        return new String(Rfc8785.transform(in.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
    }

    @Test // D2-061, D2-062, D2-063, D2-A17
    void jsonCanonicalization() throws Exception {
        assertEquals("{\"a\":\"é\",\"b\":1,\"😀\":0,\"דּ\":1e+30}",
                jcs(" { \"b\" : 1 , \"a\":\"é\", \"😀\":-0, \"דּ\": 1E30 } "));
        assertEquals("[333333333.3333333,4.5,0.002,1e-27]",
                jcs("[333333333.33333329,4.50,2e-3,0.000000000000000000000000001]"));
        for (String bad : new String[] { "{\"a\":1,\"a\":2}", "\"x\"", "{} x" }) {
            assertThrows(Exception.class, () -> jcs(bad), bad);
        }
        assertThrows(Exception.class, () -> Rfc8785.numberToJson(Double.NaN));
        assertThrows(Exception.class, () -> Rfc8785.numberToJson(Double.POSITIVE_INFINITY));
    }

    @Test // D2-047..D2-055 messages, D2-066, D2-072, D2-079, D2-080, D2-082, D2-085, D2-088
    void validateAndLifecycleRejections() throws Exception {
        DIDDocument doc = Documents.generateDIDDocument(PUB, "did:x", "", "did:i", 0, null, null);
        VerificationMethodEntry add = new VerificationMethodEntry();
        add.setId("#k9");
        add.setPublicKeyMultibase("zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv");
        assertEquals("did:x#k9", DIDDocumentOps.addVerificationMethod(doc, add, null));
        assertEquals("did:x", DIDDocumentOps.findVerificationMethod(doc, "#k9").getController());
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, add, null));
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(new DIDDocument(), add, null));
        assertThrows(Exception.class,
                () -> DIDDocumentOps.rotateVerificationMethod(doc, "#key-1", new VerificationMethodEntry(), null,
                        (java.time.Instant) null));
        assertNull(DIDDocumentOps.findVerificationMethod(doc, "#key-1").getRevoked());
        DIDDocumentOps.revokeVerificationMethod(doc, "#key-1", "keyCompromise", (java.time.Instant) null);
        for (String reason : new String[] { "superseded", "keyCompromise" }) {
            assertTrue(assertThrows(Exception.class, () -> DIDDocumentOps.revokeVerificationMethod(doc, "#key-1",
                    reason, (java.time.Instant) null)).getMessage().contains("already revoked"));
        }
        assertThrows(Exception.class,
                () -> DIDDocumentOps.revokeVerificationMethod(doc, "", "superseded", (java.time.Instant) null));
        assertThrows(Exception.class,
                () -> DIDDocumentOps.revokeVerificationMethod(doc, "#key-1", "", (java.time.Instant) null));
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethodPurposes(doc, "#k9", List.of()));
        assertThrows(Exception.class, () -> DIDDocumentOps.removeVerificationMethodPurposes(doc, "#k9", null));
        assertThrows(IllegalArgumentException.class, () -> VerificationPurpose.from("keyAgreement"));
        add.setPublicKeyHex(PUB);
        DIDDocument bad = Documents.generateDIDDocument(PUB, "did:x", "", "did:i", 0, null,
                List.of(Documents.newSpec(add)));
        assertTrue(assertThrows(Exception.class, () -> Documents.validateDIDDocument(bad)).getMessage()
                .startsWith("verificationMethod[1] (#k9): "));
    }

    private static final String ROOT_PRIV = "1".repeat(64);
    private static final String SUB_ID = "0b8e6f3c-5a1d-4c27-9f40-3e2a7d91c6b5";
    private static final String ROOT = "did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";

    private static GenerateSubDID.Result subDid() throws Exception {
        KeyPair sub = SubDIDKeys.deriveSubDIDKey(ROOT_PRIV, SUB_ID);
        return GenerateSubDID.generate(ROOT, SUB_ID, sub.publicKeyHex, Types.DID_TYPE_PEOPLE,
                Map.of("subId", "other", "type", "item", "rootConsent", "x"), ISSUER,
                new DefaultProvider(sub.privateKeyHex), null);
    }

    private static void assertKind(SubDIDException.Kind kind, org.junit.jupiter.api.function.Executable e) {
        assertEquals(kind, assertThrows(SubDIDException.class, e).kind());
    }

    @Test // D2-125, D2-126, D2-128, D2-129, D2-131, D2-137
    void subDidSignaturesAndRequestBody() throws Exception {
        GenerateSubDID.Result r = subDid();
        assertEquals(SUB_ID, r.document.getDidDocumentMetadata().get("subId"));
        assertEquals("people", r.document.getDidDocumentMetadata().get("type"));
        JsonNode body = MAPPER.readTree(MAPPER.writeValueAsString(r));
        List<String> names = new ArrayList<>();
        body.fieldNames().forEachRemaining(names::add);
        assertEquals(List.of("document", "type", "signature"), names);
        SubDIDSignatures.verifyRootConsent(r.document, ROOT);
        assertKind(SubDIDException.Kind.CONSENT_INVALID,
                () -> SubDIDSignatures.verifyRootConsent(r.document, r.did));
        byte[] sig = Hex.decode(r.signature);
        SubDIDSignatures.verifyDocumentSignature(r.document, sig);
        assertKind(SubDIDException.Kind.POSSESSION_INVALID,
                () -> SubDIDSignatures.verifyDocumentSignature(r.document, new byte[64]));
        byte[] badV = sig.clone();
        badV[64] = 2;
        assertKind(SubDIDException.Kind.POSSESSION_INVALID,
                () -> SubDIDSignatures.verifyDocumentSignature(r.document, badV));
        byte[] highS = sig.clone();
        System.arraycopy(Hex.toFixed(Secp256k1.N.subtract(java.math.BigInteger.ONE).toByteArray(), 32), 0, highS, 32, 32);
        assertKind(SubDIDException.Kind.POSSESSION_INVALID,
                () -> SubDIDSignatures.verifyDocumentSignature(r.document, highS));
        String stored = (String) r.document.getDidDocumentMetadata().get("rootConsent");
        for (Object bad : new Object[] { null, 5, "0x12", stored.toUpperCase(), stored.substring(0, 130) + "00" }) {
            Map<String, Object> md = new LinkedHashMap<>(r.document.getDidDocumentMetadata());
            md.put("rootConsent", bad);
            r.document.setDidDocumentMetadata(md);
            assertKind(SubDIDException.Kind.CONSENT_INVALID,
                    () -> SubDIDSignatures.verifyRootConsent(r.document, ROOT));
        }
    }

    @Test // D2-132..D2-136
    void subDidGenerationRejects() throws Exception {
        KeyPair sub = SubDIDKeys.deriveSubDIDKey(ROOT_PRIV, SUB_ID);
        Signer subSigner = new DefaultProvider(sub.privateKeyHex);
        assertKind(SubDIDException.Kind.CONSENT_INVALID, () -> GenerateSubDID.generate(ROOT, SUB_ID, sub.publicKeyHex,
                0, null, KEY, subSigner, null));
        assertKind(SubDIDException.Kind.POSSESSION_INVALID, () -> GenerateSubDID.generate(ROOT, SUB_ID,
                sub.publicKeyHex, 0, null, ISSUER, KEY, null));
        for (String pub : new String[] { sub.publicKeyHex.substring(2), "0x" + sub.publicKeyHex.substring(2).toUpperCase(),
                Hex.encode0x(Secp256k1.decompress(Hex.decode(sub.publicKeyHex))) }) {
            assertThrows(Exception.class,
                    () -> GenerateSubDID.generate(ROOT, SUB_ID, pub, 0, null, ISSUER, subSigner, null), pub);
        }
        assertThrows(Exception.class,
                () -> GenerateSubDID.generate(ROOT, "", sub.publicKeyHex, 0, null, ISSUER, subSigner, null));
        assertThrows(Exception.class,
                () -> GenerateSubDID.generate(ROOT, SUB_ID, sub.publicKeyHex, 9, null, ISSUER, subSigner, null));
        assertThrows(Exception.class,
                () -> GenerateSubDID.generate(ROOT, SUB_ID, sub.publicKeyHex, 0, null, null, subSigner, null));
        String subDid = SubDIDDocuments.subDIDFor(ROOT, sub.publicKeyHex);
        GenerateSubDID.Result r = GenerateSubDID.generate(ROOT, SUB_ID, sub.publicKeyHex, 0, null, ISSUER, subSigner,
                List.of(Documents.newSpec(Documents.newSecp256k1VM(subDid, "#key-2", PUB),
                        VerificationPurpose.ASSERTION_METHOD)));
        assertEquals(subDid + "#key-2", r.document.getVerificationMethod().get(1).getId());
        assertEquals(List.of(subDid + "#key-1"), r.document.getAuthentication());
    }

    @Test // D2-111, D2-115, D2-117, D2-142, D2-143
    void subDidInputRejections() throws Exception {
        for (String bad : new String[] { "abcdefg", "a".repeat(65), "abcd efgh", "abcd.efgh", "abcdefgé", "abcdefgh\n",
                "" }) {
            assertThrows(Exception.class, () -> SubDIDDocuments.parseSubID(bad), bad);
        }
        for (String root : new String[] { "0".repeat(64), Secp256k1.N.toString(16), "0X" + ROOT_PRIV, "zz" }) {
            assertThrows(Exception.class, () -> SubDIDKeys.deriveSubDIDKey(root, SUB_ID), root);
        }
        assertThrows(Exception.class, () -> SubDIDDocuments.subDIDFor("did:NDA:0x1", PUB));
        assertThrows(Exception.class, () -> SubDIDDocuments.subDIDFor(ROOT, "0x02" + "f".repeat(64)));
        assertThrows(Exception.class, () -> Merkle.merkleRoot(List.of()));
        assertThrows(Exception.class, () -> Merkle.merkleRoot(java.util.Collections.nCopies(8193, new byte[32])));
        assertThrows(Exception.class, () -> Merkle.merkleProof(List.of(new byte[32]), 1));
        assertFalse(Merkle.verifyProof(new byte[32], java.util.Collections.nCopies(14, new byte[32]), new byte[32]));
    }
}
