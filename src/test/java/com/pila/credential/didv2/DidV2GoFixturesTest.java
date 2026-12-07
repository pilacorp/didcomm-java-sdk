package com.pila.credential.didv2;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.util.Multibase;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.did.VerificationPurpose;
import com.pila.credential.didv2.did.DIDDocumentOps;
import com.pila.credential.didv2.subdid.Merkle;
import com.pila.credential.didv2.subdid.SubDIDDocuments;
import com.pila.credential.didv2.subdid.SubDIDKeys;
import com.pila.credential.didv2.subdid.SubDIDSignatures;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The vectors of the Go didv2 tests (go-credential-sdk v1.14.1). */
class DidV2GoFixturesTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String DID = "did:nda:0xabc";
    private static final String ISSUER = "did:nda:0xissuer";
    private static final String MULTIKEY = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP";
    private static final String CID = "https://www.w3.org/ns/cid/v1";
    private static final List<VerificationPurpose> AUTH = List.of(VerificationPurpose.AUTHENTICATION);
    private static final List<VerificationPurpose> ASSERT = List.of(VerificationPurpose.ASSERTION_METHOD);

    private static VerificationMethodEntry hexVm(String id, String hex) {
        VerificationMethodEntry vm = new VerificationMethodEntry();
        vm.setId(id);
        vm.setPublicKeyHex(hex);
        return vm;
    }

    private static VerificationMethodEntry multikeyVm(String id, String key) {
        VerificationMethodEntry vm = new VerificationMethodEntry();
        vm.setId(id);
        vm.setPublicKeyMultibase(key);
        return vm;
    }

    private static DIDDocument document(Documents.VmSpec... extra) throws Exception {
        return Documents.generateDIDDocument("0x02aa", DID, "", ISSUER, Types.DID_TYPE_PEOPLE, null, List.of(extra));
    }

    @Test // D2-029, D2-032, D2-033, D2-034, D2-035, D2-036, D2-037, D2-038, D2-039, D2-040, D2-041, D2-042
    void buildersAndContext() throws Exception {
        VerificationMethodEntry vm = Documents.newSecp256k1VM(DID, "#sign", "0x02aa");
        assertEquals(DID + "#sign", vm.getId());
        assertEquals(DID, vm.getController());
        assertNull(vm.getPublicKeyMultibase());
        assertEquals("urn:x", Documents.newSecp256k1VM(DID, "urn:x", "0x02aa").getId());
        Documents.Built b = Documents.newVerificationMethods(List.of(Documents.newSpec(vm, VerificationPurpose.ASSERTION_METHOD),
                Documents.newSpec(Documents.newSecp256k1VM(DID, "#b", "0x02bb"))));
        assertEquals(List.of(DID + "#sign", DID + "#b"), b.vms.stream().map(VerificationMethodEntry::getId).toList());
        assertEquals(List.of(DID + "#b"), b.authentication);
        assertEquals(List.of(DID + "#sign", DID + "#b"), b.assertionMethod);
        assertNotSame(b.authentication, b.assertionMethod);
        Documents.Built none = Documents.newVerificationMethods(List.of());
        assertTrue(none.vms.isEmpty() && none.authentication.isEmpty() && none.assertionMethod.isEmpty());
        Documents.VmSpec bad = new Documents.VmSpec(vm, Arrays.asList((VerificationPurpose) null));
        assertThrows(Exception.class, () -> Documents.newVerificationMethods(List.of(bad)));
        assertNull(document(bad));
        assertThrows(Exception.class, () -> Documents.validateDIDDocument(null));
        assertThrows(Exception.class, () -> Documents.hashDIDDocument(null));

        assertEquals("{\"@context\":[\"https://www.w3.org/ns/did/v1\",\"https://w3id.org/security/v1\"],"
                + "\"id\":\"did:nda:0xabc\",\"controller\":\"did:nda:0xissuer\",\"verificationMethod\":[{\"id\":"
                + "\"did:nda:0xabc#key-1\",\"type\":\"EcdsaSecp256k1VerificationKey2019\",\"controller\":"
                + "\"did:nda:0xabc\",\"publicKeyHex\":\"0x02aa\"}],\"authentication\":[\"did:nda:0xabc#key-1\"],"
                + "\"assertionMethod\":[\"did:nda:0xabc#key-1\"],\"didDocumentMetadata\":{\"type\":\"people\"}}",
                Documents.marshalGoJSON(document()));
        VerificationMethodEntry multi = multikeyVm(DID + "#key-2", MULTIKEY);
        multi.setType("Multikey");
        multi.setController(DID);
        DIDDocument two = document(Documents.newSpec(multi, VerificationPurpose.ASSERTION_METHOD));
        assertEquals(List.of("https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1", CID), two.getContext());
        assertEquals(List.of(DID + "#key-1"), two.getAuthentication());
    }

    @Test // D2-022, D2-030: the W3C P-256 vector
    void multikeyVector() throws Exception {
        byte[] secret = Multibase.decodeBase58Btc("z42twTcNeSYcnqg1FLuSFs2bsGH3ZqbRHFmvS9XMsYhjxvHN");
        var p256 = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("prime256v1");
        byte[] q = p256.getG().multiply(new java.math.BigInteger(1, Arrays.copyOfRange(secret, 2, 34))).normalize()
                .getEncoded(false);
        VerificationMethodEntry vm = Documents.newP256MultikeyVM(DID, "#sign",
                Hex.encode(Arrays.copyOfRange(q, 1, 33)), Hex.encode(Arrays.copyOfRange(q, 33, 65)));
        assertEquals(MULTIKEY, vm.getPublicKeyMultibase());
        assertEquals("Multikey", vm.getType());
        assertNull(vm.getPublicKeyHex());
        KeyPair dual = Documents.generateDualCurveDIDKeyPair();
        assertTrue(Documents.newP256MultikeyVM(DID, "#k", dual.p256X, dual.p256Y).getPublicKeyMultibase()
                .startsWith("zDn"));
        assertEquals(dual.publicKeyHex,
                Hex.encode0x(Secp256k1.publicFromPrivate(Hex.decode(dual.privateKeyHex), true)));
    }

    @Test // D2-044, D2-045, D2-046, D2-047, D2-048, D2-049, D2-050, D2-051, D2-052, D2-053, D2-054, D2-055, D2-056
    void validate() throws Exception {
        Documents.validateDIDDocument(new DIDDocument());
        Documents.validateDIDDocument(document());
        DIDDocument doc = document(Documents.newSpec(Documents.newSecp256k1VM(DID, "#key-2", "0x02bb")));
        doc.setAuthentication(List.of("#key-1", "#key-2"));
        Documents.validateDIDDocument(doc);
        for (String ref : new String[] { "#key-9", "did:other#key-1" }) {
            doc.setAuthentication(List.of(ref));
            assertTrue(assertThrows(Exception.class, () -> Documents.validateDIDDocument(doc)).getMessage()
                    .startsWith("authentication references unknown verification method"));
        }
        doc.setAuthentication(null);
        doc.setAssertionMethod(List.of("#key-9"));
        assertThrows(Exception.class, () -> Documents.validateDIDDocument(doc));
        assertThrows(Exception.class, () -> Documents.validateDIDDocument(
                document(Documents.newSpec(Documents.newSecp256k1VM(DID, "#key-1", "0x02bb")))));

        List<java.util.function.Consumer<VerificationMethodEntry>> edits = List.of(
                v -> v.setId(""),
                v -> v.setPublicKeyHex(null),
                v -> v.setPublicKeyMultibase(MULTIKEY),
                v -> {
                    var jwk = new com.pila.credential.common.verificationmethod.JWK();
                    jwk.setKty("EC");
                    v.setPublicKeyJwk(jwk);
                },
                v -> v.setType("Multikey"),
                v -> v.setType(""),
                v -> {
                    v.setPublicKeyHex(null);
                    v.setPublicKeyMultibase(MULTIKEY);
                });
        for (var edit : edits) {
            DIDDocument d = document();
            edit.accept(d.getVerificationMethod().get(0));
            assertThrows(Exception.class, () -> Documents.validateDIDDocument(d));
        }
    }

    private static final String SECP = "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";

    @Test // D2-064..D2-071, D2-073, D2-074, D2-075
    void addVerificationMethod() throws Exception {
        DIDDocument doc = Documents.generateDIDDocument(SECP, DID, "", ISSUER, 0, null, null);
        assertNotNull(DIDDocumentOps.findVerificationMethod(doc, "#key-1"));
        assertNotNull(DIDDocumentOps.findVerificationMethod(doc, DID + "#key-1"));
        assertNull(DIDDocumentOps.findVerificationMethod(doc, "#nope"));
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, hexVm(null, null), AUTH));
        VerificationMethodEntry both = hexVm(null, "0x02bb");
        both.setPublicKeyMultibase(MULTIKEY);
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, both, AUTH));
        VerificationMethodEntry wrongType = multikeyVm(null, MULTIKEY);
        wrongType.setType(DIDDocumentOps.SECP256K1_VM_TYPE);
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, wrongType, AUTH));
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, multikeyVm(null, MULTIKEY),
                Arrays.asList((VerificationPurpose) null)));
        assertEquals(1, doc.getVerificationMethod().size());
        // the same secp256k1 key, uncompressed and upper case
        String uncompressed = Hex.encode(Secp256k1.decompress(Hex.decode(SECP))).toUpperCase();
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethod(doc, hexVm(null, uncompressed), AUTH));
        assertFalse(doc.getContext().contains(CID));
        assertEquals(DID + "#key-2", DIDDocumentOps.addVerificationMethod(doc, multikeyVm(null, MULTIKEY), ASSERT));
        assertEquals("Multikey", DIDDocumentOps.findVerificationMethod(doc, "#key-2").getType());
        assertTrue(doc.getAssertionMethod().contains(DID + "#key-2"));
        assertFalse(doc.getAuthentication().contains(DID + "#key-2"));
        assertThrows(Exception.class,
                () -> DIDDocumentOps.addVerificationMethod(doc, multikeyVm(null, MULTIKEY), AUTH));
        assertEquals(DID + "#key-3", DIDDocumentOps.addVerificationMethod(doc,
                multikeyVm(null, "zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv"), List.of()));
        assertFalse(doc.getAssertionMethod().contains(DID + "#key-3"));
        assertEquals(1, doc.getContext().stream().filter(CID::equals).count());
        assertEquals("https://www.w3.org/ns/did/v1", doc.getContext().get(0));
    }

    @Test // D2-076, D2-077, D2-078, D2-081, D2-083, D2-086, D2-087, D2-089, D2-090, D2-091
    void rotateRevokeAndPurposes() throws Exception {
        DIDDocument doc = Documents.generateDIDDocument(SECP, DID, "", ISSUER, 0, null, null);
        String next = DIDDocumentOps.rotateVerificationMethod(doc, "#key-1", multikeyVm(null, MULTIKEY), null,
                (java.time.Instant) null);
        assertEquals(DID + "#key-2", next);
        VerificationMethodEntry old = DIDDocumentOps.findVerificationMethod(doc, "#key-1");
        assertEquals("superseded", old.getRevocationReason());
        assertTrue(old.getRevoked().endsWith("Z"));
        assertEquals(List.of(DID + "#key-1", next), doc.getAuthentication());
        assertEquals(List.of(DID + "#key-1", next), doc.getAssertionMethod());
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethodPurposes(doc, "#key-1", AUTH));
        assertThrows(Exception.class, () -> DIDDocumentOps.addVerificationMethodPurposes(doc, "#no", AUTH));
        assertThrows(Exception.class, () -> DIDDocumentOps.removeVerificationMethodPurposes(doc, "#no", AUTH));
        DIDDocumentOps.addVerificationMethodPurposes(doc, "#key-2", AUTH);
        assertEquals(List.of(DID + "#key-1", next), doc.getAuthentication());
        DIDDocumentOps.removeVerificationMethodPurposes(doc, "#key-2", AUTH);
        DIDDocumentOps.removeVerificationMethodPurposes(doc, "#key-2", AUTH);
        assertEquals(List.of(DID + "#key-1"), doc.getAuthentication());
        DIDDocumentOps.revokeVerificationMethod(doc, "#key-2", "keyCompromise", (java.time.Instant) null);
        assertNotNull(DIDDocumentOps.findVerificationMethod(doc, "#key-2").getRevoked());
        assertTrue(doc.getContext().contains(CID));
    }

    private static final String ROOT_R1 = "did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
    private static final String SUB1 = "did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071";
    private static final String PUB1 = "0x03354b9ae48c3cecaf6636ba88e321847edbf450a2777a012240d6d51705de73d7";
    private static final String PUB2 = "0x03eea1acf8f417b7825a00be2bf446ef87da146f58e664f36f85f91e74d4f79dc1";
    private static final String CONSENT = "0x45b815352a92764deec8dd6bd5f8842332f3e5548f75f803602ec99086537fb63bfa08f1ed32a03d3d33e7f455d4d78cb00877f4c8689c28f41b69dca8a5fa511c";

    private static DIDDocument sub(String pub, Documents.VmSpec... extra) throws Exception {
        return Documents.generateDIDDocument(pub, SUB1, "", ROOT_R1, Types.DID_TYPE_PEOPLE,
                Map.of("rootConsent", CONSENT), List.of(extra));
    }

    @Test // D2-110, D2-112, D2-113, D2-114, D2-116
    void kdfRows() throws Exception {
        String[] roots = { "11".repeat(32), "00" + "22".repeat(31),
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140" };
        String[] rootDids = { ROOT_R1, "did:nda:0x681248d5c48008ce14e5aebab76ce15476ad2509",
                "did:nda:0x80c0dbf239224071c59dd8970ab9d542e3414ab2" };
        String[] ids = { "0b8e6f3c-5a1d-4c27-9f40-3e2a7d91c6b5", "NV-00123",
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-" };
        String[] privates = { "46c9a6cf", "cc551f4b", "e4381e2c", "a838b322", "cff7399f", "4097c2eb", "a96dc015",
                "c3958f33", "617013de" };
        String[] subs = { SUB1, "did:nda:0x97c19e066bdaa1bc4788e3c2e6c35c7e7bfc73af",
                "did:nda:0x6fcfdfd07a2ca1cf57707527d81ef16ce8c18459", "did:nda:0x586f05f19b0a7f5029383f68f8427eb754e9d77d",
                "did:nda:0x4ed51c44fac55637bf6b5a7b8c74f9ad7bf2c3b7", "did:nda:0xc976ae5221b4f835936ea16811eaf8e838257829",
                "did:nda:0xe86ae62aa9110070ae77143c21b466d0527f2015", "did:nda:0xe548a92366b0840bfb6a5c371e989ee385db3d1c",
                "did:nda:0x428196c195b3fca1d70d9397c4d3bf45a94f28fc" };
        for (int i = 0; i < 9; i++) {
            assertEquals(ids[i % 3], SubDIDDocuments.parseSubID(ids[i % 3]));
            KeyPair kp = SubDIDKeys.deriveSubDIDKey(roots[i / 3], ids[i % 3]);
            assertTrue(kp.privateKeyHex.startsWith("0x" + privates[i]), kp.address);
            // the DID is the hash of the full public key, so this pins all of the derived key
            assertEquals(subs[i], SubDIDDocuments.subDIDFor(rootDids[i / 3], kp.publicKeyHex));
        }
        assertThrows(Exception.class, () -> SubDIDKeys.deriveSubDIDKey("22".repeat(31), ids[0]));
    }

    @Test // D2-118, D2-119, D2-120, D2-121, D2-122, D2-123
    void validateSubDid() throws Exception {
        SubDIDDocuments.validateSubDID(sub(PUB1), ROOT_R1);
        SubDIDDocuments.validateSubDID(sub(PUB1, Documents.newSpec(Documents.newSecp256k1VM(SUB1, "#key-2", PUB2))),
                ROOT_R1);
        assertThrows(Exception.class, () -> SubDIDDocuments.validateSubDID(sub(PUB2), ROOT_R1));
        String testnet = "did:nda:testnet:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
        DIDDocument other = sub(PUB1);
        other.setController(testnet);
        assertThrows(Exception.class, () -> SubDIDDocuments.validateSubDID(other, testnet));
        assertThrows(Exception.class, () -> SubDIDDocuments.validateSubDID(sub(PUB1), SUB1));
        assertThrows(Exception.class, () -> SubDIDDocuments.validateSubDID(sub(PUB1), "did:nda:0x12"));
        List<java.util.function.Consumer<DIDDocument>> edits = List.of(
                d -> d.setController("did:nda:0x681248d5c48008ce14e5aebab76ce15476ad2509"),
                d -> {
                    VerificationMethodEntry shadow = Documents.newSecp256k1VM(SUB1, "#key-1", PUB1);
                    shadow.setId("#key-1");
                    List<VerificationMethodEntry> vms = new ArrayList<>(d.getVerificationMethod());
                    vms.add(0, shadow);
                    d.setVerificationMethod(vms);
                },
                d -> {
                    d.getVerificationMethod().get(0).setId(SUB1 + "#other");
                    d.setAuthentication(List.of());
                    d.setAssertionMethod(List.of());
                },
                d -> d.getVerificationMethod().get(0).setType("Multikey"),
                d -> d.getVerificationMethod().get(0).setPublicKeyHex(PUB1.substring(2)),
                d -> d.setDidDocumentMetadata(null));
        for (var edit : edits) {
            DIDDocument d = sub(PUB1);
            edit.accept(d);
            assertThrows(Exception.class, () -> SubDIDDocuments.validateSubDID(d, ROOT_R1));
        }
    }

    @Test // D2-058, D2-124, D2-127, D2-128, D2-130
    void documentSignatureFixtures() throws Exception {
        String registerHash = "0x0d19356dd2d8688182a95aa166b7eb0b1f5516821f06b147d50c70e3bd743eec";
        DIDDocument register = sub(PUB1);
        assertEquals(registerHash, SubDIDDocuments.docHash(register));
        byte[] sig = Hex.decode("0xb9131a83b97882708749b2dedd49b19777f44d36c0b7d6debdda895cb15e6ad37f5e752ceb3f8556e4e6c8f25f2ebe2da8b11bf5706a44ed69d95433f77de4311b");
        SubDIDSignatures.verifyRootConsent(register, ROOT_R1);
        SubDIDSignatures.verifyDocumentSignature(register, sig);
        sig[64] -= 27;
        SubDIDSignatures.verifyDocumentSignature(register, sig);
        for (String field : new String[] { "controller", "assertionMethod" }) {
            DIDDocument d = MAPPER.readValue(Documents.marshalGoJSON(register), DIDDocument.class);
            if (field.equals("controller")) {
                d.setController(null);
            } else {
                d.setAssertionMethod(null);
            }
            assertNotEquals(registerHash, SubDIDDocuments.docHash(d));
            assertThrows(Exception.class, () -> SubDIDSignatures.verifyDocumentSignature(d, sig));
        }
    }

    private static List<byte[]> leaves(int n) {
        List<byte[]> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            byte[] leaf = new byte[32];
            Arrays.fill(leaf, (byte) (i + 1));
            out.add(leaf);
        }
        return out;
    }

    @Test // D2-139, D2-140, D2-141
    void merkleProofs() throws Exception {
        assertEquals(List.of("0x0b242b9a6559f2d9f8563485a0697b746ec58ce879e0e5ac94d4c8a250723121"),
                Merkle.merkleProof(leaves(5), 4).stream().map(Hex::encode0x).toList());
        assertEquals(List.of("0x" + "04".repeat(32), "0x346d8c96a2454213fcc0daff3c96ad0398148181b9fa6488f7ae2c0af5b20aa0",
                "0x" + "05".repeat(32)), Merkle.merkleProof(leaves(5), 2).stream().map(Hex::encode0x).toList());
        assertEquals("0xa0fed93a6a92b69bcbc4e8f5983d5ede26eef742274c3700b5e400a4c8856c3d",
                Hex.encode0x(Merkle.revokedLeaf("0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3")));
        List<byte[]> revoked = leaves(3);
        revoked.set(2, Merkle.revokedLeaf("0x86b2efd244acb31eb238a65ca05476ab42558071"));
        assertEquals("0x934b02ce8ddedb479ffc1fad0eaf40f0cd0d75e853f9d28e9b1273fd49004993",
                Hex.encode0x(Merkle.merkleRoot(revoked)));
        for (int n = 1; n <= 9; n++) {
            byte[] root = Merkle.merkleRoot(leaves(n));
            for (int i = 0; i < n; i++) {
                List<byte[]> proof = Merkle.merkleProof(leaves(n), i);
                assertEquals(n == 1, proof.isEmpty());
                assertTrue(Merkle.verifyProof(leaves(n).get(i), proof, root));
                if (n > 1) {
                    byte[] changed = proof.get(0).clone();
                    changed[0] ^= 1;
                    List<byte[]> bad = new ArrayList<>(proof);
                    bad.set(0, changed);
                    assertFalse(Merkle.verifyProof(leaves(n).get(i), bad, root));
                }
            }
        }
    }
}
