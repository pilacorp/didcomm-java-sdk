package com.pila.credential.vc;

import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.error.SDJWTRequiresJOSEException;
import com.pila.credential.common.jsonmap.JSONMap;
import com.pila.credential.common.sdjwt.BuildDisclosuresInput;
import com.pila.credential.common.sdjwt.DecodedDisclosure;
import com.pila.credential.common.sdjwt.SDJWT;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.util.Multibase;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.pila.credential.vc.CaseKit.*;
import static org.junit.jupiter.api.Assertions.*;

/** go-credential-sdk v1.14.1 parity, cases VC-097..VC-238: signing, verification, hashing, JWT, JOSE, SD. */
public class VcProofCasesTest {
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";
    private static final String V1 = "https://www.w3.org/2018/credentials/v1";
    private static final String DI = "https://w3id.org/security/data-integrity/v2";
    private static final String SECP_CTX = "https://w3id.org/security/suites/secp256k1-2019/v1";

    private static CredentialContents contents(String issuer) {
        CredentialContents c = ParityFixtures.contents(issuer);
        c.setId("urn:uuid:case");
        return c;
    }

    private static CredentialContents v1(String issuer) {
        CredentialContents c = contents(issuer);
        c.setContext(List.of(V1));
        return c;
    }

    private static JSONCredential signed(String issuer, SignerProvider signer) throws Exception {
        JSONCredential c = JSONCredential.newJSONCredential(contents(issuer));
        c.addProofByProvider(signer, opts());
        return c;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> proof(Credential c) {
        return (Map<String, Object>) c.extractField("proof");
    }

    private static Map<String, Object> json(Credential c) throws Exception {
        return map(new String(c.getContents(), StandardCharsets.UTF_8));
    }

    private static JSONCredential reparse(Map<String, Object> m) throws Exception {
        return JSONCredential.parseJSONCredential(bytes(m));
    }

    // ---- JSON-LD signing ----

    // DI-100
    // VC-097, VC-098, VC-099, VC-100, VC-101, VC-102, VC-103, VC-104, VC-108, VC-109, VC-110
    @Test
    void suiteFollowsTheKey() throws Exception {
        for (String issuer : new String[] {ISSUER, MULTI}) {
            JSONCredential c = signed(issuer, p256());
            assertEquals("DataIntegrityProof", proof(c).get("type"));
            assertEquals("ecdsa-rdfc-2019", proof(c).get("cryptosuite"));
            assertEquals("assertionMethod", proof(c).get("proofPurpose"));
            reparse(json(c)).verify(opts());
        }
        JSONCredential secp = signed(SECP, secp());
        Map<String, Object> p = proof(secp);
        assertEquals("EcdsaSecp256k1Signature2019", p.get("type"));
        assertNull(p.get("proofValue"));
        assertNull(p.get("cryptosuite"));
        String[] jws = ((String) p.get("jws")).split("\\.\\.");
        assertEquals("eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ", jws[0]);
        assertEquals(64, java.util.Base64.getUrlDecoder().decode(jws[1]).length);
        assertEquals(List.of(V2, SECP_CTX), json(secp).get("@context"));
        assertEquals("Alice", secp.extractField("credentialSubject.name"));
        secp.verify(opts());

        // mixed keys: the default VM is key-2 (P-256), a pinned key-1 gives the secp256k1 suite
        assertEquals("DataIntegrityProof", proof(signed(MIXED, p256())).get("type"));
        JSONCredential pinned = JSONCredential.newJSONCredential(contents(MIXED));
        pinned.addProofByProvider(secp(), opts().withVerificationMethodKey("key-1"));
        assertEquals("EcdsaSecp256k1Signature2019", proof(pinned).get("type"));

        refused("unsupported key kind", () -> signed(RSA, p256()));
        com.pila.credential.common.verificationmethod.VerificationMethodEntry odd =
                new com.pila.credential.common.verificationmethod.VerificationMethodEntry();
        odd.setId("did:example:odd#key-1");
        odd.setType("Unknown");
        refused("unrecognized key type", () -> JSONCredential
                .parseJSONCredential(JSONCredential.newJSONCredential(contents("did:example:odd")).getContents())
                .addProofByProvider(p256(), new CredentialOptions().withResolver(
                        ParityFixtures.resolver(doc("did:example:odd", odd)))));
        refused("issuer is missing or invalid", () -> reparse(Map.of("@context", V2, "type", "t",
                "issuer", Map.of("name", "x"), "credentialSubject", Map.of("a", 1))).addProofByProvider(p256(), opts()));

        // raw P-256 hex (global resolver: addProof(hex) takes no resolver of its own)
        JSONCredential hexSigned = JSONCredential.newJSONCredential(contents(ISSUER));
        hexSigned.addProof(ParityFixtures.P256_PRIV, opts());
        assertEquals("ecdsa-rdfc-2019", proof(hexSigned).get("cryptosuite"));
        hexSigned.verify(opts());

        // a context that already defines the suite is left alone
        List<String> defined = List.of(V2, "https://w3id.org/security/v2");
        JSONCredential kept = reparse(Map.of("@context", defined, "type", List.of("VerifiableCredential"),
                "issuer", SECP, "credentialSubject", Map.of("id", "did:s")));
        kept.addProofByProvider(secp(), opts());
        kept.verify(opts());
        assertEquals(defined, json(kept).get("@context"));
    }

    // DI-088
    // VC-105, VC-106, VC-107, VC-111, VC-112, VC-113, VC-114, VC-236
    @Test
    void signingFailuresLeaveTheDocumentAlone() throws Exception {
        for (Object[] wrong : new Object[][] {{ISSUER, otherP256()}, {SECP, p256()}, {ISSUER, secp()}}) {
            JSONCredential c = JSONCredential.newJSONCredential(contents((String) wrong[0]));
            byte[] before = c.getContents();
            // Go jsonmap.go:249: the 65-byte secp256k1 signature is refused before any verify on a P-256 method
            String why = ISSUER.equals(wrong[0]) && ((SignerProvider) wrong[1]).sign(new byte[32]).length == 65
                    ? "expects a 64-byte" : "does not verify";
            refused(why, () -> c.addProofByProvider((SignerProvider) wrong[1], opts()));
            assertArrayEquals(before, c.getContents());
        }
        ECDSASDCredential sd = ECDSASDCredential.newCredential(contents(ISSUER));
        byte[] before = sd.getContents();
        refused("does not verify", () -> sd.addProofByProvider(otherP256(), List.of("issuer"), opts()));
        assertArrayEquals(before, sd.getContents());

        // revoked key-1 precedes active key-2
        for (SignableCredential c : List.of(JSONCredential.newJSONCredential(contents(REVOKED)),
                JWTCredential.newJWTCredential(v1(REVOKED), opts()))) {
            c.addProofByProvider(p256(), opts());
            c.verify(opts());
        }
        ECDSASDCredential active = ECDSASDCredential.newCredential(contents(REVOKED));
        active.addProofByProvider(p256(), List.of("issuer"), opts());
        active.verify(opts());
        refused("was revoked at", () -> JSONCredential.newJSONCredential(contents(REVOKED))
                .addProofByProvider(secp(), opts().withVerificationMethodKey("key-1")));

        JSONCredential collide = reparse(Map.of("@context", List.of(V2, Map.of("@vocab", "https://example.org/v#")),
                "type", List.of("VerifiableCredential"), "issuer", SECP,
                "credentialSubject", Map.of("id", "did:s", "proof", "https://notary.example/1")));
        byte[] original = collide.getContents();
        refused("changed what the document says", () -> collide.addProofByProvider(secp(), opts()));
        assertArrayEquals(original, collide.getContents());

        JSONCredential twice = signed(ISSUER, p256());
        twice.addProofByProvider(p256(), opts());
        assertEquals(2, ((List<?>) twice.extractField("proof")).size());
        twice.verify(opts());

        refused("already carries a proof", () -> ECDSASDCredential.parse(signed(ISSUER, p256()).getContents())
                .addProofByProvider(p256(), List.of(), opts()));
    }

    // ---- external signing ----

    private static JSONCredential external() throws Exception {
        CredentialContents c = contents(ISSUER);
        c.setContext(List.of(V2));
        return JSONCredential.newJSONCredential(c);
    }

    private static Proof sign(JSONCredential c, SignerProvider signer) throws Exception {
        Proof p = externalProof(ISSUER, "assertionMethod");
        p.setProofValue(Multibase.encodeBase58Btc(signer.sign(c.createProofSigning(c.getSigningInput(), p))));
        return p;
    }

    // VC-115, VC-116, VC-117, VC-118, VC-119, VC-120, VC-121, VC-122, VC-123, VC-124
    @Test
    void externalSigning() throws Exception {
        JSONCredential c = external();
        assertEquals(32, c.getSigningInput().length);
        assertEquals(32, c.createProofSigning(c.getSigningInput(), externalProof(ISSUER, "assertionMethod")).length);
        c.addCustomProof(sign(c, p256()));
        assertNotNull(((Map<?, ?>) c.serialize()).get("proof"));
        c.verify(opts());

        refused("cannot be null", () -> external().addCustomProof(null));
        for (String bad : new String[] {"abcdef", ""}) {
            JSONCredential x = external();
            Proof p = externalProof(ISSUER, "assertionMethod");
            p.setProofValue(bad);
            refused("base58btc", () -> x.addCustomProof(p));
            assertNull(x.extractField("proof"));
        }

        JSONCredential unchecked = external();
        unchecked.addCustomProof(sign(unchecked, otherP256()));
        assertNotNull(unchecked.extractField("proof"));
        assertThrows(Exception.class, () -> unchecked.verify(opts()));

        JSONCredential good = external();
        good.addCustomProof(sign(good, p256()), opts().withVerifyProof());
        good.verify(opts());

        JSONCredential otherKey = external();
        refused("does not verify", () -> otherKey.addCustomProof(sign(otherKey, otherP256()), opts().withVerifyProof()));
        assertNull(otherKey.extractField("proof"));

        JSONCredential otherDoc = external();
        otherDoc.getCredentialData().put("id", "urn:uuid:other");
        JSONCredential target = external();
        refused("does not verify", () -> target.addCustomProof(sign(otherDoc, p256()), opts().withVerifyProof()));
        assertNull(target.extractField("proof"));

        Proof jws = new Proof();
        jws.setType("JsonWebSignature2020");
        jws.setVerificationMethod(ISSUER + "#key-1");
        refused("cannot be checked before it is attached",
                () -> external().addCustomProof(jws, opts().withVerifyProof()));
        JSONCredential attached = external();
        attached.addCustomProof(jws);
        assertNotNull(attached.extractField("proof"));
    }

    // ---- verification ----

    /** A JsonWebSignature2020 proof made by hand: the SDK only verifies this suite. */
    private static void addJws2020(JSONCredential c, String alg) throws Exception {
        String header = b64("{\"alg\":\"" + alg + "\",\"b64\":false,\"crit\":[\"b64\"]}");
        Signature s = Signature.getInstance(alg.startsWith("PS") ? "SHA256withRSAandMGF1" : "SHA256withRSA", "BC");
        if (alg.startsWith("PS")) {
            s.setParameter(new java.security.spec.PSSParameterSpec("SHA-256", "MGF1",
                    java.security.spec.MGF1ParameterSpec.SHA256, 32, 1));
        }
        s.initSign(RSA_KEY.getPrivate());
        s.update((header + ".").getBytes(StandardCharsets.US_ASCII));
        s.update(((JSONMap) c.getCredentialData()).canonicalize());
        Proof p = new Proof();
        p.setType("JsonWebSignature2020");
        p.setCreated("2026-01-01T00:00:00Z");
        p.setVerificationMethod(RSA + "#key-1");
        p.setProofPurpose("assertionMethod");
        p.setJws(header + ".." + b64(s.sign()));
        c.addCustomProof(p);
    }

    // DI-035
    // VC-127, VC-128, VC-129, VC-130, VC-131, VC-132, VC-133
    @Test
    void proofSetsAndRsa() throws Exception {
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
        for (String alg : new String[] {"RS256", "PS256"}) {
            JSONCredential c = JSONCredential.newJSONCredential(contents(RSA));
            addJws2020(c, alg);
            c.verify(opts());
            Map<String, Object> tampered = json(c);
            tampered.put("id", "urn:uuid:changed");
            assertThrows(Exception.class, () -> reparse(tampered).verify(opts()));
            assertThrows(Exception.class, () -> c.verify(new CredentialOptions().withResolver(
                    ParityFixtures.resolver(ParityFixtures.p256Doc(RSA)))));
        }

        // two DIDs, two key types: the issuer's proof binds, the co-signature only has to be valid
        JSONCredential cross = signed(ISSUER, p256());
        addJws2020(cross, "RS256");
        cross.verify(opts());
        cross.verify(opts().withProofVerificationMethod(ISSUER + "#key-1"));
        refused("no verified proof is by the issuer",
                () -> cross.verify(opts().withProofVerificationMethod(RSA + "#key-1")));
        assertThrows(Exception.class, () -> cross.verify(opts().withProofVerificationMethod("did:x#key-1")));

        JSONCredential mixed = signed(MIXED, p256());
        mixed.addProofByProvider(secp(), opts().withVerificationMethodKey("key-1"));
        mixed.verify(opts());

        JSONCredential oneBad = signed(ISSUER, p256());
        oneBad.addCustomProof(sign(external(), otherP256()));
        assertThrows(Exception.class, () -> oneBad.verify(opts()));
        refused("no proof", () -> external().verify(opts()));
    }

    // README "do not copy": the signer must be the issuer
    @Test
    void signerMustBeIssuer() throws Exception {
        JSONCredential forged = JSONCredential.newJSONCredential(contents(SECP));
        forged.addProofByProvider(p256(), opts().withVerificationMethodKey(ISSUER + "#key-1"));
        refused("no verified proof is by the issuer", () -> forged.verify(opts()));
        refused("no verified proof is by the issuer",
                () -> JSONCredential.parseJSONCredential(forged.getContents(), opts().withVerifyProof()));
        JSONCredential objectIssuer = reparse(Map.of("@context", List.of(V2), "type",
                List.of("VerifiableCredential"), "issuer", Map.of("id", ISSUER),
                "credentialSubject", Map.of("id", "did:s")));
        objectIssuer.addProofByProvider(p256(), opts());
        objectIssuer.verify(opts());
    }

    // VC-125, VC-126, VC-135, VC-145 (legacy hex fixture from Go)
    @Test
    void legacyHex() throws Exception {
        String fixture = resource("legacy-hex-vc.json");
        com.pila.credential.common.verificationmethod.VerificationMethodEntry vm =
                new com.pila.credential.common.verificationmethod.VerificationMethodEntry();
        vm.setId("did:example:legacy-issuer#key-1");
        vm.setType("EcdsaSecp256k1VerificationKey2019");
        vm.setPublicKeyHex("04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed372846"
                + "36c7cf6bfbaaa0d131f950cecc43110ac5510cad");
        CredentialOptions o = new CredentialOptions()
                .withResolver(ParityFixtures.resolver(doc("did:example:legacy-issuer", vm)));
        // hash from Go v1.14.1: a hex proofValue takes the legacy canonicalizer (VC-145)
        assertEquals("c57ed6b356a5f06efcea986f1c5f20d026c903aafe006751d83bf9043410831b",
                JSONCredential.parseJSONCredential(bytes(fixture), o.withVerifyProof()).hash());

        refused("must have proof", () -> external().serialize());
        refused("must have proof", () -> external().hash());

        // jws removed, an attacker's hex proofValue put in its place
        Map<String, Object> downgraded = json(signed(SECP, secp()));
        @SuppressWarnings("unchecked")
        Map<String, Object> p = (Map<String, Object>) downgraded.get("proof");
        p.remove("jws");
        p.put("type", "DataIntegrityProof");
        p.put("cryptosuite", "ecdsa-rdfc-2019");
        p.put("proofValue", hex(secp().sign(new byte[32])));
        assertThrows(Exception.class, () -> reparse(downgraded).verify(opts()));
    }

    static String resource(String name) throws Exception {
        try (var in = VcProofCasesTest.class.getResourceAsStream("/go-vcvp/" + name)) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // VC-134, VC-136, VC-137, VC-138, VC-139, VC-140
    @Test
    @SuppressWarnings("unchecked")
    void secp256k1ProofTampering() throws Exception {
        JSONCredential c = signed(SECP, secp());
        record Case(String message, java.util.function.Consumer<Map<String, Object>> edit) {
        }
        String jws = (String) proof(c).get("jws");
        String[] parts = jws.split("\\.\\.");
        byte[] sig = java.util.Base64.getUrlDecoder().decode(parts[1]);
        List<Case> cases = new ArrayList<>(List.of(
                new Case("is not a DID URL", p -> p.put("verificationMethod", "04abcdef")),
                new Case("", p -> p.put("created", "2020-01-01T00:00:00Z")),
                new Case("does not hold a secp256k1 key", p -> p.put("verificationMethod", ISSUER + "#key-1")),
                new Case("", p -> p.put("proofValue", "zabc")),
                new Case("", p -> p.put("jws",
                        b64("{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"],\"kid\":\"x\"}") + ".." + parts[1]))));
        for (byte extra : new byte[] {0, 0x1b, (byte) 0xff}) {
            byte[] longer = Arrays.copyOf(sig, 65);
            longer[64] = extra;
            cases.add(new Case("want 64", p -> p.put("jws", parts[0] + ".." + b64(longer))));
        }
        for (Case bad : cases) {
            Map<String, Object> m = json(c);
            bad.edit().accept((Map<String, Object>) m.get("proof"));
            refused(bad.message(), () -> reparse(m).verify(opts()));
        }
    }

    // ---- hashing ----

    // VC-141, VC-142, VC-143, VC-144, VC-145, VC-146 (hashes from Go v1.14.1)
    @Test
    @SuppressWarnings("unchecked")
    void jsonHash() throws Exception {
        String rdfc = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"id\":\"urn:uuid:3978344f-8596-4c3a-"
                + "a978-8fcaba3903c5\",\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:example:issuer\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"credentialSubject\":{\"id\":\"did:example:subject\"},"
                + "\"proof\":{\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"ecdsa-rdfc-2019\",\"created\":"
                + "\"2026-01-01T00:00:00Z\",\"verificationMethod\":\"did:example:issuer#key-1\",\"proofPurpose\":"
                + "\"assertionMethod\",\"proofValue\":\"z5xcgdyb8ZFV7tN9A8MdkkAjbcZQkDWqgxuxzuq5WtxrGNaTsGdTKw27Uod1Zf"
                + "aj3SijwkD4HhU1rGWbyGBomZXuR\"}}";
        JSONCredential c = JSONCredential.parseJSONCredential(bytes(rdfc));
        assertEquals("b9cc154f79789ba3ba4c06d98e9c8b28230cebfc4b082c4309b17d90a8afe5d6", c.hash());
        assertEquals(c.hash(), reparse((Map<String, Object>) c.serialize()).hash());
        Map<String, Object> reordered = new java.util.TreeMap<>(java.util.Comparator.reverseOrder());
        reordered.putAll(map(rdfc));
        assertEquals(c.hash(), reparse(reordered).hash());
        Map<String, Object> changed = map(rdfc);
        ((Map<String, Object>) changed.get("proof")).put("proofValue", "z1111");
        assertNotEquals(c.hash(), reparse(changed).hash());

        // a jws proof takes the legacy canonicalizer: numbers become strings
        String legacy = "{\"@context\":[\"https://www.w3.org/2018/credentials/v1\",{\"@vocab\":"
                + "\"https://example.org/v#\"}],\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:example:issuer\","
                + "\"credentialSubject\":{\"id\":\"did:example:subject\",\"big\":12345678901,\"huge\":1e21,\"f\":1.5,"
                + "\"b\":true},\"proof\":{\"type\":\"EcdsaSecp256k1Signature2019\",\"created\":\"2026-01-01T00:00:00Z\","
                + "\"verificationMethod\":\"did:example:issuer#key-1\",\"proofPurpose\":\"assertionMethod\","
                + "\"jws\":\"eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..AAAA\"}}";
        assertEquals("fade3aa2595835410e83a07ae4f8ed8d5de1b76acac0a3250598b6ff84c1b562",
                JSONCredential.parseJSONCredential(bytes(legacy)).hash());
    }

    // VC-147, VC-148
    @Test
    void tokenHash() throws Exception {
        for (SignableCredential c : List.of(JWTCredential.newJWTCredential(v1(ISSUER), opts()),
                JOSECredential.create(contents(ISSUER),
                        opts().withSDSelectivePaths(List.of("credentialSubject.name"))))) {
            refused("must be signed", c::hash);
            c.addProofByProvider(p256(), opts());
            String token = (String) c.serialize();
            assertEquals(hex(sha256(token.getBytes(StandardCharsets.UTF_8))), c.hash());
            assertEquals(c.hash(), CredentialParser.parseCredential(bytes(token)).hash());
        }
    }

    // ---- VC 1.1 JWT ----

    // VC-149, VC-150 (v1.13.1 fixture and Go v1.14.1 escaping)
    @Test
    void jwtBytes() throws Exception {
        CredentialContents fixture = new CredentialContents();
        fixture.setContext(List.of(V1));
        fixture.setId("urn:uuid:fixture-100");
        fixture.setIssuer("did:example:issuer-100");
        fixture.setTypes(List.of("VerifiableCredential"));
        fixture.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        fixture.setSubject(List.of(new Subject("did:example:subject",
                new HashMap<>(Map.of("name", "Alice", "bloodType", "O-")))));
        CredentialOptions o = new CredentialOptions()
                .withResolver(ParityFixtures.resolver(ParityFixtures.p256Doc("did:example:issuer-100")));
        JWTCredential c = JWTCredential.newJWTCredential(fixture, o);
        assertEquals(resource("v1131-plain-signing-input.txt"), c.serialize());
        assertEquals("{\"alg\":\"ES256\",\"kid\":\"did:example:issuer-100#key-1\",\"typ\":\"JWT\"}",
                segment((String) c.serialize(), 0));

        CredentialContents odd = new CredentialContents();
        odd.setContext(List.of(V1));
        odd.setId("urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5");
        odd.setIssuer(ISSUER);
        odd.setTypes(List.of("VerifiableCredential"));
        odd.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("html", "<a href=\"x\">&</a>");
        fields.put("ctl", "a\b\f\n\r\t\u0001\u2028\u2029\u00e9\ud83d\ude00");
        fields.put("\u00ef", 1);
        fields.put("\uffff", 2);
        fields.put("\ud800\udc00", 3);
        fields.put("nums", Arrays.asList(1.5, 2.0, 1e21, 1e-7, 123456789.125, 100, -0.000001, true, null));
        odd.setSubject(List.of(new Subject("did:example:subject", fields)));
        String expected = "{\"iat\":1767225600,\"iss\":\"did:example:issuer\",\"jti\":\"urn:uuid:3978344f-8596-4c3a-"
                + "a978-8fcaba3903c5\",\"nbf\":1767225600,\"sub\":\"did:example:subject\",\"vc\":{\"@context\":"
                + "[\"https://www.w3.org/2018/credentials/v1\"],\"credentialSubject\":{\"ctl\":\"a\\b\\f\\n\\r\\t"
                + "\\u0001\u007f\\u2028\\u2029\u00e9\ud83d\ude00\",\"html\":\"\\u003ca href=\\\"x\\\"\\u003e\\u0026"
                + "\\u003c/a\\u003e\",\"id\":\"did:example:subject\",\"nums\":[1.5,2,1e+21,1e-7,123456789.125,100,"
                + "-0.000001,true,null],\"\u00ef\":1,\"\uffff\":2,\"\ud800\udc00\":3},\"id\":\"urn:uuid:3978344f-8596-"
                + "4c3a-a978-8fcaba3903c5\",\"issuer\":\"did:example:issuer\",\"type\":\"VerifiableCredential\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\"}}";
        fields.put("ctl", "a\b\f\n\r\t\u0001\u007f\u2028\u2029\u00e9\ud83d\ude00");
        odd.setSubject(List.of(new Subject("did:example:subject", fields)));
        assertEquals(expected, segment((String) JWTCredential.newJWTCredential(odd, opts()).serialize(), 1));
    }

    // VC-151, VC-152, VC-153, VC-154, VC-155, VC-156, VC-157, VC-158, VC-159, VC-160, VC-161, VC-162
    @Test
    void jwtSigningAndVerify() throws Exception {
        for (Object[] k : new Object[][] {{ISSUER, p256(), "ES256"}, {SECP, secp(), "ES256K"}}) {
            JWTCredential c = JWTCredential.newJWTCredential(v1((String) k[0]), opts());
            assertTrue(segment((String) c.serialize(), 0).contains("\"alg\":\"" + k[2] + "\""));
            assertEquals(2, ((String) c.serialize()).split("\\.").length);
            refused("not signed", () -> c.verify(opts()));
            c.addProofByProvider((SignerProvider) k[1], opts());
            JWTCredential.parseJWTCredential((String) c.serialize()).verify(opts());
        }
        refused("not supported for JWT", () -> JWTCredential.newJWTCredential(v1(RSA), opts()));

        JWTCredential latest = JWTCredential.newJWTCredential(v1(MIXED), opts());
        assertTrue(segment((String) latest.serialize(), 0).contains("#key-2"));
        refused("does not verify against verification method", () -> latest.addProofByProvider(secp(), opts()));
        refused("withVerificationMethodKey", () -> latest.addProof(ParityFixtures.SECP_PRIV, opts()));
        refused("does not verify", () -> latest.addCustomProof(
                raw(secp().sign(sha256(latest.getSigningInput()))), opts()));
        assertEquals(2, ((String) latest.serialize()).split("\\.").length);
        JWTCredential hinted = JWTCredential.newJWTCredential(v1(MIXED), opts().withVerificationMethodKey("key-1"));
        hinted.addProofByProvider(secp(), opts());

        // 65 bytes are trimmed; deterministic ES256K gives identical tokens either way
        JWTCredential external = JWTCredential.newJWTCredential(v1(SECP), opts());
        byte[] sig = secp().sign(sha256(external.getSigningInput()));
        external.addCustomProof(raw(Arrays.copyOf(sig, 65)), opts());
        JWTCredential provided = JWTCredential.newJWTCredential(v1(SECP), opts());
        CredentialContents same = v1(SECP);
        same.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        JWTCredential a = JWTCredential.newJWTCredential(same, opts());
        JWTCredential b = JWTCredential.newJWTCredential(same, opts());
        a.addProofByProvider(secp(), opts());
        b.addCustomProof(raw(secp().sign(sha256(b.getSigningInput()))), opts());
        assertEquals(a.serialize(), b.serialize());
        // r||s that Go v1.14.1 produces for this key over SHA-256("parity")
        assertEquals("d4a45ce9b8f870c4a32900a3596a06ed98051c13116e1184484b002d30e5adb1"
                + "6998b7076ca5f6101f719c399c0b396e4b9c0c08e7c20c087ed6f88dd2f45619",
                hex(java.util.Arrays.copyOf(secp().sign(sha256("parity".getBytes(StandardCharsets.UTF_8))), 64)));
        assertThrows(IllegalArgumentException.class, () -> provided.addCustomProof(null, opts()));
        refused("cannot be empty", () -> provided.addCustomProof(raw(new byte[0]), opts()));

        // a parsed token has no resolved key: only the shape is checked, Verify catches the wrong key
        JWTCredential parsed = JWTCredential.parseJWTCredential((String) a.serialize());
        parsed.addProofByProvider(p256(), opts().withReplaceProof());
        assertThrows(Exception.class, () -> parsed.verify(opts()));

        refused("does not match verification method", () -> a.verify(new CredentialOptions()
                .withResolver(ParityFixtures.resolver(ParityFixtures.p256Doc(SECP)))));
    }

    // VC-163, VC-164, VC-167, VC-168, VC-169, VC-170, VC-171, VC-165, VC-166
    @Test
    void jwtParsingAndSdRefusal() throws Exception {
        String header = "{\"alg\":\"ES256\",\"typ\":\"JWT\"}";
        refused("vc claim not found", () -> JWTCredential.parseJWTCredential(forge(header, "{}")));
        refused("not a valid JSON object", () -> JWTCredential.parseJWTCredential(forge(header, "{\"vc\":\"x\"}")));
        JWTCredential.parseJWTCredential(forge(header, "{\"vc\":{}}"));

        String plain = forge(header, "{\"vc\":{}}");
        String old = resource("v1131-sdjwt.txt");
        for (String sd : new String[] {plain + "~", plain + "~~", plain + "~WyJhIiwiYiIsMV0~", old,
                forge(header, "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"x\"]}}}"),
                forge(header, "{\"vc\":{\"a\":[{\"...\":\"x\"}]}}"),
                forge(header, "{\"_sd_alg\":\"sha-256\",\"vc\":{}}"),
                forge(header, "{\"vc\":{\"_sd_alg\":\"sha-256\"}}")}) {
            assertThrows(SDJWTRequiresJOSEException.class, () -> CredentialParser.parseCredential(bytes(sd)), sd);
        }
        com.pila.credential.vp.PresentationContents vpc = new com.pila.credential.vp.PresentationContents();
        vpc.setContext(List.of(V2));
        vpc.setTypes(List.of("VerifiablePresentation"));
        vpc.setHolder(ISSUER);
        Map<String, Object> presentation = new HashMap<>(Map.of("@context", List.of(V2),
                "type", "VerifiablePresentation", "verifiableCredential", List.of(old)));
        refused("SD-JWT", () -> com.pila.credential.vp.JSONPresentation.parse(bytes(presentation),
                new com.pila.credential.vp.PresentationOptions().withVCValidation().withResolver(DIDS)));

        JWTCredential c = JWTCredential.parseJWTCredential(plain);
        assertTrue(c.decodedDisclosures().isEmpty());
        assertThrows(SDJWTRequiresJOSEException.class, () -> c.present(List.of()));

        CredentialContents carrying = v1(ISSUER);
        carrying.setSubject(List.of(new Subject("did:s", new HashMap<>(Map.of("_sd", List.of("x"))))));
        assertThrows(SDJWTRequiresJOSEException.class, () -> JWTCredential.newJWTCredential(carrying, opts()));
        carrying.setSubject(List.of(new Subject("did:s",
                new HashMap<>(Map.of("e", List.of(Map.of("...", "x")))))));
        assertThrows(SDJWTRequiresJOSEException.class, () -> JWTCredential.newJWTCredential(carrying, opts()));
    }

    // ---- vc+jwt ----

    // VC-172, VC-173, VC-174, VC-175, VC-176, VC-177, VC-182
    @Test
    void joseBuild() throws Exception {
        for (Object[] k : new Object[][] {{ISSUER, p256(), "ES256"}, {SECP, secp(), "ES256K"}}) {
            long before = Instant.now().getEpochSecond();
            JOSECredential c = JOSECredential.create(contents((String) k[0]), opts());
            c.addProofByProvider((SignerProvider) k[1], opts());
            String token = (String) c.serialize();
            assertFalse(token.contains("~"));
            assertEquals("{\"alg\":\"" + k[2] + "\",\"kid\":\"" + k[0] + "#key-1\",\"typ\":\"vc+jwt\"}",
                    segment(token, 0));
            Map<String, Object> payload = map(segment(token, 1));
            assertFalse(payload.containsKey("vc") || payload.containsKey("vp") || payload.containsKey("exp")
                    || payload.containsKey("nbf") || payload.containsKey("iss"));
            assertTrue(((Number) payload.get("iat")).longValue() >= before);
            c.verify(opts());
            JOSECredential.parse(token).verify(opts());
        }
        CredentialContents noContext = contents(ISSUER);
        noContext.setContext(new ArrayList<>());
        assertEquals(List.of(V2), JOSECredential.create(noContext, opts()).getPayloadData().get("@context"));
        refused("first in @context", () -> JOSECredential.create(v1(ISSUER), opts()));
        for (List<String> types : List.of(List.of("Custom"), List.of("VerifiablePresentation"))) {
            CredentialContents c = contents(ISSUER);
            c.setTypes(types);
            refused("must include VerifiableCredential", () -> JOSECredential.create(c, opts()));
        }
        CredentialContents untyped = contents(ISSUER);
        untyped.setTypes(new ArrayList<>());
        refused("credential is missing type", () -> JOSECredential.create(untyped, opts()));
        // contents have no top-level vc/vp members, so nothing of that name can reach the payload
        assertFalse(JOSECredential.create(contents(ISSUER), opts()).getPayloadData().containsKey("vc"));
    }

    private static final String VC_BODY = "\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
            + "\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:example:issuer\","
            + "\"credentialSubject\":{\"id\":\"did:s\"}";

    private static String jose(String typ, String payload) throws Exception {
        return forge("{\"alg\":\"ES256\",\"kid\":\"" + ISSUER + "#key-1\",\"typ\":\"" + typ + "\"}", payload);
    }

    // VC-178, VC-179, VC-180, VC-181, VC-183, VC-184, VC-185, VC-186, VC-187, VC-188
    @Test
    void joseParseAndExternalSignature() throws Exception {
        for (String claim : new String[] {"vc", "vp"}) {
            refused("MUST NOT be present",
                    () -> JOSECredential.parse(jose("vc+jwt", "{" + VC_BODY + ",\"" + claim + "\":{}}")));
        }
        for (String typ : new String[] {"JWT", "other"}) {
            refused("invalid typ header", () -> JOSECredential.parse(jose(typ, "{" + VC_BODY + "}")));
        }
        refused("first in @context", () -> JOSECredential.parse(jose("vc+jwt", "{" + VC_BODY.replace("ns/credentials/v2",
                "2018/credentials/v1") + "}")));
        refused("missing @context", () -> JOSECredential.parse(jose("vc+jwt",
                "{" + VC_BODY.substring(VC_BODY.indexOf("\"type\"")) + "}")));
        refused("must include VerifiableCredential", () -> JOSECredential.parse(jose("vc+jwt",
                "{" + VC_BODY.replace("VerifiableCredential", "VerifiablePresentation") + "}")));
        refused("missing issuer", () -> JOSECredential.parse(jose("vc+jwt",
                "{" + VC_BODY.replace("\"issuer\":\"did:example:issuer\",", "") + "}")));
        JOSECredential.parse(jose("vc+jwt", "{" + VC_BODY.replace("[\"https://www.w3.org/ns/credentials/v2\"]",
                "\"https://www.w3.org/ns/credentials/v2\"") + "}")).verify(opts());

        for (Object[] k : new Object[][] {{ISSUER, p256(), 64}, {SECP, secp(), 65}}) {
            JOSECredential c = JOSECredential.create(contents((String) k[0]), opts());
            byte[] sig = ((SignerProvider) k[1]).sign(sha256(c.getSigningInput()));
            c.addCustomProof(raw(Arrays.copyOf(sig, (int) k[2])), opts().withVerifyProof());
            c.verify(opts());
        }
        JOSECredential c = JOSECredential.create(contents(ISSUER), opts());
        refused("does not verify", () -> c.addCustomProof(raw(new byte[64]), opts().withVerifyProof()));
        refused("does not verify against verification method", () -> c.addProofByProvider(otherP256(), opts()));
        refused("64-byte r||s", () -> c.addCustomProof(raw(new byte[100]), opts()));
        refused("not signed", () -> c.verify(opts()));
        c.addProofByProvider(p256(), opts());
        Object token = c.serialize();
        refused("does not verify", () -> c.addProofByProvider(otherP256(), opts().withReplaceProof()));
        assertEquals(token, c.serialize());
    }

    // VC-189, VC-190, VC-191, VC-192, VC-193
    @Test
    void issuerForgery() throws Exception {
        // the issuer member names SECP (the victim); the token is signed by ISSUER's key (the attacker)
        String victim = VC_BODY.replace("\"issuer\":\"did:example:issuer\"", "\"issuer\":\"" + SECP + "\"");
        for (String typ : new String[] {"vc+jwt", "application/vc+jwt"}) {
            for (String types : new String[] {"[\"VerifiablePresentation\",\"VerifiableCredential\"]",
                    "[\"VerifiableCredential\",\"VerifiablePresentation\"]"}) {
                JOSECredential c = JOSECredential.parse(jose(typ, "{"
                        + victim.replace("[\"VerifiableCredential\"]", types) + ",\"iss\":\"" + ISSUER + "\"}"));
                assertThrows(Exception.class, () -> c.verify(opts()));
            }
        }
        refused("does not match", () -> JOSECredential
                .parse(jose("vc+jwt", "{" + victim + ",\"iss\":\"" + ISSUER + "\"}")).verify(opts()));
        refused("not found in DID", () -> JOSECredential.parse(jose("vc+jwt", "{" + victim + "}")).verify(opts()));
        JOSECredential.parse(jose("vc+jwt", "{" + VC_BODY + ",\"iss\":\"" + ISSUER + "\"}")).verify(opts());

        for (String shape : new String[] {"[\"did:a\"]", "{\"name\":\"x\"}", "{\"id\":5}"}) {
            String body = VC_BODY.replace("\"did:example:issuer\"", shape);
            refused("string or an object with a string id", () -> JOSECredential
                    .parse(jose("vc+jwt", "{" + body + ",\"iss\":\"" + ISSUER + "\"}")).verify(opts()));
            refused("string or an object with a string id", () -> JWTCredential
                    .parseJWTCredential(jose("JWT", "{\"vc\":{" + body + "},\"iss\":\"" + ISSUER + "\"}"))
                    .verify(opts()));
        }
    }

    // ---- vc+sd-jwt ----

    private static CredentialContents sdContents() {
        CredentialContents c = contents(ISSUER);
        c.setSubject(List.of(new Subject("did:s", new HashMap<>(Map.of("name", "Alice",
                "profile", new HashMap<>(Map.of("name", "A", "city", "B")),
                "emails", new ArrayList<>(List.of("a@x", "b@x")))))));
        return c;
    }

    private static JOSECredential sd(CredentialOptions o) throws Exception {
        JOSECredential c = JOSECredential.create(sdContents(), o.withResolver(DIDS));
        c.addProofByProvider(p256(), opts());
        return c;
    }

    private static BuildDisclosuresInput.DecoyConfig decoy(String path, int count) {
        BuildDisclosuresInput.DecoyConfig d = new BuildDisclosuresInput.DecoyConfig();
        d.path = path;
        d.count = count;
        return d;
    }

    // VC-194, VC-195, VC-196, VC-197, VC-198, VC-199, VC-200, VC-201, VC-202, VC-203
    @Test
    @SuppressWarnings("unchecked")
    void sdIssuance() throws Exception {
        JOSECredential c = sd(new CredentialOptions()
                .withSDSelectivePaths(List.of("credentialSubject.profile.name", "credentialSubject.emails[1]")));
        String token = (String) c.serialize();
        assertTrue(segment(token, 0).contains("\"typ\":\"vc+sd-jwt\""));
        assertTrue(token.endsWith("~"));
        Map<String, Object> payload = map(segment(token, 1));
        assertEquals("sha-256", payload.get("_sd_alg"));
        Map<String, Object> subject = (Map<String, Object>) payload.get("credentialSubject");
        assertTrue(((Map<String, Object>) subject.get("profile")).containsKey("_sd"));
        assertEquals("B", ((Map<String, Object>) subject.get("profile")).get("city"));
        List<?> emails = (List<?>) subject.get("emails");
        assertEquals(2, emails.size());
        assertTrue(((Map<?, ?>) emails.get(1)).containsKey("..."));
        JOSECredential back = JOSECredential.parse(token, opts().withVerifyProof());
        assertEquals("A", back.extractField("credentialSubject.profile.name"));
        assertEquals(List.of("a@x", "b@x"), back.extractField("credentialSubject.emails"));

        for (String top : new String[] {"issuer", "validFrom", "type"}) {
            assertThrows(Exception.class, () -> sd(new CredentialOptions().withSDSelectivePaths(List.of(top))), top);
        }
        CredentialContents withStatus = sdContents();
        Status s = new Status();
        s.setType("t");
        withStatus.setCredentialStatus(List.of(s));
        withStatus.setValidUntil(Instant.now().plusSeconds(60));
        for (String top : new String[] {"credentialStatus", "validUntil", "credentialStatus.type"}) {
            assertThrows(Exception.class,
                    () -> JOSECredential.create(withStatus, opts().withSDSelectivePaths(List.of(top))), top);
        }

        JOSECredential decoys = sd(new CredentialOptions()
                .withSDDecoyDigests(List.of(decoy("credentialSubject.profile", 2))));
        String decoyToken = (String) decoys.serialize();
        assertTrue(decoyToken.endsWith("~") && segment(decoyToken, 0).contains("vc+sd-jwt"));
        JOSECredential decoyBack = JOSECredential.parse(decoyToken);
        assertEquals(decoyToken, decoyBack.serialize());
        assertEquals(decoys.hash(), decoyBack.hash());
        assertNull(decoyBack.extractField("credentialSubject.profile._sd"));

        JOSECredential arrayDecoy = sd(new CredentialOptions()
                .withSDDecoyDigests(List.of(decoy("credentialSubject.emails[0]", 1))));
        assertEquals(3, ((List<?>) ((Map<?, ?>) map(segment((String) arrayDecoy.serialize(), 1))
                .get("credentialSubject")).get("emails")).size());
        assertTrue(arrayDecoy.decodedDisclosures().isEmpty());
        refused("carries _sd at the root",
                () -> sd(new CredentialOptions().withSDDecoyDigests(List.of(decoy("", 1)))));

        String disclosure = b64("[\"salt\",\"nick\",\"al\"]");
        CredentialContents prebuilt = sdContents();
        prebuilt.setSubject(List.of(new Subject("did:s", new HashMap<>(Map.of("_sd",
                new ArrayList<>(List.of(SDJWT.hashDisclosure("sha-256", disclosure))))))));
        JOSECredential p = JOSECredential.create(prebuilt, opts().withSDDisclosures(List.of(disclosure)));
        assertEquals("sha-256", map(segment((String) p.serialize(), 1)).get("_sd_alg"));
        p.addProofByProvider(p256(), opts());
        assertEquals("al", JOSECredential.parse((String) p.serialize()).extractField("credentialSubject.nick"));
        for (List<String> bad : List.of(List.of(b64("[\"s\",\"x\",1]")), List.of(disclosure, disclosure))) {
            refused("invalid SD-JWT disclosures",
                    () -> JOSECredential.create(prebuilt, opts().withSDDisclosures(bad)));
        }
        refused("invalid SD-JWT disclosures",
                () -> JOSECredential.create(sdContents(), opts().withSDDisclosures(List.of(disclosure))));

        for (String alg : new String[] {"sha-384", "sha-512"}) {
            JOSECredential hashed = sd(new CredentialOptions().withSDHashAlgorithm(alg).withSDShuffle(true)
                    .withSDSelectivePaths(List.of("credentialSubject.name", "credentialSubject.profile")));
            assertEquals(alg, map(segment((String) hashed.serialize(), 1)).get("_sd_alg"));
            assertEquals("Alice", JOSECredential.parse((String) hashed.serialize())
                    .extractField("credentialSubject.name"));
        }
        refused("unsupported hash algorithm", () -> sd(new CredentialOptions().withSDHashAlgorithm("md5")
                .withSDSelectivePaths(List.of("credentialSubject.name"))));
        refused("not found", () -> sd(new CredentialOptions().withSDSelectivePaths(List.of("credentialSubject.no"))));
        refused("empty path", () -> sd(new CredentialOptions().withSDSelectivePaths(List.of(" "))));
    }

    private static String sdToken(String typ, String subject, String extra, String... disclosures) throws Exception {
        String body = VC_BODY.replace("{\"id\":\"did:s\"}", subject) + extra;
        String token = jose(typ, "{" + body + "}");
        return disclosures.length == 0 ? token : token + "~" + String.join("~", disclosures) + "~";
    }

    // VC-204, VC-205, VC-206, VC-207, VC-208, VC-209, VC-210, VC-211, VC-212, VC-213, VC-214, VC-215, VC-216,
    // VC-217, VC-218
    @Test
    void sdParsingSecurity() throws Exception {
        String d = b64("[\"salt\",\"name\",\"Alice\"]");
        String digest = SDJWT.hashDisclosure("sha-256", d);
        String subject = "{\"id\":\"did:s\",\"_sd\":[\"" + digest + "\"]}";
        String alg = ",\"_sd_alg\":\"sha-256\"";
        String full = sdToken("vc+sd-jwt", subject, alg, d);
        assertEquals("Alice", JOSECredential.parse(full, opts().withVerifyProof())
                .extractField("credentialSubject.name"));
        String bare = full.substring(0, full.indexOf('~'));
        for (String hidden : new String[] {bare + "~", bare}) {
            JOSECredential c = JOSECredential.parse(hidden);
            assertNull(c.extractField("credentialSubject.name"));
            assertNull(c.extractField("credentialSubject._sd"));
            assertNull(c.extractField("_sd_alg"));
        }
        for (String typ : new String[] {"vc+sd-jwt", "application/vc+sd-jwt"}) {
            String noAlg = sdToken(typ, subject, "", d);
            JOSECredential c = JOSECredential.parse(noAlg, opts().withVerifyProof());
            assertEquals(noAlg, c.serialize());
            assertEquals("Alice", c.extractField("credentialSubject.name"));
            assertEquals(c.hash(), JOSECredential.parse((String) c.serialize()).hash());
        }
        String fake = b64("[\"s\",\"x\",1]");
        refused("matches nothing in the payload", () -> JOSECredential.parse(bare + "~" + fake + "~"));
        refused("matches nothing in the payload", () -> JOSECredential.parse(full + fake + "~"));
        refused("sent more than once", () -> JOSECredential.parse(full + d + "~"));
        refused("key binding JWT", () -> JOSECredential.parse(full + jose("kb+jwt", "{}")));
        refused("unsupported", () -> JOSECredential.parse(
                sdToken("vc+sd-jwt", subject, ",\"_sd_alg\":\"md5\"", d)));
        refused("does not match the SD-JWT format", () -> JOSECredential.parse(
                sdToken("vc+jwt", "{\"id\":\"did:s\"}", "") + "~"));
        refused("does not match the SD-JWT format", () -> JOSECredential.parse(
                sdToken("vc+jwt", "{\"id\":\"did:s\"}", alg)));
        refused("not permitted in \"credentialSubject\"",
                () -> JOSECredential.parse(sdToken("vc+jwt", subject, "")));
        refused("_sd at the root", () -> JOSECredential.parse(
                sdToken("vc+sd-jwt", "{\"id\":\"did:s\"}", ",\"_sd\":[\"x\"]")));
        for (String extra : new String[] {",\"credentialStatus\":{\"_sd\":[\"" + digest + "\"]}",
                ",\"evidence\":{\"a\":{\"b\":{\"_sd\":[\"x\"]}}}", ",\"termsOfUse\":[{\"...\":\"x\"}]"}) {
            refused("not permitted in", () -> JOSECredential.parse(
                    sdToken("vc+sd-jwt", "{\"id\":\"did:s\"}", extra)));
            refused("not permitted in", () -> JOSECredential.parse(sdToken("vc+sd-jwt", subject, extra, d)));
        }
        for (String claim : new String[] {"@context", "type", "issuer", "validFrom", "validUntil", "issuanceDate",
                "expirationDate", "credentialStatus"}) {
            String hidden = b64("[\"s\",\"" + claim + "\",\"v\"]");
            String payload = "{\"credentialSubject\":{\"id\":\"did:s\"},\"_sd\":[\""
                    + SDJWT.hashDisclosure("sha-256", hidden) + "\"]}";
            assertThrows(Exception.class,
                    () -> JOSECredential.parse(jose("vc+sd-jwt", payload) + "~" + hidden + "~"), claim);
        }

        // nested: an array behind a digest whose element is itself behind a digest
        String inner = b64("[\"s1\",\"secret\"]");
        String outer = b64("[\"s2\",\"skills\",[\"open\",{\"...\":\"" + SDJWT.hashDisclosure("sha-256", inner) + "\"}]]");
        JOSECredential nested = JOSECredential.parse(sdToken("vc+sd-jwt",
                "{\"id\":\"did:s\",\"_sd\":[\"" + SDJWT.hashDisclosure("sha-256", outer) + "\"]}", alg, outer));
        List<?> skills = (List<?>) nested.extractField("credentialSubject.skills");
        assertEquals("open", skills.get(0));
        assertTrue(((Map<?, ?>) skills.get(1)).containsKey("..."));
    }

    // VC-219, VC-220, VC-221, VC-222, VC-223, VC-224
    @Test
    void holderPresentation() throws Exception {
        JOSECredential c = sd(new CredentialOptions()
                .withSDSelectivePaths(List.of("credentialSubject.name", "credentialSubject.emails[0]")));
        List<DecodedDisclosure> decoded = c.decodedDisclosures();
        assertEquals(2, decoded.size());
        assertEquals("name", decoded.get(0).fieldName);
        assertEquals("Alice", decoded.get(0).value);
        assertFalse(decoded.get(0).salt.isEmpty());
        assertEquals("", decoded.get(1).fieldName);
        assertTrue(decoded.get(1).isArrayElem);

        String issuerJwt = ((String) c.serialize()).split("~")[0];
        JOSECredential subset = c.present(List.of(decoded.get(0).disclosure));
        assertTrue(((String) subset.serialize()).startsWith(issuerJwt + "~"));
        assertEquals("Alice", subset.extractField("credentialSubject.name"));
        subset.verify(opts());
        JOSECredential none = c.present(List.of());
        assertEquals(issuerJwt + "~", none.serialize());
        none.present(List.of()).present(List.of()).verify(opts());
        sd(new CredentialOptions().withSDDecoyDigests(List.of(decoy("credentialSubject", 1))))
                .present(List.of());
        refused("no disclosures", () -> sd(new CredentialOptions()).present(List.of()));
        refused("unsigned", () -> JOSECredential.create(sdContents(),
                opts().withSDSelectivePaths(List.of("credentialSubject.name"))).present(List.of()));
    }

    // ---- ecdsa-sd-2023 ----

    private static ECDSASDCredential base(String issuer, SignerProvider signer) throws Exception {
        CredentialContents c = contents(issuer);
        c.setContext(List.of(V2, Map.of("@vocab", "https://example.org/v#")));
        c.setSubject(List.of(new Subject("did:s", new HashMap<>(Map.of("name", "Alice", "dob", "1990",
                "email", "a@x")))));
        ECDSASDCredential sd = ECDSASDCredential.newCredential(c);
        sd.addProofByProvider(signer, List.of("issuer", "validFrom", "credentialSubject.id"), opts());
        return sd;
    }

    // DI-122, DI-123, DI-129, DI-133, DI-136
    // VC-225, VC-226, VC-227, VC-229, VC-230, VC-231, VC-234, VC-235, VC-238
    @Test
    void ecdsaSd() throws Exception {
        for (String issuer : new String[] {ISSUER, MULTI}) {
            ECDSASDCredential sd = base(issuer, p256());
            sd.verify(opts());
            byte[] before = sd.getContents();
            JSONCredential derived = sd.derive(List.of("credentialSubject.name", "/credentialSubject/email"));
            assertArrayEquals(before, sd.getContents());
            assertEquals(JSONCredential.class, derived.getClass());
            assertEquals("Alice", derived.extractField("credentialSubject.name"));
            assertEquals("a@x", derived.extractField("credentialSubject.email"));
            assertNull(derived.extractField("credentialSubject.dob"));
            derived.verify(opts());

            JSONCredential mandatoryOnly = sd.derive(null);
            assertNull(mandatoryOnly.extractField("credentialSubject.name"));
            mandatoryOnly.verify(opts());

            Map<String, Object> tampered = json(derived);
            @SuppressWarnings("unchecked")
            Map<String, Object> subject = (Map<String, Object>) tampered.get("credentialSubject");
            subject.put("name", "Mallory");
            assertThrows(Exception.class, () -> reparse(tampered).verify(opts()));
            assertThrows(Exception.class, () -> derived.verify(new CredentialOptions().withResolver(
                    ParityFixtures.resolver(ParityFixtures.secpDoc(issuer)))));
        }
        refused("unsupported key kind", () -> base(SECP, secp()));
    }

    // DI-133
    // VC-228: secp256k1 base proofs made elsewhere are still derived and verified
    @Test
    void ecdsaSdSecpBaseProof() throws Exception {
        JSONMap doc = new JSONMap(Map.of("@context", List.of(V2, Map.of("@vocab", "https://example.org/v#")),
                "type", List.of("VerifiableCredential"), "issuer", SECP,
                "credentialSubject", Map.of("id", "did:s", "name", "Alice")));
        doc.addECDSASDBaseProof(secp(), SECP + "#key-1", "assertionMethod", List.of("/issuer"));
        JSONCredential derived = ECDSASDCredential.parse(doc.toJSON()).derive(List.of("credentialSubject.name"));
        derived.verify(opts());
        Map<String, Object> tampered = json(derived);
        @SuppressWarnings("unchecked")
        Map<String, Object> subject = (Map<String, Object>) tampered.get("credentialSubject");
        subject.put("name", "Mallory");
        assertThrows(Exception.class, () -> reparse(tampered).verify(opts()));
    }

    // VC-232, VC-233
    @Test
    void pathConversion() {
        List<String> in = new ArrayList<>(List.of("a.b", "a~b.c/d", "/already/~x", "tên mới.x", "", ".a", "a.", "a..b"));
        List<String> copy = new ArrayList<>(in);
        assertEquals(List.of("/a/b", "/a~0b/c~1d", "/already/~x", "/tên mới/x", "//a", "/a/", "/a//b"),
                ECDSASDCredential.dotPathsToPointers(in));
        assertEquals(copy, in);
        assertEquals(List.of("/  "), ECDSASDCredential.dotPathsToPointers(List.of("  ")));
    }

    // DI-128
    // VC-237
    @Test
    void derivedCredentialInPresentation() throws Exception {
        com.pila.credential.vp.PresentationContents vpc = new com.pila.credential.vp.PresentationContents();
        vpc.setContext(List.of(V2));
        vpc.setTypes(List.of("VerifiablePresentation"));
        vpc.setHolder(MULTI);
        vpc.setVerifiableCredentials(List.of(base(ISSUER, p256()).derive(List.of("credentialSubject.name"))));
        com.pila.credential.vp.PresentationOptions o =
                new com.pila.credential.vp.PresentationOptions().withResolver(DIDS);
        com.pila.credential.vp.JSONPresentation vp = com.pila.credential.vp.JSONPresentation.create(vpc);
        vp.addProofByProvider(p256(), o);
        vp.verify(o.withVCValidation());
    }
}
