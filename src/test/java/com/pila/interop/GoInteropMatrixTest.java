package com.pila.interop;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.Multibase;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.did.VerificationPurpose;
import com.pila.credential.didv2.Documents;
import com.pila.credential.didv2.did.DIDDocumentOps;
import com.pila.credential.digitalcredential.IssueRequest;
import com.pila.credential.digitalcredential.SdJwtVc;
import com.pila.credential.digitalcredential.VerificationResult;
import com.pila.credential.digitalcredential.VerifyOptions;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.digitalcredential.statuslist.StatusList;
import com.pila.credential.digitalcredential.statuslist.StatusListChecker;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.jose.JwsSigner;
import com.pila.credential.vc.Credential;
import com.pila.credential.vc.CredentialContents;
import com.pila.credential.vc.CredentialOptions;
import com.pila.credential.vc.CredentialParser;
import com.pila.credential.vc.ECDSASDCredential;
import com.pila.credential.vc.JOSECredential;
import com.pila.credential.vc.JSONCredential;
import com.pila.credential.vc.JWTCredential;
import com.pila.credential.vc.Subject;
import com.pila.credential.vcanchor.Batch;
import com.pila.credential.vcanchor.BatchInput;
import com.pila.credential.vcanchor.Receipt;
import com.pila.credential.vcanchor.VcAnchor;
import com.pila.credential.vp.JOSEPresentation;
import com.pila.credential.vp.JSONPresentation;
import com.pila.credential.vp.JWTPresentation;
import com.pila.credential.vp.Presentation;
import com.pila.credential.vp.PresentationContents;
import com.pila.credential.vp.PresentationOptions;
import com.pila.credential.vp.PresentationParser;
import com.pila.didcomm.Decryptor;
import com.pila.didcomm.Encryptor;
import com.pila.didcomm.ecdh.Secp256k1;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/**
 * Cross-SDK interop with go-credential-sdk v1.14.1 (docs/parity/interop.md). The artifacts under
 * go-interop/v1141/go were produced by Go ({@code gen/main.go} beside them) and are verified here; the same
 * checks run over artifacts this class produces. {@code -Dinterop.out=<dir>} keeps the Java artifacts so
 * {@code gen verify} can check them with Go.
 */
public class GoInteropMatrixTest {

    private static final Path ROOT = Path.of("src/test/resources/go-interop/v1141");
    private static final Path INPUT = ROOT.resolve("input");

    // Fixed test keys, as in gen/main.go.
    private static final String ISS_P256 = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    private static final String HOL_P256 = "11".repeat(32);
    private static final String ISS_K1 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    private static final String HOL_K1 = "22".repeat(32);
    private static final String DC_SEND = "33".repeat(32);
    private static final String DC_RECV = "44".repeat(32);

    private static final String DID_ISS_P256 = "did:example:issuer-p256";
    private static final String DID_ISS_K1 = "did:example:issuer-k1";
    private static final String DID_HOL_P256 = "did:example:holder-p256";
    private static final String DID_HOL_K1 = "did:example:holder-k1";

    private static final String CHALLENGE = "challenge-123";
    private static final String DOMAIN = "https://verifier.example";
    private static final String STATUS_URI = "https://status.example/lists/1";
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";
    private static final String V1 = "https://www.w3.org/2018/credentials/v1";
    private static final Instant ISSUED = Instant.parse("2025-01-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2099-01-01T00:00:00Z");
    private static final Instant KB_TIME = Instant.parse("2026-01-01T00:00:00Z");

    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    private static final ObjectMapper PLAIN = new ObjectMapper();
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final StaticDocumentResolver RESOLVER = resolver();

    private static final List<String> VC_FILES = List.of("vc-rdfc.json", "vc-k1.json", "sd-derived.json",
            "vc11-es256.jwt", "vc11-es256k.jwt", "vcjwt-es256.jwt", "vcjwt-es256k.jwt", "vcsd.jwt",
            "vcsd-presented.jwt");
    private static final List<String> VP_FILES = List.of("vp-ld.json", "vp-ld-k1.json", "vp-es256.jwt",
            "vp-es256k.jwt", "vpjwt-es256.jwt", "vpjwt-es256k.jwt");

    @TempDir
    static Path tmp;

    @TestFactory
    List<DynamicTest> goProducedJavaVerifies() throws Exception {
        return checks(ROOT.resolve("go"), true);
    }

    @TestFactory
    List<DynamicTest> javaProducedJavaVerifies() throws Exception {
        Path out = outDir();
        produce(out);
        return checks(out, false);
    }

    /** Both SDKs must build the same content from the same input (signatures, salts and signing times aside). */
    @TestFactory
    List<DynamicTest> javaBuildsTheSameContentAsGo() throws Exception {
        Path out = outDir().resolve("shape");
        produce(out);
        Path go = ROOT.resolve("go");
        List<DynamicTest> tests = new ArrayList<>();
        for (String f : List.of("vc-rdfc.json", "vc-k1.json", "sd-base.json", "sd-derived.json",
                "vp-ld.json", "vp-ld-k1.json", "vc11-es256.jwt", "vc11-es256k.jwt",
                "vcjwt-es256.jwt", "vcjwt-es256k.jwt", "vp-es256.jwt", "vp-es256k.jwt", "vpjwt-es256.jwt",
                "vpjwt-es256k.jwt", "status-list.jwt", "diddoc.json")) {
            tests.add(accept(f, () -> assertEquals(shape(go.resolve(f)), shape(out.resolve(f)))));
        }
        return tests;
    }

    private static Path outDir() {
        String out = System.getProperty("interop.out");
        return out == null ? tmp : Path.of(out);
    }

    // ---- keys and shared builders ----

    private static StaticDocumentResolver resolver() {
        try {
            return new StaticDocumentResolver(PLAIN.readValue(INPUT.resolve("dids.json").toFile(), DIDDocument[].class));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static PrivateKey privateKey(String curve, String hex) throws Exception {
        return KeyFactory.getInstance("EC", BC).generatePrivate(new org.bouncycastle.jce.spec.ECPrivateKeySpec(
                new BigInteger(hex, 16), ECNamedCurveTable.getParameterSpec(curve)));
    }

    private static PublicKey publicKey(String curve, String hex) throws Exception {
        var spec = ECNamedCurveTable.getParameterSpec(curve);
        return KeyFactory.getInstance("EC", BC).generatePublic(new org.bouncycastle.jce.spec.ECPublicKeySpec(
                spec.getG().multiply(new BigInteger(hex, 16)).normalize(), spec));
    }

    private static String k1PubHex(String hex) {
        return HexFormat.of().formatHex(ECNamedCurveTable.getParameterSpec("secp256k1").getG()
                .multiply(new BigInteger(hex, 16)).normalize().getEncoded(false));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> claims() throws Exception {
        return PLAIN.readValue(INPUT.resolve("claims.json").toFile(), LinkedHashMap.class);
    }

    private static CredentialContents contents(String base, String id, String issuer, String holder) throws Exception {
        CredentialContents c = new CredentialContents();
        c.setContext(List.of(base, Map.of("@vocab", "https://example.org/vocab#",
                "raw", Map.of("@id", "https://example.org/vocab#raw", "@type", "@json"),
                "rawEdge", Map.of("@id", "https://example.org/vocab#rawEdge", "@type", "@json"))));
        c.setId(id);
        c.setTypes(List.of("VerifiableCredential", "UniversityDegreeCredential"));
        c.setIssuer(issuer);
        c.setValidFrom(ISSUED);
        c.setValidUntil(UNTIL);
        c.setSubject(List.of(new Subject(holder, claims())));
        return c;
    }

    private static CredentialOptions vcOpts() {
        return new CredentialOptions().withResolver(RESOLVER);
    }

    private static PresentationOptions vpOpts() {
        return new PresentationOptions().withResolver(RESOLVER);
    }

    private static String serialized(Object o) throws Exception {
        return o instanceof String s ? s : PLAIN.writeValueAsString(o);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /** The disclosures whose decoded JSON holds one of the markers. */
    private static List<String> keepDisclosures(String token, String... markers) {
        List<String> out = new ArrayList<>();
        String[] parts = token.split("~");
        for (int i = 1; i < parts.length; i++) {
            String raw = new String(Base64.getUrlDecoder().decode(parts[i]), StandardCharsets.UTF_8);
            for (String m : markers) {
                if (raw.contains(m)) {
                    out.add(parts[i]);
                    break;
                }
            }
        }
        return out;
    }

    private static String presentSD(String token) throws Exception {
        JOSECredential c = JOSECredential.parse(token, vcOpts());
        return serialized(c.present(keepDisclosures(token, "\"name\"", "\"city\"", "\"gpa\"", "\"raw\"")).serialize());
    }

    private static String deriveSD(String base, String... extra) throws Exception {
        List<String> paths = new ArrayList<>(List.of("/credentialSubject/name", "/credentialSubject/gpa",
                "/credentialSubject/address/city", "/credentialSubject/transcript/0", "/credentialSubject/raw",
                "/credentialSubject/symbols"));
        paths.addAll(List.of(extra));
        return serialized(ECDSASDCredential.parse(utf8(base), vcOpts()).derive(paths).serialize());
    }

    private static String dcPresent(String token) throws Exception {
        JwsSigner holder = JwsSigner.of(privateKey("prime256v1", HOL_P256));
        return SdJwtVc.parse(token).present(new SdJwtVc.PresentRequest(
                List.of(List.of("name"), List.of("address", "city"), List.of("transcript", 0), List.of("raw")),
                new SdJwtVc.KeyBinding(holder, DOMAIN, CHALLENGE, KB_TIME, null))).serialize();
    }

    // ---- produce ----

    private static void produce(Path out) throws Exception {
        Files.createDirectories(out);
        Map<String, String> hashes = new LinkedHashMap<>();
        SignerProvider issP256 = new P256SignerProvider(ISS_P256);
        SignerProvider issK1 = new DefaultSignerProvider(ISS_K1);

        Map<String, JSONCredential> jsonVCs = new LinkedHashMap<>();
        for (String[] k : new String[][] {{"vc-rdfc", DID_ISS_P256, DID_HOL_P256}, {"vc-k1", DID_ISS_K1, DID_HOL_K1}}) {
            JSONCredential c = JSONCredential.newJSONCredential(contents(V2, "urn:uuid:" + k[0], k[1], k[2]), vcOpts());
            c.addProofByProvider(k[1].equals(DID_ISS_K1) ? issK1 : issP256, vcOpts());
            write(out, k[0] + ".json", serialized(c.serialize()));
            hashes.put(k[0] + ".json", c.hash());
            jsonVCs.put(k[0], c);
        }
        // Issuer names one DID, the key is another's: Go accepts it (known bug), Java refuses.
        JSONCredential wrong = JSONCredential.newJSONCredential(
                contents(V2, "urn:uuid:vc-wrong-signer", DID_ISS_K1, DID_HOL_P256), vcOpts());
        Proof proof = new Proof();
        proof.setType("DataIntegrityProof");
        proof.setCryptosuite("ecdsa-rdfc-2019");
        proof.setProofPurpose("assertionMethod");
        proof.setVerificationMethod(DID_ISS_P256 + "#key-1");
        proof.setCreated("2025-01-01T00:00:00Z");
        proof.setProofValue(Multibase.encodeBase58Btc(
                issP256.sign(wrong.createProofSigning(wrong.getSigningInput(), proof))));
        wrong.addCustomProof(proof, vcOpts());
        write(out, "vc-wrong-signer.json", serialized(wrong.serialize()));

        ECDSASDCredential sd = ECDSASDCredential.newCredential(
                contents(V2, "urn:uuid:vc-sd", DID_ISS_P256, DID_HOL_P256), vcOpts());
        sd.addProofByProvider(issP256, List.of("/issuer", "/validFrom", "/validUntil"), vcOpts());
        String base = serialized(sd.serialize());
        write(out, "sd-base.json", base);
        write(out, "sd-derived.json", deriveSD(base));
        write(out, "sd-derived-edge.json", deriveSD(base, "/credentialSubject/rawEdge"));

        for (String alg : List.of("es256", "es256k")) {
            boolean k1 = alg.endsWith("k");
            String iss = k1 ? DID_ISS_K1 : DID_ISS_P256;
            String hol = k1 ? DID_HOL_K1 : DID_HOL_P256;
            SignerProvider issuer = k1 ? issK1 : issP256;
            SignerProvider holder = k1 ? new DefaultSignerProvider(HOL_K1) : new P256SignerProvider(HOL_P256);

            JWTCredential jc = JWTCredential.newJWTCredential(contents(V1, "urn:uuid:vc11-" + alg, iss, hol), vcOpts());
            jc.addProofByProvider(issuer, vcOpts());
            write(out, "vc11-" + alg + ".jwt", serialized(jc.serialize()));
            hashes.put("vc11-" + alg + ".jwt", jc.hash());

            JOSECredential jo = JOSECredential.create(contents(V2, "urn:uuid:vcjwt-" + alg, iss, hol), vcOpts());
            jo.addProofByProvider(issuer, vcOpts());
            write(out, "vcjwt-" + alg + ".jwt", serialized(jo.serialize()));
            hashes.put("vcjwt-" + alg + ".jwt", jo.hash());

            PresentationContents pc = presentation(V1, "urn:uuid:vp-" + alg, hol, jc);
            pc.setValidFrom(ISSUED);
            pc.setValidUntil(UNTIL);
            JWTPresentation jp = JWTPresentation.create(pc, vpOpts().withChallenge(CHALLENGE).withDomain(DOMAIN));
            jp.addProofByProvider(holder, vpOpts());
            write(out, "vp-" + alg + ".jwt", jp.serialize());

            JOSEPresentation op = JOSEPresentation.create(presentation(null, "urn:uuid:vpjwt-" + alg, hol, jo),
                    vpOpts().withChallenge(CHALLENGE).withDomain(DOMAIN));
            op.addProofByProvider(holder, vpOpts());
            write(out, "vpjwt-" + alg + ".jwt", op.serialize());
            hashes.put("vpjwt-" + alg + ".jwt", op.hash());
        }

        JOSECredential jsd = JOSECredential.create(contents(V2, "urn:uuid:vcsd", DID_ISS_P256, DID_HOL_P256),
                vcOpts().withSDSelectivePaths(List.of("credentialSubject.name", "credentialSubject.gpa",
                        "credentialSubject.address.city", "credentialSubject.transcript[0]", "credentialSubject.raw")));
        jsd.addProofByProvider(issP256, vcOpts());
        write(out, "vcsd.jwt", serialized(jsd.serialize()));
        write(out, "vcsd-presented.jwt", presentSD(serialized(jsd.serialize())));
        hashes.put("vcsd.jwt", jsd.hash());

        for (String[] k : new String[][] {{"vp-ld.json", DID_HOL_P256, "vc-rdfc"}, {"vp-ld-k1.json", DID_HOL_K1, "vc-k1"}}) {
            JSONPresentation p = JSONPresentation.create(
                    presentation(V2, "urn:uuid:" + k[0], k[1], jsonVCs.get(k[2])), vpOpts());
            SignerProvider holder = k[1].equals(DID_HOL_K1)
                    ? new DefaultSignerProvider(HOL_K1) : new P256SignerProvider(HOL_P256);
            p.addProofByProvider(holder, vpOpts().withChallenge(CHALLENGE).withDomain(DOMAIN));
            write(out, k[0], serialized(p.serialize()));
        }

        // SD-JWT VC + status list.
        StatusList list = StatusList.create(64, 2);
        list.set(7, 1);
        SigningKey key = new SigningKey(JwsSigner.of(privateKey("prime256v1", ISS_P256)),
                publicKey("prime256v1", ISS_P256), "key-1");
        write(out, "status-list.jwt", list.issueToken(
                new StatusList.TokenClaims(STATUS_URI, ISSUED, null, Duration.ofHours(1), null), key));
        for (Object[] d : new Object[][] {{"dc", 5L}, {"dc-revoked", 7L}}) {
            Map<String, Object> body = claims();
            body.put("sub", DID_HOL_P256);
            SdJwtVc cred = SdJwtVc.issue(new IssueRequest()
                    .issuer("https://issuer.example").vct("urn:vct:degree").issuedAt(ISSUED).expiry(UNTIL)
                    .holderKey(publicKey("prime256v1", HOL_P256))
                    .status(new StatusRef(STATUS_URI, (Long) d[1])).claims(body)
                    .disclose(List.of(List.of("name"), List.of("gpa"), List.of("address", "city"),
                            List.of("transcript", 0), List.of("raw")))
                    .minDigests(2), key);
            write(out, d[0] + "-issued.sdjwt", cred.serialize());
            write(out, d[0] + "-presented.sdjwt", dcPresent(cred.serialize()));
            hashes.put(d[0] + "-issued.sdjwt", cred.hash());
        }

        write(out, "didcomm.jwe", Encryptor.encrypt(Secp256k1.deriveSharedSecret(k1PubHex(DC_RECV), DC_SEND),
                (String) claims().get("name")));

        var p256 = (org.bouncycastle.jce.interfaces.ECPublicKey) publicKey("prime256v1", HOL_P256);
        byte[] xy = p256.getQ().getEncoded(false);
        var extra = Documents.newP256MultikeyVM("did:nda:0xabc", "#key-2",
                HexFormat.of().formatHex(xy, 1, 33), HexFormat.of().formatHex(xy, 33, 65));
        DIDDocument doc = Documents.generateDIDDocument("0x" + k1PubHex(ISS_K1), "did:nda:0xabc", "deadbeef",
                DID_ISS_K1, 1, claims(),
                List.of(new Documents.VmSpec(extra, List.of(VerificationPurpose.ASSERTION_METHOD))));
        write(out, "diddoc.json", PLAIN.writeValueAsString(doc));
        hashes.put("diddoc.json", DIDDocumentOps.hash(doc));

        List<String> leaves = new ArrayList<>();
        for (String f : List.of("vc-rdfc.json", "vc-k1.json", "vc11-es256.jwt", "vc11-es256k.jwt", "vcjwt-es256.jwt")) {
            leaves.add(hashes.get(f));
        }
        Batch batch = VcAnchor.buildBatch(new BatchInput(DID_ISS_P256, "tree-1", leaves));
        List<Receipt> receipts = new ArrayList<>();
        for (String leaf : leaves) {
            receipts.add(batch.receipt(leaf, "0xfeed"));
        }
        write(out, "anchor.json",
                PLAIN.writeValueAsString(Map.of("vcHashes", leaves, "batch", batch, "receipts", receipts)));
        write(out, "hashes.json", PLAIN.writeValueAsString(hashes));
    }

    private static PresentationContents presentation(String context, String id, String holder, Credential embedded) {
        PresentationContents c = new PresentationContents();
        if (context != null) {
            c.setContext(List.of(context));
        }
        c.setId(id);
        c.setTypes(List.of("VerifiablePresentation"));
        c.setHolder(holder);
        c.setVerifiableCredentials(List.of(embedded));
        return c;
    }

    private static void write(Path dir, String name, String content) throws Exception {
        Files.writeString(dir.resolve(name), content);
    }

    // ---- verify ----

    private static void verifyVC(String raw) throws Exception {
        CredentialOptions o = vcOpts().withVerifyProof().withCheckExpiration();
        CredentialParser.parseCredential(utf8(raw), o).verify(o);
    }

    private static void verifyVP(String raw, String challenge, String domain) throws Exception {
        PresentationOptions o = vpOpts().withVerifyProof().withVCValidation(vcOpts().withVerifyProof())
                .withCheckExpiration().withExpectedChallenge(challenge).withExpectedDomain(domain);
        Presentation p = PresentationParser.parsePresentation(utf8(raw), o);
        p.verify(o);
    }

    private static VerificationResult verifyDC(String token, String statusToken, VerifyOptions.KeyBindingMode mode,
            String nonce) throws Exception {
        IssuerKeyResolver issuers = iss -> List.of(new IssuerKey("key-1", publicKey("prime256v1", ISS_P256)));
        BoundedHttp.Opener web = (uri, headers, deadline) -> new BoundedHttp.Reply(200,
                HttpHeaders.of(Map.of("content-type", List.of("application/statuslist+jwt")), (a, b) -> true),
                new ByteArrayInputStream(utf8(statusToken)));
        VerifyOptions o = VerifyOptions.create().keyBinding(mode).now(KB_TIME.plusSeconds(60))
                .status(new StatusListChecker(new StatusListChecker.Config(issuers, web, false, null, null, null)));
        if (mode != VerifyOptions.KeyBindingMode.NOT_REQUIRED) {
            o.audience(DOMAIN).nonce(nonce);
        }
        return SdJwtVc.parse(token).verify(issuers, o);
    }

    /** Replaces old with new in the text, or else inside the first base64url segment holding it. */
    private static String tamper(String s, String old, String repl) {
        if (s.contains(old)) {
            return s.replaceFirst(java.util.regex.Pattern.quote(old), repl);
        }
        String[] tildes = s.split("~", -1);
        for (int i = 0; i < tildes.length; i++) {
            String[] dots = tildes[i].split("\\.", -1);
            for (int j = 0; j < dots.length; j++) {
                String raw;
                try {
                    raw = new String(Base64.getUrlDecoder().decode(dots[j]), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException e) {
                    continue;
                }
                if (raw.contains(old)) {
                    dots[j] = Base64.getUrlEncoder().withoutPadding().encodeToString(utf8(raw.replace(old, repl)));
                    tildes[i] = String.join(".", dots);
                    return String.join("~", tildes);
                }
            }
        }
        throw new AssertionError("tamper target not found: " + old);
    }

    private static DynamicTest accept(String name, Executable body) {
        return dynamicTest(name, body);
    }

    /** The tampering is done outside the assertion so that a missing target cannot pass as a refusal. */
    private static DynamicTest refuse(String name, java.util.concurrent.Callable<Executable> prepare) {
        return dynamicTest(name, () -> assertThrows(Exception.class, prepare.call()));
    }

    private static List<DynamicTest> checks(Path dir, boolean fromGo) throws Exception {
        Map<String, String> hashes = new LinkedHashMap<>();
        PLAIN.readTree(dir.resolve("hashes.json").toFile()).fields()
                .forEachRemaining(e -> hashes.put(e.getKey(), e.getValue().asText()));
        java.util.function.Function<String, String> r = f -> {
            try {
                return Files.readString(dir.resolve(f));
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        List<DynamicTest> t = new ArrayList<>();

        for (String f : VC_FILES) {
            String raw = r.apply(f);
            t.add(accept(f + " verify", () -> verifyVC(raw)));
            List<String[]> tampers = new ArrayList<>();
            tampers.add(new String[] {"Hà Nội", "Hà Nam"});
            if (f.startsWith("vc-") || f.equals("sd-derived.json")) {
                tampers.add(new String[] {"3.75", "3.76"});
                tampers.add(new String[] {"intact", "broken"});
            }
            if (f.endsWith("es256.jwt")) {
                tampers.add(new String[] {"3.75", "3.76"});
            }
            if (f.equals("vcsd.jwt")) {
                tampers.add(new String[] {"urn:uuid:vcsd", "urn:uuid:vcsx"});
            }
            for (String[] x : tampers) {
                t.add(refuse(f + " tampered " + x[0], () -> {
                    String bad = tamper(raw, x[0], x[1]);
                    return () -> verifyVC(bad);
                }));
            }
            if (hashes.containsKey(f)) {
                t.add(accept(f + " hash", () -> assertEquals(hashes.get(f),
                        CredentialParser.parseCredential(utf8(raw), vcOpts()).hash())));
            }
        }
        t.add(accept("sd-base.json derive+verify", () -> verifyVC(deriveSD(r.apply("sd-base.json")))));
        t.add(accept("sd-base.json derived document equals producer's", () -> assertEquals(
                without(r.apply("sd-derived.json"), "proof"), without(deriveSD(r.apply("sd-base.json")), "proof"))));
        t.add(refuse("sd-base.json tampered derive+verify", () -> {
            String bad = tamper(r.apply("sd-base.json"), "Hà Nội", "Hà Nam");
            return () -> verifyVC(deriveSD(bad));
        }));
        // Disclosing an @json value that has array nulls or escapes: Go cannot verify its own derived proof
        // (interop.md, "Go limitations"); Java's is correct and Go accepts it.
        if (fromGo) {
            t.add(refuse("sd-derived-edge.json is refused, as by Go",
                    () -> () -> verifyVC(r.apply("sd-derived-edge.json"))));
        } else {
            t.add(accept("sd-derived-edge.json verify", () -> verifyVC(r.apply("sd-derived-edge.json"))));
        }
        t.add(accept("vcsd.jwt present+verify", () -> verifyVC(presentSD(r.apply("vcsd.jwt")))));
        t.add(refuse("vc-wrong-signer.json is refused (Go accepts: known bug)",
                () -> () -> verifyVC(r.apply("vc-wrong-signer.json"))));

        for (String f : VP_FILES) {
            String raw = r.apply(f);
            t.add(accept(f + " verify", () -> verifyVP(raw, CHALLENGE, DOMAIN)));
            t.add(refuse(f + " wrong challenge", () -> () -> verifyVP(raw, "other", DOMAIN)));
            t.add(refuse(f + " wrong domain", () -> () -> verifyVP(raw, CHALLENGE, "https://other.example")));
            t.add(refuse(f + " tampered id", () -> {
                String bad = tamper(raw, "urn:uuid:vp", "urn:uuid:vq");
                return () -> verifyVP(bad, CHALLENGE, DOMAIN);
            }));
            if (f.endsWith(".json")) {
                t.add(refuse(f + " tampered embedded VC", () -> {
                    String bad = tamper(raw, "Hà Nội", "Hà Nam");
                    return () -> verifyVP(bad, CHALLENGE, DOMAIN);
                }));
            }
            if (hashes.containsKey(f)) {
                t.add(accept(f + " hash", () -> assertEquals(hashes.get(f),
                        JOSEPresentation.parse(raw, vpOpts()).hash())));
            }
        }

        String status = r.apply("status-list.jwt");
        var required = VerifyOptions.KeyBindingMode.REQUIRED;
        t.add(accept("dc-issued verify",
                () -> verifyDC(r.apply("dc-issued.sdjwt"), status, VerifyOptions.KeyBindingMode.NOT_REQUIRED, null)));
        t.add(accept("dc-presented verify (KB + status)", () -> {
            VerificationResult res = verifyDC(r.apply("dc-presented.sdjwt"), status, required, CHALLENGE);
            assertTrue(res.keyBound());
            assertEquals(Integer.valueOf(0), res.status());
            assertEquals(claims().get("name"), res.claims().get("name"));
            assertTrue(!res.claims().containsKey("gpa"));
        }));
        t.add(accept("dc present(issued)+verify",
                () -> verifyDC(dcPresent(r.apply("dc-issued.sdjwt")), status, required, CHALLENGE)));
        t.add(accept("dc hash", () -> assertEquals(hashes.get("dc-issued.sdjwt"),
                SdJwtVc.parse(r.apply("dc-presented.sdjwt")).hash())));
        for (String[] x : new String[][] {{"Hà Nội", "Hà Nam"}, {"urn:vct:degree", "urn:vct:degreX"},
                {CHALLENGE, "challenge-124"}}) {
            t.add(refuse("dc-presented tampered " + x[0], () -> {
                String bad = tamper(r.apply("dc-presented.sdjwt"), x[0], x[1]);
                return () -> verifyDC(bad, status, required, CHALLENGE);
            }));
        }
        t.add(refuse("dc-presented wrong nonce",
                () -> () -> verifyDC(r.apply("dc-presented.sdjwt"), status, required, "x")));
        t.add(refuse("dc-presented dropped disclosure", () -> {
            String s = r.apply("dc-presented.sdjwt");
            int first = s.indexOf('~');
            String bad = s.substring(0, first) + s.substring(s.indexOf('~', first + 1));
            return () -> verifyDC(bad, status, required, CHALLENGE);
        }));
        t.add(refuse("dc-revoked status",
                () -> () -> verifyDC(r.apply("dc-revoked-presented.sdjwt"), status, required, CHALLENGE)));
        t.add(refuse("status list tampered", () -> {
            String bad = tamper(status, STATUS_URI, STATUS_URI + "x");
            return () -> verifyDC(r.apply("dc-presented.sdjwt"), bad, required, CHALLENGE);
        }));

        t.add(accept("didcomm decrypt", () -> assertEquals(claims().get("name"),
                Decryptor.decrypt(r.apply("didcomm.jwe"), Secp256k1.deriveSharedSecret(k1PubHex(DC_SEND), DC_RECV)))));
        t.add(refuse("didcomm tampered", () -> {
            Map<?, ?> m = PLAIN.readValue(r.apply("didcomm.jwe"), LinkedHashMap.class);
            Map<Object, Object> bad = new LinkedHashMap<>(m);
            String c = (String) bad.get("ciphertext");
            bad.put("ciphertext", (c.startsWith("A") ? "B" : "A") + c.substring(1));
            String jwe = PLAIN.writeValueAsString(bad);
            return () -> Decryptor.decrypt(jwe, Secp256k1.deriveSharedSecret(k1PubHex(DC_SEND), DC_RECV));
        }));

        t.add(accept("diddoc hash", () -> assertEquals(hashes.get("diddoc.json"),
                DIDDocumentOps.hash(PLAIN.readValue(r.apply("diddoc.json"), DIDDocument.class)))));
        t.add(accept("diddoc tampered hashes differently", () -> assertNotEquals(hashes.get("diddoc.json"),
                DIDDocumentOps.hash(PLAIN.readValue(
                        tamper(r.apply("diddoc.json"), "Hà Nội", "Hà Nam"), DIDDocument.class)))));

        JsonNode anchor = PLAIN.readTree(r.apply("anchor.json"));
        List<String> leaves = new ArrayList<>();
        anchor.get("vcHashes").forEach(n -> leaves.add(n.asText()));
        List<Receipt> receipts = new ArrayList<>();
        for (JsonNode n : anchor.get("receipts")) {
            receipts.add(PLAIN.treeToValue(n, Receipt.class));
        }
        t.add(accept("anchor batch and receipts", () -> {
            Batch b = VcAnchor.buildBatch(new BatchInput(DID_ISS_P256, "tree-1", leaves));
            assertEquals(anchor.get("batch"), PLAIN.valueToTree(b));
            for (int i = 0; i < receipts.size(); i++) {
                assertEquals(anchor.get("receipts").get(i), PLAIN.valueToTree(b.receipt(leaves.get(i), "0xfeed")));
                assertTrue(VcAnchor.verifyReceiptLocal(receipts.get(i), b.root, b.leafCount));
            }
        }));
        t.add(accept("anchor tampered receipt is not verified", () -> {
            Receipt rc = receipts.get(1);
            String other = "0x" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(utf8("other")));
            assertTrue(!VcAnchor.verifyReceiptLocal(rc.with(other, rc.leafCount, rc.root, rc.proof),
                    anchor.get("batch").get("root").asText(), anchor.get("batch").get("leaf_count").asInt()));
        }));
        return t;
    }

    // ---- content comparison ----

    private static JsonNode without(String json, String field) throws Exception {
        var n = (com.fasterxml.jackson.databind.node.ObjectNode) JSON.readTree(json);
        n.remove(field);
        return n;
    }

    /** The document, or a token's header and payload, minus what legitimately differs between two signings. */
    private static JsonNode shape(Path file) throws Exception {
        String s = Files.readString(file);
        JsonNode n;
        if (s.startsWith("{")) {
            n = PLAIN.readTree(s);
        } else {
            String[] p = s.split("\\.");
            n = PLAIN.createArrayNode()
                    .add(PLAIN.readTree(Base64.getUrlDecoder().decode(p[0])))
                    .add(PLAIN.readTree(Base64.getUrlDecoder().decode(p[1])));
        }
        strip(n);
        if (file.endsWith("status-list.jwt")) { // the two zlib implementations compress differently
            var list = (com.fasterxml.jackson.databind.node.ObjectNode) n.get(1).get("status_list");
            list.put("lst", HexFormat.of().formatHex(StatusList.decode(list.get("lst").asText(), 2).bytes()));
        }
        // Go writes the float64 100.0 as 100, Java as 100.0: compare numbers by value.
        return PLAIN.readTree(PLAIN.writeValueAsString(PLAIN.treeToValue(n, Object.class))
                .replaceAll("(\\d)\\.0(?=[,}\\]])", "$1"));
    }

    private static void strip(JsonNode n) throws Exception {
        if (n instanceof com.fasterxml.jackson.databind.node.ObjectNode o) {
            o.remove(List.of("proofValue", "jws", "created"));
            if (o.has("iat") && !o.has("sub")) {
                o.remove("iat"); // vc+jwt / vp+jwt signing time
            }
            // An enveloped credential carries its own token; compare that token's content.
            if (o.path("id").asText("").startsWith("data:application/")) {
                String[] p = o.get("id").asText().split(",", 2);
                String[] jwt = p[1].split("\\.");
                JsonNode inner = JSON.readTree(Base64.getUrlDecoder().decode(jwt[1]));
                strip(inner);
                o.put("id", p[0]);
                o.set("enveloped", inner);
            }
            for (JsonNode child : o) {
                strip(child);
            }
        } else if (n.isArray()) {
            for (int i = 0; i < n.size(); i++) {
                JsonNode child = n.get(i);
                // A VC 1.1 VP embeds the credential token as a string.
                if (child.isTextual() && child.asText().startsWith("eyJ")) {
                    JsonNode inner = JSON.readTree(Base64.getUrlDecoder().decode(child.asText().split("\\.")[1]));
                    strip(inner);
                    ((com.fasterxml.jackson.databind.node.ArrayNode) n).set(i, inner);
                } else {
                    strip(child);
                }
            }
        }
    }
}
