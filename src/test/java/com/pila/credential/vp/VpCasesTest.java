package com.pila.credential.vp;

import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.error.AudienceUnboundException;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.util.Multibase;
import com.pila.credential.common.util.Vcdm;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.ResolveVmUrl;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodResolver;
import com.pila.credential.vc.CaseKit;
import com.pila.credential.vc.Credential;
import com.pila.credential.vc.CredentialContents;
import com.pila.credential.vc.CredentialOptions;
import com.pila.credential.vc.JOSECredential;
import com.pila.credential.vc.JSONCredential;
import com.pila.credential.vc.JWTCredential;
import com.pila.credential.vc.ParityFixtures;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.pila.credential.vc.CaseKit.*;
import static org.junit.jupiter.api.Assertions.*;

/** go-credential-sdk v1.14.1 parity, cases VP-001..VP-157. */
public class VpCasesTest {
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";
    private static final String V1 = "https://www.w3.org/2018/credentials/v1";

    private static PresentationOptions o() {
        return new PresentationOptions().withResolver(DIDS);
    }

    private static PresentationContents contents(String holder) {
        PresentationContents c = new PresentationContents();
        c.setContext(List.of(V2));
        c.setTypes(List.of("VerifiablePresentation"));
        c.setHolder(holder);
        return c;
    }

    private static JOSECredential joseVc(CredentialOptions extra) throws Exception {
        JOSECredential c = JOSECredential.create(ParityFixtures.contents(ISSUER), extra.withResolver(DIDS));
        c.addProofByProvider(p256(), CaseKit.opts());
        return c;
    }

    private static JSONCredential jsonVc() throws Exception {
        JSONCredential c = JSONCredential.newJSONCredential(ParityFixtures.contents(ISSUER));
        c.addProofByProvider(p256(), CaseKit.opts());
        return c;
    }

    private static JSONPresentation signedJson(PresentationContents vpc, PresentationOptions opts) throws Exception {
        JSONPresentation p = JSONPresentation.create(vpc);
        p.addProofByProvider(p256(), opts);
        return p;
    }

    private static JWTPresentation signedJwt(PresentationContents vpc, PresentationOptions opts) throws Exception {
        JWTPresentation p = JWTPresentation.create(vpc, opts);
        p.addProofByProvider(p256(), o());
        return p;
    }

    private static JOSEPresentation signedJose(PresentationContents vpc, PresentationOptions opts) throws Exception {
        JOSEPresentation p = JOSEPresentation.create(vpc, opts);
        p.addProofByProvider(p256(), o());
        return p;
    }

    /** All three forms, signed by ISSUER as holder, bound to a challenge and domain. */
    private static List<Presentation> threeForms(PresentationContents vpc, String challenge, String domain)
            throws Exception {
        PresentationOptions bind = o().withChallenge(challenge).withDomain(domain);
        return List.of(signedJson(vpc, bind), signedJwt(vpc, bind), signedJose(vpc, bind));
    }

    private static Map<String, Object> claims(Presentation p) throws Exception {
        return map(segment((String) p.serialize(), 1));
    }

    // VP-001, VP-002, VP-003, VP-004, VP-005, VP-006, VP-007, VP-008
    @Test
    void formatDetection() throws Exception {
        refused("presentation is empty", () -> PresentationParser.parsePresentation(new byte[0]));
        assertEquals("JSON", PresentationParser.parsePresentation(CaseKit.bytes("{\"a\":1}")).getType());

        String jose = signedJose(contents(ISSUER), o()).serialize();
        assertEquals("JOSE", PresentationParser.parsePresentation(CaseKit.bytes(jose)).getType());
        String payload = segment(jose, 1);
        String applicationTyp = forge("{\"alg\":\"ES256\",\"typ\":\"application/vp+jwt\"}", payload);
        assertEquals("JOSE", PresentationParser.parsePresentation(CaseKit.bytes(applicationTyp)).getType());

        String jwt = signedJwt(contents(ISSUER), o()).serialize();
        assertEquals("JWT", PresentationParser.parsePresentation(CaseKit.bytes(jwt)).getType());
        String undecodableHeader = "bm90anNvbg." + jwt.split("\\.")[1] + ".sig";
        assertEquals("JWT", PresentationParser.parsePresentation(CaseKit.bytes(undecodableHeader)).getType());

        for (String wrapped : new String[] {"\"" + jose + "\"", "  " + jose + " \n"}) {
            assertEquals("JOSE", PresentationParser.parsePresentation(CaseKit.bytes(wrapped)).getType());
            assertEquals(jose, JOSEPresentation.parse(wrapped).serialize());
        }
        assertEquals(jwt, JWTPresentation.parse("\"" + jwt + "\"").serialize());
        refused("invalid JWT format", () -> JWTPresentation.parse(" " + jwt + " "));

        for (String sd : new String[] {jose + "~", jose + "~abc", jose + "~junk"}) {
            refused("SD-JWT disclosures, which are not supported",
                    () -> PresentationParser.parsePresentation(CaseKit.bytes(sd)));
        }
        String unsigned = jose.substring(0, jose.lastIndexOf('.'));
        for (String junk : new String[] {"hello", unsigned, "null", "[]", "{} x"}) {
            refused("failed to parse presentation", () -> PresentationParser.parsePresentation(CaseKit.bytes(junk)));
        }
        refused("JSON string is empty", () -> JSONPresentation.parse(new byte[0]));
        for (String junk : new String[] {"[]", "null", "x", "{} x"}) {
            refused("invalid JSON format", () -> JSONPresentation.parse(CaseKit.bytes(junk)));
        }
    }

    // VP-009, VP-010, VP-011, VP-012
    @Test
    void parseOptionsAndRoundTrips() throws Exception {
        JSONPresentation.parse(CaseKit.bytes("{\"proof\":{\"type\":\"nonsense\"},\"validUntil\":\"x\"}"));
        PresentationContents vpc = contents(ISSUER);
        vpc.setVerifiableCredentials(List.of(jsonVc(), jsonVc()));
        JSONPresentation json = signedJson(vpc, o());
        Presentation back = PresentationParser.parsePresentation(json.getContents(), o().withVCValidation());
        assertEquals(map(new String(json.getContents())), map(new String(back.getContents())));
        back.verify(o());
        String jwt = signedJwt(contents(ISSUER), o()).serialize();
        assertEquals(jwt, PresentationParser.parsePresentation(CaseKit.bytes(jwt)).serialize());
        // parsePresentationWithValidation = VC validation + proof verification
        refused("credential input is nil", () -> PresentationParser.parsePresentationWithValidation(
                signedJson(contents(ISSUER), o()).getContents()));
    }

    private static String vpToken(String typ, String payload) throws Exception {
        return forge("{\"alg\":\"ES256\",\"kid\":\"" + ISSUER + "#key-1\",\"typ\":\"" + typ + "\"}", payload);
    }

    private static final String VP_HEAD = "\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
            + "\"type\":\"VerifiablePresentation\",\"holder\":\"did:example:issuer\"";

    // VP-013, VP-014, VP-015, VP-016, VP-017
    @Test
    void parserClaimRules() throws Exception {
        refused("vp claim not found", () -> JWTPresentation.parse(vpToken("JWT", "{}")));
        refused("not a valid JSON object", () -> JWTPresentation.parse(vpToken("JWT", "{\"vp\":1}")));
        refused("invalid typ header", () -> JOSEPresentation.parse(vpToken("JWT", "{" + VP_HEAD + "}")));
        for (String claim : new String[] {"vp", "vc"}) {
            refused("MUST NOT be present",
                    () -> JOSEPresentation.parse(vpToken("vp+jwt", "{" + VP_HEAD + ",\"" + claim + "\":{}}")));
        }
    }

    // VP-018, VP-019, VP-020, VP-021, VP-022, VP-023, VP-024, VP-025, VP-026, VP-027, VP-028, VP-029
    @Test
    void joseShape() throws Exception {
        String type = "\"type\":\"VerifiablePresentation\"";
        for (String context : new String[] {"", "\"@context\":[\"" + V1 + "\"],",
                "\"@context\":[\"" + V1 + "\",\"" + V2 + "\"],"}) {
            refused("must name", () -> JOSEPresentation.parse(vpToken("vp+jwt", "{" + context + type + "}")));
        }
        for (String t : new String[] {"", ",\"type\":\"VerifiableCredential\""}) {
            refused("must have type VerifiablePresentation", () -> JOSEPresentation.parse(
                    vpToken("vp+jwt", "{\"@context\":[\"" + V2 + "\"]" + t + "}")));
        }
        refused("must name", () -> JOSEPresentation.parse(vpToken("vp+jwt", "{\"holder\":\"did:a\"}")));
        PresentationContents v1 = contents(ISSUER);
        v1.setContext(List.of(V1));
        refused("first in @context", () -> JOSEPresentation.create(v1, o()));

        String token = (String) joseVc(new CredentialOptions()).serialize();
        String envelope = "{\"@context\":[\"" + V2 + "\"],\"type\":[\"EnvelopedVerifiableCredential\"],"
                + "\"id\":\"data:application/vc+jwt," + token + "\"}";
        for (String vcs : new String[] {envelope, "[" + envelope + "]"}) {
            JOSEPresentation.parse(vpToken("vp+jwt", "{" + VP_HEAD + ",\"verifiableCredential\":" + vcs + "}"),
                    o().withVCValidation());
        }
        for (String bare : new String[] {"\"" + token + "\"", new String(jsonVc().getContents()),
                envelope.replace("\"type\":[\"EnvelopedVerifiableCredential\"],", "")}) {
            for (String vcs : new String[] {bare, "[" + bare + "]"}) {
                refused("EnvelopedVerifiableCredential", () -> JOSEPresentation.parse(
                        vpToken("vp+jwt", "{" + VP_HEAD + ",\"verifiableCredential\":" + vcs + "}")));
            }
        }
        JOSEPresentation.parse(vpToken("vp+jwt", "{" + VP_HEAD + "}")).verify(o());
    }

    // VP-030, VP-031, VP-032, VP-033, VP-034, VP-035, VP-036, VP-037, VP-041, VP-152
    @Test
    void contentsModel() throws Exception {
        refused("contents must have context, ID, or holder",
                () -> PresentationHelper.serializePresentationContents(new PresentationContents()));
        assertEquals("VerifiablePresentation",
                PresentationHelper.serializePresentationContents(contents(ISSUER)).get("type"));
        PresentationContents c = contents(ISSUER);
        c.setTypes(List.of("VerifiablePresentation", "B"));
        assertEquals(List.of("VerifiablePresentation", "B"),
                PresentationHelper.serializePresentationContents(c).get("type"));
        c.setTypes(new ArrayList<>());
        assertFalse(PresentationHelper.serializePresentationContents(c).containsKey("type"));
        refused("must have type", () -> JOSEPresentation.create(c, o()));

        for (Object entry : Arrays.asList(null, "", 3, Map.of("@context", "x"), Map.of("", "x"), Map.of("a", ""))) {
            PresentationContents bad = contents(ISSUER);
            bad.setContext(new ArrayList<>(Arrays.asList(V2, entry)));
            refused("invalid @context", () -> PresentationHelper.serializePresentationContents(bad));
        }

        PresentationContents timed = contents(ISSUER);
        timed.setValidFrom(Instant.parse("2026-01-01T00:00:00.5Z"));
        timed.setValidUntil(Instant.parse("2027-01-01T00:00:00Z"));
        PresentationData m = PresentationHelper.serializePresentationContents(timed);
        assertEquals("2026-01-01T00:00:00Z", m.get("validFrom"));
        assertEquals("2027-01-01T00:00:00Z", m.get("validUntil"));
        assertFalse(PresentationHelper.serializePresentationContents(contents(ISSUER)).containsKey("validFrom"));

        JSONCredential json = jsonVc();
        JOSECredential jose = joseVc(new CredentialOptions());
        PresentationContents two = contents(ISSUER);
        two.setVerifiableCredentials(List.of(json, jose));
        List<?> written = (List<?>) PresentationHelper.serializePresentationContents(two).get("verifiableCredential");
        assertInstanceOf(Map.class, written.get(0));
        assertEquals(jose.serialize(), written.get(1));

        PresentationContents nil = contents(ISSUER);
        nil.setVerifiableCredentials(Arrays.asList((Credential) null));
        refused("credential at index 0 is nil", () -> JSONPresentation.create(nil));
        refused("credential at index 0 is nil", () -> JWTPresentation.create(nil, o()));
        refused("credential at index 0 is nil", () -> JOSEPresentation.create(nil, o()));

        refused("no proof", () -> JSONPresentation.create(contents(ISSUER), o().withVerifyProof()));
        refused("not signed", () -> JWTPresentation.create(contents(ISSUER), o().withVerifyProof()));
        refused("credential input is nil", () -> JOSEPresentation.create(contents(ISSUER), o().withVCValidation()));

        assertEquals("did:a", Vcdm.didFromField("did:a"));
        assertEquals("did:a", Vcdm.didFromField(Map.of("id", "did:a")));
        for (Object none : Arrays.asList(Map.of("name", "x"), "", null)) {
            assertNull(Vcdm.didFromField(none));
        }
    }

    // VP-038, VP-039, VP-040
    @Test
    void serialize() throws Exception {
        refused("must have proof before serialization", () -> JSONPresentation.create(contents(ISSUER)).serialize());
        assertNotNull(signedJson(contents(ISSUER), o()).serialize().get("proof"));
        assertEquals(2, JWTPresentation.create(contents(ISSUER), o()).serialize().split("\\.").length);
        assertEquals(2, JOSEPresentation.create(contents(ISSUER), o()).serialize().split("\\.").length);
    }

    // VP-042, VP-043, VP-044, VP-045, VP-046, VP-047, VP-048, VP-049, VP-051 (bytes from Go v1.14.1)
    @Test
    void jwtShape() throws Exception {
        PresentationContents c = contents(ISSUER);
        c.setId("urn:uuid:vp-1");
        c.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        c.setValidUntil(Instant.parse("2036-01-01T00:00:00Z"));
        JWTPresentation p = JWTPresentation.create(c,
                o().withChallenge("n<1>").withDomain("https://v.example/?a=1&b=2"));
        assertEquals("eyJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpleGFtcGxlOmlzc3VlciNrZXktMSIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJodHRwczovL3YuZXhhbXBsZS8_YT0xXHUwMDI2Yj0yIiwiZXhwIjoyMDgyNzU4NDAwLCJpYXQiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDpleGFtcGxlOmlzc3VlciIsImp0aSI6InVybjp1dWlkOnZwLTEiLCJuYmYiOjE3NjcyMjU2MDAsIm5vbmNlIjoiblx1MDAzYzFcdTAwM2UiLCJzdWIiOiJkaWQ6ZXhhbXBsZTppc3N1ZXIiLCJ2cCI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiaG9sZGVyIjoiZGlkOmV4YW1wbGU6aXNzdWVyIiwiaWQiOiJ1cm46dXVpZDp2cC0xIiwidHlwZSI6IlZlcmlmaWFibGVQcmVzZW50YXRpb24iLCJ2YWxpZEZyb20iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsInZhbGlkVW50aWwiOiIyMDM2LTAxLTAxVDAwOjAwOjAwWiJ9fQ", p.serialize());
        Map<String, Object> claims = claims(p);
        assertEquals(ISSUER, claims.get("iss"));
        assertEquals(ISSUER, claims.get("sub"));
        assertEquals("urn:uuid:vp-1", claims.get("jti"));
        assertNull(p.extractField("nonce"));
        assertNull(p.extractField("iss"));
        assertEquals(ISSUER, p.extractField("holder"));
        assertEquals(claims.get("vp"), map(new String(p.getContents())));
        Map<String, Object> untimed = claims(JWTPresentation.create(contents(ISSUER), o()));
        assertFalse(untimed.containsKey("iat") || untimed.containsKey("nbf") || untimed.containsKey("exp"));
    }

    // VP-050, VP-052, VP-053, VP-054, VP-055, VP-056, VP-057, VP-062, VP-063, VP-064
    @Test
    void joseShapeAndSigning() throws Exception {
        for (Object[] k : new Object[][] {{ISSUER, p256(), "ES256"}, {SECP, secp(), "ES256K"}}) {
            long before = Instant.now().getEpochSecond();
            JOSEPresentation p = JOSEPresentation.create(contents((String) k[0]), o());
            refused("must be signed", p::hash);
            p.addProofByProvider((SignerProvider) k[1], o().withChallenge("n").withDomain("d"));
            String token = p.serialize();
            assertEquals("{\"alg\":\"" + k[2] + "\",\"kid\":\"" + k[0] + "#key-1\",\"typ\":\"vp+jwt\"}",
                    segment(token, 0));
            Map<String, Object> claims = claims(p);
            assertFalse(claims.containsKey("vp") || claims.containsKey("vc") || claims.containsKey("exp")
                    || claims.containsKey("nbf"));
            assertTrue(((Number) claims.get("iat")).longValue() >= before);
            assertEquals("n", p.extractField("nonce"));
            assertEquals("d", p.extractField("aud"));
            assertEquals(claims, map(new String(p.getContents())));
            assertEquals(hex(sha256(token.getBytes(StandardCharsets.UTF_8))), p.hash());
        }
        PresentationContents noContext = contents(ISSUER);
        noContext.setContext(new ArrayList<>());
        assertEquals(List.of(V2), claims(JOSEPresentation.create(noContext, o())).get("@context"));

        JWTPresentation jwt = JWTPresentation.create(contents(ISSUER), o().withChallenge("build"));
        jwt.addProofByProvider(p256(), o().withChallenge("sign").withDomain("d"));
        assertEquals("sign", claims(jwt).get("nonce"));
        jwt.verify(o().withExpectedChallenge("sign").withExpectedDomain("d"));
    }

    // VP-058, VP-059, VP-060, VP-061
    @Test
    void joseEnvelopes() throws Exception {
        PresentationContents c = contents(ISSUER);
        JOSECredential plain = joseVc(new CredentialOptions());
        JOSECredential sd = joseVc(new CredentialOptions().withSDSelectivePaths(List.of("credentialSubject.name")));
        c.setVerifiableCredentials(List.of(plain, sd, sd.present(List.of())));
        JOSEPresentation p = signedJose(c, o());
        List<?> envelopes = (List<?>) claims(p).get("verifiableCredential");
        assertEquals(Map.of("@context", List.of(V2), "type", List.of("EnvelopedVerifiableCredential"),
                "id", "data:application/vc+jwt," + plain.serialize()), envelopes.get(0));
        for (int i = 1; i < 3; i++) {
            assertTrue(((String) ((Map<?, ?>) envelopes.get(i)).get("id")).startsWith("data:application/vc+sd-jwt,"));
        }
        JOSEPresentation.parse(p.serialize(), o().withVCValidation().withVerifyProof());

        CredentialContents v1 = ParityFixtures.contentsV1(ISSUER);
        JWTCredential jwtVc = JWTCredential.newJWTCredential(v1, CaseKit.opts());
        for (Credential other : List.of(jsonVc(), jwtVc)) {
            PresentationContents bad = contents(ISSUER);
            bad.setVerifiableCredentials(List.of(other));
            refused("can only carry enveloping-secured credentials", () -> JOSEPresentation.create(bad, o()));
        }
        PresentationContents unsigned = contents(ISSUER);
        unsigned.setVerifiableCredentials(List.of(JOSECredential.create(ParityFixtures.contents(ISSUER),
                CaseKit.opts())));
        refused("is not signed", () -> JOSEPresentation.create(unsigned, o()));
    }

    private static byte[] signature(Presentation p, SignerProvider signer) throws Exception {
        byte[] input = p instanceof JWTPresentation j ? j.getSigningInput() : ((JOSEPresentation) p).getSigningInput();
        return signer.sign(sha256(input));
    }

    private static void attach(Presentation p, Proof proof, PresentationOptions opts) throws Exception {
        if (p instanceof JWTPresentation j) {
            j.addCustomProof(proof, opts);
        } else {
            ((JOSEPresentation) p).addCustomProof(proof, opts);
        }
    }

    private static void provide(Presentation p, SignerProvider signer, PresentationOptions opts) throws Exception {
        if (p instanceof JWTPresentation j) {
            j.addProofByProvider(signer, opts);
        } else {
            ((JOSEPresentation) p).addProofByProvider(signer, opts);
        }
    }

    private static List<Presentation> unsignedTokens(String holder) throws Exception {
        return List.of(JWTPresentation.create(contents(holder), o()), JOSEPresentation.create(contents(holder), o()));
    }

    // VP-065, VP-066, VP-067, VP-068, VP-069, VP-070, VP-071, VP-072
    @Test
    void tokenSignatures() throws Exception {
        for (Presentation p : unsignedTokens(SECP)) {
            List<byte[]> digests = new ArrayList<>();
            String input = (String) p.serialize();
            provide(p, digest -> {
                digests.add(digest);
                return Arrays.copyOf(secp().sign(digest), 65);
            }, o());
            assertArrayEquals(sha256(input.getBytes(StandardCharsets.UTF_8)), digests.get(0));
            assertEquals(64, java.util.Base64.getUrlDecoder().decode(((String) p.serialize()).split("\\.")[2]).length);
            p.verify(o());
        }
        for (String holder : new String[] {SECP, ISSUER}) {
            SignerProvider wrong = holder.equals(SECP) ? p256() : secp();
            for (Presentation p : unsignedTokens(holder)) {
                Object before = p.serialize();
                refused("does not verify against verification method", () -> provide(p, wrong, o()));
                refused("does not verify against verification method",
                        () -> attach(p, raw(signature(p, wrong)), o()));
                refused("64-byte r||s", () -> attach(p, raw(new byte[63]), o()));
                refused("64-byte r||s", () -> provide(p, digest -> new byte[70], o()));
                assertEquals(before, p.serialize());
            }
        }
        for (Presentation p : unsignedTokens(ISSUER)) {
            assertThrows(IllegalArgumentException.class, () -> provide(p, null, o()));
            assertThrows(IllegalArgumentException.class, () -> attach(p, null, o()));
            refused("cannot be empty", () -> attach(p, raw(new byte[0]), o()));
            attach(p, raw(signature(p, p256())), o());
            p.verify(o());
        }
        // deterministic secp256k1: external and provider signing give the same token
        PresentationContents same = contents(SECP);
        same.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        JWTPresentation a = JWTPresentation.create(same, o());
        JWTPresentation b = JWTPresentation.create(same, o());
        a.addProofByProvider(secp(), o());
        b.addCustomProof(raw(signature(b, secp())), o());
        assertEquals(a.serialize(), b.serialize());
    }

    // VP-073, VP-074, VP-075, VP-076, VP-077, VP-078, VP-079, VP-080
    @Test
    void tokenSigningOptions() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        SignerProvider counting = digest -> {
            calls.incrementAndGet();
            return p256().sign(digest);
        };
        for (Presentation p : unsignedTokens(ISSUER)) {
            Object before = p.serialize();
            calls.set(0);
            refused("cannot be applied when signing a JWT",
                    () -> provide(p, counting, o().withVerificationMethodKey("key-1")));
            assertEquals(0, calls.get());
            refused("cannot be applied by addCustomProof", () -> attach(p, raw(new byte[64]), o().withChallenge("n")));
            refused("cannot be applied by addCustomProof", () -> attach(p, raw(new byte[64]), o().withDomain("d")));
            refused("boom", () -> provide(p, digest -> {
                throw new Exception("boom");
            }, o().withChallenge("left").withDomain("over")));
            assertEquals(before, p.serialize());
            provide(p, counting, o().withExpectedChallenge("ignored").withVerifyProof());
            assertFalse(claims(p).containsKey("nonce") || claims(p).containsKey("aud"));

            Object signed = p.serialize();
            refused("already signed", () -> provide(p, counting, o()));
            refused("boom", () -> provide(p, digest -> {
                throw new Exception("boom");
            }, o().withReplaceProof().withChallenge("x")));
            assertEquals(signed, p.serialize());
            p.verify(o());
            provide(p, counting, o().withReplaceProof().withChallenge("new"));
            p.verify(o().withExpectedChallenge("new"));
            refused("does not match expected challenge", () -> p.verify(o().withExpectedChallenge("old")));
        }
        PresentationContents future = contents(ISSUER);
        future.setValidFrom(Instant.now().plusSeconds(3600));
        calls.set(0);
        refused("not valid yet", () -> JWTPresentation.create(future, o())
                .addProofByProvider(counting, o().withCheckExpiration()));
        JSONPresentation json = JSONPresentation.create(future);
        refused("not valid yet", () -> json.addProofByProvider(counting, o().withCheckExpiration()));
        assertEquals(0, calls.get());
        assertNull(json.extractField("proof"));
        // like Go, vp+jwt calls the signer first and rolls back
        JOSEPresentation jose = JOSEPresentation.create(future, o());
        refused("not valid yet", () -> jose.addProofByProvider(counting, o().withCheckExpiration()));
        assertEquals(2, jose.serialize().split("\\.").length);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> proof(JSONPresentation p) {
        return (Map<String, Object>) p.extractField("proof");
    }

    // VP-081, VP-082, VP-083, VP-084, VP-085, VP-086, VP-087, VP-088, VP-089, VP-090
    @Test
    void jsonSigning() throws Exception {
        for (String holder : new String[] {ISSUER, MULTI}) {
            JSONPresentation p = signedJson(contents(holder), o());
            assertEquals("DataIntegrityProof", proof(p).get("type"));
            assertEquals("ecdsa-rdfc-2019", proof(p).get("cryptosuite"));
            assertEquals("authentication", proof(p).get("proofPurpose"));
            p.verify(o());
        }
        PresentationContents withVc = contents(SECP);
        JSONCredential vc = jsonVc();
        withVc.setVerifiableCredentials(List.of(vc));
        JSONPresentation secp = JSONPresentation.create(withVc);
        secp.addProofByProvider(secp(), o().withChallenge("n").withDomain("d"));
        assertEquals("EcdsaSecp256k1Signature2019", proof(secp).get("type"));
        assertTrue(((String) proof(secp).get("jws")).contains(".."));
        assertEquals("n", proof(secp).get("challenge"));
        assertEquals("d", proof(secp).get("domain"));
        assertEquals(List.of(V2, "https://w3id.org/security/suites/secp256k1-2019/v1"),
                secp.extractField("@context"));
        assertEquals(vc.serialize(), ((List<?>) secp.extractField("verifiableCredential")).get(0));
        secp.verify(o().withVCValidation().withExpectedChallenge("n").withExpectedDomain("d"));

        refused("unsupported key kind", () -> signedJson(contents(RSA), o()));
        JSONPresentation hex = JSONPresentation.create(contents(ISSUER));
        hex.addProof(ParityFixtures.P256_PRIV, o());
        hex.verify(o());

        Map<String, Object> holder = new HashMap<>(Map.of("@context", List.of(V2),
                "type", "VerifiablePresentation", "holder", Map.of("id", ISSUER)));
        JSONPresentation object = JSONPresentation.parse(CaseKit.bytes(holder));
        object.addProofByProvider(p256(), o());
        object.verify(o());
        assertEquals(Map.of("id", ISSUER), object.extractField("holder"));
        for (Object bad : new Object[] {null, Map.of("type", "x")}) {
            holder.put("holder", bad);
            refused("holder is missing or invalid",
                    () -> JSONPresentation.parse(CaseKit.bytes(holder)).addProofByProvider(p256(), o()));
        }
        JSONPresentation active = signedJson(contents(REVOKED), o());
        assertEquals(REVOKED + "#key-2", proof(active).get("verificationMethod"));
        refused("was revoked at", () -> JSONPresentation.create(contents(REVOKED))
                .addProofByProvider(secp(), o().withVerificationMethodKey("key-1")));
    }

    // VP-091, VP-092, VP-093, VP-094, VP-114, VP-115
    @Test
    void jsonTermsAndProofSets() throws Exception {
        PresentationContents timed = contents(ISSUER);
        timed.setValidUntil(Instant.parse("2099-01-01T00:00:00Z"));
        assertThrows(Exception.class, () -> signedJson(timed, o()));
        timed.setContext(List.of(V2, Map.of("@vocab", "https://example.org/v#")));
        JSONPresentation p = signedJson(timed, o());
        p.verify(o());
        assertEquals("2099-01-01T00:00:00Z", p.extractField("validUntil"));

        refused("does not apply to JSON-LD", () -> p.addProofByProvider(p256(), o().withReplaceProof()));
        refused("does not apply to JSON-LD", () -> p.addCustomProof(new Proof(), o().withReplaceProof()));
        p.addProofByProvider(p256(), o());
        assertEquals(2, ((List<?>) p.extractField("proof")).size());
        p.verify(o());

        Proof bad = externalProof(OTHER, "authentication");
        bad.setProofValue(Multibase.encodeBase58Btc(new byte[64]));
        p.addCustomProof(bad);
        assertThrows(Exception.class, () -> p.verify(o()));
        p.verify(o().withProofVerificationMethod(ISSUER + "#key-1"));
        refused("no proof", () -> p.verify(o().withProofVerificationMethod("did:x#key-1")));
    }

    // README "do not copy": the signer must be the holder, proving authentication
    @Test
    void signerMustBeHolder() throws Exception {
        JSONPresentation forged = JSONPresentation.create(contents(SECP));
        forged.addProofByProvider(p256(), o().withVerificationMethodKey(ISSUER + "#key-1"));
        refused("no verified proof is by the holder", () -> forged.verify(o()));

        // the holder's key, but a proof that only claims assertionMethod
        JSONPresentation assertion = JSONPresentation.create(contents(ISSUER));
        Proof p = externalProof(ISSUER, "assertionMethod");
        p.setProofValue(Multibase.encodeBase58Btc(
                p256().sign(assertion.createProofSigning(assertion.getSigningInput(), p))));
        assertion.addCustomProof(p);
        refused("with proofPurpose authentication", () -> assertion.verify(o()));

        // a co-signature beside the holder's proof is fine
        JSONPresentation both = signedJson(contents(ISSUER), o());
        both.addProofByProvider(otherP256(), o().withVerificationMethodKey(OTHER + "#key-1"));
        both.verify(o());
        refused("no verified proof is by the holder",
                () -> both.verify(o().withProofVerificationMethod(OTHER + "#key-1")));
    }

    private static Proof external(JSONPresentation p, SignerProvider signer, String challenge, String domain)
            throws Exception {
        Proof proof = externalProof(ISSUER, "authentication");
        proof.setChallenge(challenge);
        proof.setDomain(domain);
        proof.setProofValue(Multibase.encodeBase58Btc(
                signer.sign(p.createProofSigning(p.getSigningInput(), proof))));
        return proof;
    }

    // VP-095, VP-096, VP-097, VP-098, VP-099, VP-100, VP-101, VP-102
    @Test
    void jsonExternalProof() throws Exception {
        JSONPresentation p = JSONPresentation.create(contents(ISSUER));
        p.addCustomProof(external(p, p256(), "n", "d"));
        assertEquals("n", proof(p).get("challenge"));
        assertEquals("d", proof(p).get("domain"));
        assertTrue(((String) proof(p).get("proofValue")).startsWith("z"));
        p.verify(o().withExpectedChallenge("n").withExpectedDomain("d"));

        JSONPresentation x = JSONPresentation.create(contents(ISSUER));
        for (String value : new String[] {"deadbeef", ""}) {
            Proof bad = externalProof(ISSUER, "authentication");
            bad.setProofValue(value);
            refused("base58btc", () -> x.addCustomProof(bad));
        }
        assertThrows(IllegalArgumentException.class, () -> x.addCustomProof(null));
        Proof good = external(x, p256(), "n", "d");
        for (PresentationOptions refusedOptions : List.of(o().withChallenge("n"), o().withDomain("d"),
                o().withVerificationMethodKey("key-1"))) {
            refused("set proof.challenge", () -> x.addCustomProof(good, refusedOptions));
        }
        good.setChallenge("swapped");
        refused("does not verify", () -> x.addCustomProof(good, o().withVerifyProof()));
        good.setChallenge("n");
        good.setDomain("swapped");
        refused("does not verify", () -> x.addCustomProof(good, o().withVerifyProof()));
        assertNull(x.extractField("proof"));
        good.setDomain("d");
        x.addCustomProof(good, o().withVerifyProof());
        x.verify(o());

        JSONPresentation unchecked = JSONPresentation.create(contents(ISSUER));
        unchecked.addCustomProof(external(unchecked, otherP256(), null, null));
        assertThrows(Exception.class, () -> unchecked.verify(o()));
    }

    // VP-103, VP-104, VP-105, VP-106, VP-107, VP-108, VP-109, VP-110, VP-113
    @Test
    void proofVerification() throws Exception {
        refused("no proof", () -> JSONPresentation.create(contents(ISSUER)).verify(o()));
        for (Presentation p : unsignedTokens(ISSUER)) {
            refused("presentation is not signed", () -> p.verify(o()));
        }
        DIDDocument assertionOnly = ParityFixtures.p256Doc(ISSUER);
        assertionOnly.setAuthentication(List.of());
        String honest = "{" + VP_HEAD + "}";
        refused("not granted purpose 'authentication'", () -> JOSEPresentation.parse(vpToken("vp+jwt", honest))
                .verify(new PresentationOptions().withResolver(ParityFixtures.resolver(assertionOnly))));
        JOSEPresentation.parse(vpToken("vp+jwt", honest)).verify(o());
        refused("names no signer", () -> JOSEPresentation.parse(vpToken("vp+jwt", "{" + VP_HEAD.replace(
                "\"holder\":\"did:example:issuer\"", "\"issuer\":\"did:example:issuer\"") + "}")).verify(o()));
        // holder names the victim, the key is the attacker's
        refused("not found in DID", () -> JOSEPresentation
                .parse(vpToken("vp+jwt", "{" + VP_HEAD.replace("did:example:issuer", SECP) + "}")).verify(o()));

        String jwt = signedJwt(contents(ISSUER), o().withDomain("d")).serialize();
        String[] parts = jwt.split("\\.");
        String swapped = parts[0] + "." + b64(segment(jwt, 1).replace("\"aud\":\"d\"", "\"aud\":\"e\"")) + "."
                + parts[2];
        refused("signature verification failed", () -> JWTPresentation.parse(swapped).verify(o()));

        long now = Instant.now().getEpochSecond();
        for (String claim : new String[] {"\"exp\":" + (now - 60), "\"nbf\":" + (now + 3600)}) {
            JOSEPresentation expired = JOSEPresentation.parse(vpToken("vp+jwt", "{" + VP_HEAD + "," + claim + "}"));
            refused("signature", () -> expired.verify(o()));
        }
        Map<String, Object> rawKey = map(new String(signedJson(contents(ISSUER), o()).getContents()));
        @SuppressWarnings("unchecked")
        Map<String, Object> proof = (Map<String, Object>) rawKey.get("proof");
        proof.put("verificationMethod", "04abcd");
        refused("is not a DID URL", () -> JSONPresentation.parse(CaseKit.bytes(rawKey)).verify(o()));
    }

    // VP-111: JsonWebSignature2020 RSA, verify only
    @Test
    void jws2020Rsa() throws Exception {
        refused("unsupported key kind", // DI-100
                () -> JSONPresentation.create(contents(RSA)).addProofByProvider(p256(), o()));
        JSONPresentation p = JSONPresentation.create(contents(RSA));
        String header = b64("{\"alg\":\"RS256\",\"b64\":false,\"crit\":[\"b64\"]}");
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(RSA_KEY.getPrivate());
        s.update((header + ".").getBytes(StandardCharsets.US_ASCII));
        s.update(p.getPresentationData().canonicalize());
        Proof proof = new Proof();
        proof.setType("JsonWebSignature2020");
        proof.setCreated("2026-01-01T00:00:00Z");
        proof.setVerificationMethod(RSA + "#key-1");
        proof.setProofPurpose("authentication");
        proof.setJws(header + ".." + b64(s.sign()));
        p.addCustomProof(proof);
        p.verify(o());
    }

    // VP-112: legacy hex proof, fixture from Go, with its embedded credential
    @Test
    void legacyHex() throws Exception {
        byte[] fixture;
        try (var in = VpCasesTest.class.getResourceAsStream("/go-vcvp/legacy-hex-vp.json")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            fixture = in.readAllBytes();
        }
        List<DIDDocument> docs = new ArrayList<>();
        for (String did : new String[] {"did:example:legacy-holder", "did:example:legacy-issuer"}) {
            VerificationMethodEntry vm = new VerificationMethodEntry();
            vm.setId(did + "#key-1");
            vm.setType("EcdsaSecp256k1VerificationKey2019");
            vm.setPublicKeyHex("04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37"
                    + "284636c7cf6bfbaaa0d131f950cecc43110ac5510cad");
            docs.add(doc(did, vm));
        }
        JSONPresentation.parse(fixture, new PresentationOptions()
                .withResolver(ParityFixtures.resolver(docs.toArray(DIDDocument[]::new)))
                .withVerifyProof().withVCValidation());
    }

    // VP-116, VP-117, VP-118, VP-119, VP-120, VP-121, VP-122, VP-123, VP-127, VP-128, VP-129, VP-130
    @Test
    void challengeAndDomain() throws Exception {
        for (Presentation p : threeForms(contents(ISSUER), "n", "d")) {
            Presentation back = PresentationParser.parsePresentation(CaseKit.bytes(p.serialize()), o());
            back.verify(o().withExpectedChallenge("n").withExpectedDomain("d"));
            back.verify(o());
            back.verify(o().withExpectedChallenge("").withExpectedDomain(""));
            refused("does not match expected", () -> back.verify(o().withExpectedChallenge("x")));
            refused("does not match expected", () -> back.verify(o().withExpectedDomain("x")));
            // expected values alone turn verification on at parse
            refused("does not match expected", () -> PresentationParser
                    .parsePresentation(CaseKit.bytes(p.serialize()), o().withExpectedDomain("x")));
            assertThrows(AudienceUnboundException.class, () -> back.verify(o().withRequireAudience()));
            back.verify(o().withRequireAudience().withExpectedDomain("d"));
            refused("does not match expected",
                    () -> back.verify(o().withRequireAudience().withExpectedDomain("x")));
        }
        for (Presentation p : threeForms(contents(ISSUER), null, null)) {
            refused("does not match expected", () -> p.verify(o().withExpectedChallenge("n")));
            refused("does not match expected", () -> p.verify(o().withExpectedDomain("d")));
            refused("does not match expected",
                    () -> p.verify(o().withRequireAudience().withExpectedDomain("d")));
            assertThrows(AudienceUnboundException.class, () -> p.verify(o().withRequireAudience()));
        }
        refused("no proof", () -> JSONPresentation.parse(JSONPresentation.create(contents(ISSUER)).getContents(),
                o().withExpectedChallenge("n")));
    }

    // VP-124, VP-125, VP-126
    @Test
    void domainSetsAndSeveralProofs() throws Exception {
        JSONPresentation set = JSONPresentation.create(contents(ISSUER));
        Proof proof = externalProof(ISSUER, "authentication");
        proof.setDomain(List.of("a", "b"));
        proof.setProofValue(Multibase.encodeBase58Btc(
                p256().sign(set.createProofSigning(set.getSigningInput(), proof))));
        set.addCustomProof(proof);
        set.verify(o().withExpectedDomain("a"));
        set.verify(o().withExpectedDomain("b"));
        refused("does not match expected", () -> set.verify(o().withExpectedDomain("c")));

        assertTrue(PresentationAudience.audContains(List.of(1, "d"), "d"));
        assertFalse(PresentationAudience.audContains(List.of(1), "d"));
        assertFalse(PresentationAudience.audContains(7, "7"));
        assertFalse(PresentationAudience.audContains(Map.of("d", "d"), "d"));

        JSONPresentation two = signedJson(contents(ISSUER), o().withChallenge("n"));
        two.addProofByProvider(otherP256(), o().withVerificationMethodKey(OTHER + "#key-1").withChallenge("m"));
        refused("does not match expected", () -> two.verify(o().withExpectedChallenge("n")));
        two.verify(o().withExpectedChallenge("n").withProofVerificationMethod(ISSUER + "#key-1"));
    }

    // VP-131, VP-132, VP-133, VP-134, VP-135, VP-136, VP-137, VP-138, VP-139, VP-140
    @Test
    void validityWindow() throws Exception {
        long now = Instant.now().getEpochSecond();
        PresentationOptions check = o().withCheckExpiration();
        for (Object[] claim : new Object[][] {{"\"exp\":" + (now - 60), "expired"},
                {"\"nbf\":" + (now + 3600), "not valid before"}}) {
            String token = vpToken("JWT", "{" + claim[0] + ",\"vp\":{" + VP_HEAD + "}}");
            JWTPresentation.parse(token).verify(o());
            refused((String) claim[1], () -> JWTPresentation.parse(token, check));
        }
        JWTPresentation.parse(vpToken("JWT", "{\"exp\":" + (now + 60) + ",\"nbf\":" + (now - 60) + ",\"vp\":{"
                + VP_HEAD + "}}"), check);

        PresentationContents near = contents(ISSUER);
        near.setValidFrom(Instant.now().plusSeconds(5));
        PresentationContents far = contents(ISSUER);
        far.setValidFrom(Instant.now().plusSeconds(60));
        PresentationContents past = contents(ISSUER);
        past.setValidUntil(Instant.now().minusSeconds(5));
        for (Presentation p : unsignedTokens(ISSUER)) {
            boolean jose = p instanceof JOSEPresentation;
            Presentation n = jose ? JOSEPresentation.create(near, o()) : JWTPresentation.create(near, o());
            Presentation f = jose ? JOSEPresentation.create(far, o()) : JWTPresentation.create(far, o());
            Presentation old = jose ? JOSEPresentation.create(past, o()) : JWTPresentation.create(past, o());
            for (Presentation x : List.of(n, f, old)) {
                provide(x, p256(), o());
            }
            n.verify(o());
            refused("not valid yet", () -> n.verify(o().withCheckExpiration()));
            n.verify(o().withCheckExpiration().withLeeway(Duration.ofSeconds(30)));
            refused("not valid yet", () -> f.verify(o().withCheckExpiration().withLeeway(Duration.ofSeconds(30))));
            refused("expired", () -> old.verify(o().withCheckExpiration()));
            // vp+jwt carries no exp, VC 1.1 JWT does; leeway covers both
            old.verify(o().withCheckExpiration().withLeeway(Duration.ofSeconds(30)));
        }
        assertEquals(0, o().withLeeway(Duration.ofSeconds(-30)).getClockSkewLeewayMs());
        for (String bad : new String[] {"5", "null", "\"yesterday\""}) {
            refused("failed to parse validUntil", () -> JSONPresentation.parse(
                    CaseKit.bytes("{\"validUntil\":" + bad + "}"), o().withCheckExpiration()));
        }
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] presentationWith(String vcs, String extra) {
        return utf8("{\"@context\":[\"" + V2 + "\"],\"type\":\"VerifiablePresentation\""
                + (vcs == null ? "" : ",\"verifiableCredential\":" + vcs) + extra + "}");
    }

    private static void validate(byte[] raw, PresentationOptions opts) throws Exception {
        JSONPresentation.parse(raw, opts);
    }

    // VP-141, VP-142, VP-143, VP-144, VP-145, VP-146, VP-147, VP-148, VP-149, VP-150, VP-151
    @Test
    void embeddedCredentials() throws Exception {
        String good = new String(jsonVc().getContents(), StandardCharsets.UTF_8);
        String tampered = good.replace("Alice", "Mallory");
        validate(presentationWith("[" + tampered + "]", ""), o());
        validate(presentationWith("[" + good + "]", ""), o().withVCValidation());
        validate(presentationWith(good, ""), o().withVCValidation());
        refused("failed to verify credential at index 0",
                () -> validate(presentationWith("[" + tampered + "]", ""), o().withVCValidation()));
        refused("credentialSchema is required", () -> validate(presentationWith(good, ""),
                o().withVCValidation(new CredentialOptions().withSchemaValidation())));
        refused("not found", () -> validate(presentationWith(good, ""),
                o().withVCValidation(new CredentialOptions().withResolver(ParityFixtures.resolver()))));

        JOSECredential late = JOSECredential.create(lateContents(), CaseKit.opts());
        late.addProofByProvider(p256(), CaseKit.opts());
        byte[] vp = presentationWith("[\"" + late.serialize() + "\"]", "");
        CredentialOptions expiry = new CredentialOptions().withCheckExpiration();
        refused("not valid yet", () -> validate(vp, o().withVCValidation(expiry)));
        validate(vp, o().withLeeway(Duration.ofMinutes(5)).withVCValidation(expiry));
        refused("not valid yet", () -> validate(vp, o().withLeeway(Duration.ofMinutes(5))
                .withVCValidation(new CredentialOptions().withCheckExpiration().withLeewayMs(0))));

        for (String none : new String[] {null, "[]"}) {
            refused("credential input is nil",
                    () -> validate(presentationWith(none, ""), o().withVCValidation()));
        }
        refused("credential at index 1 is nil",
                () -> validate(presentationWith("[" + good + ",null]", ""), o().withVCValidation()));
        refused("failed to parse credential at index 0",
                () -> validate(presentationWith("[\"junk\"]", ""), o().withVCValidation()));
        for (String bad : new String[] {"{\"verifiableCredential\":" + good + "}",
                "{\"type\":5,\"verifiableCredential\":" + good + "}",
                "{\"type\":\"x\",\"@context\":[1],\"verifiableCredential\":" + good + "}",
                "{\"type\":\"x\",\"validFrom\":\"soon\",\"verifiableCredential\":" + good + "}"}) {
            refused("failed to parse presentation contents",
                    () -> validate(utf8(bad), o().withVCValidation()));
        }
    }

    private static CredentialContents lateContents() {
        CredentialContents c = ParityFixtures.contents(ISSUER);
        c.setValidFrom(Instant.now().plusSeconds(60));
        return c;
    }

    // VP-153, VP-154, VP-155, VP-156, VP-157, VP-A01
    @Test
    void accessorsAndDefaults() throws Exception {
        JSONPresentation p = JSONPresentation.parse(CaseKit.bytes("{\"a\":{\"b\":1},\"l\":[{\"id\":2}]}"));
        assertEquals(1, p.extractField("a.b"));
        assertNull(p.extractField("a.c"));
        assertNull(p.extractField("a.b.c"));
        assertNull(p.extractField("l.0.id"));
        assertEquals(List.of("JSON", "JWT", "JOSE"), List.of(p.getType(),
                JWTPresentation.create(contents(ISSUER), o()).getType(),
                JOSEPresentation.create(contents(ISSUER), o()).getType()));
        assertInstanceOf(VerificationMethodResolver.class,
                new PresentationOptions().withBaseURL("http://x").effectiveResolver());
        assertNull(new PresentationOptions().withVerificationMethodKey("").getVerificationMethodKey());
        for (String key : new String[] {"key-2", "#key-2", MIXED + "#key-2"}) {
            assertEquals(MIXED + "#key-2", ResolveVmUrl.normalizeVerificationMethodURL(MIXED, key));
            JWTPresentation jwt = JWTPresentation.create(contents(MIXED), o().withVerificationMethodKey(key));
            assertTrue(segment(jwt.serialize(), 0).contains(MIXED + "#key-2"));
        }
        PresentationConfig.init("http://vp.example");
        PresentationConfig.init("");
        PresentationConfig.init(null);
        assertEquals("http://vp.example", PresentationConfig.getBaseURL());
        PresentationConfig.init(com.pila.credential.vc.CredentialConfig.DEFAULT_BASE_URL);
    }
}
