package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.digitalcredential.typemeta.TypeMetadata;
import com.pila.credential.digitalcredential.typemeta.TypeMetadataException;
import com.pila.credential.digitalcredential.typemeta.TypeRef;
import com.pila.credential.digitalcredential.typemeta.TypeResolver;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JoseException.Code;
import com.pila.credential.jose.Jwk;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.JwsSigner;
import com.pila.credential.jose.SdJwt;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.pila.credential.digitalcredential.VcSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** DC-A01..A04: DC-001..059. */
class IssuePresentTest {
    private static String hex(String s) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes()));
    }

    private static Map<String, Object> payload(SdJwtVc c) throws Exception {
        return Jose.decodeJsonObject(Jws.unverifiedPayload(SdJwt.split(c.serialize()).issuerJwt()));
    }

    @Test // DC-001..005
    void parseSerializeHash() throws Exception {
        SdJwtVc c = issue(full());
        String s = c.serialize();
        String jwt = s.substring(0, s.indexOf('~'));
        assertEquals(s, SdJwtVc.parse(s).serialize());
        assertEquals(hex(jwt), c.hash());
        SdJwtVc kb = present(c, binding(), path("given_name"));
        assertEquals(c.hash(), SdJwtVc.parse(kb.serialize()).hash());
        // S replaced by n-S gives another hash
        byte[] sig = Jose.decodeSegment(jwt.split("\\.")[2]);
        BigInteger n = new BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
        byte[] other = sig.clone();
        System.arraycopy(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32,
                n.subtract(new BigInteger(1, java.util.Arrays.copyOfRange(sig, 32, 64)))), 0, other, 32, 32);
        String twin = jwt.substring(0, jwt.lastIndexOf('.') + 1) + Jose.encodeSegment(other) + "~";
        assertNotEquals(c.hash(), SdJwtVc.parse(twin).hash());
        for (String bad : List.of("", "a.b.c", "a.b.c~" + "d".repeat(1 << 20) + "~")) {
            DcException e = rejects(DcException.Code.MALFORMED, () -> SdJwtVc.parse(bad));
            assertTrue(((JoseException) e.getCause()).is(Code.MALFORMED));
        }
        StringBuilder many = new StringBuilder("a.b.c~");
        for (int i = 0; i < 1001; i++) {
            many.append(i).append('~');
        }
        rejects(DcException.Code.MALFORMED, () -> SdJwtVc.parse(many.toString()));
        SdJwtVc.parse("x.y.z~notbase64~"); // structure only
    }

    @Test // DC-006..011, DC-020, DC-024
    void issueOutput() throws Exception {
        IssueRequest r = request().holderKey(HOLDER.getPublic()).status(REF).issuedAt(NOW.plusMillis(999))
                .notBefore(NOW.plusMillis(1)).expiry(NOW.plusSeconds(60).plusMillis(999))
                .claims(map("sub", "s", "aka_vcts", List.of("urn:other"), "vct#integrity", "", "a", 1))
                .disclose(List.of(path("a"), path("iat"))).minDigests(4);
        SdJwtVc c = issue(r);
        assertTrue(c.serialize().endsWith("~"));
        Jws.Header h = Jws.unverifiedHeader(SdJwt.split(c.serialize()).issuerJwt());
        assertEquals(Map.of("alg", "ES256", "typ", "dc+sd-jwt", "kid", "k1"), h.members());
        Map<String, Object> p = payload(c);
        for (String name : List.of("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status")) {
            assertTrue(p.containsKey(name), name);
        }
        assertFalse(p.containsKey("iat"));
        assertFalse(((Map<?, ?>) p.get("cnf")).containsKey("_sd"));
        assertFalse(((Map<?, ?>) p.get("status")).containsKey("_sd"));
        assertEquals(1, ((List<?>) p.get("aka_vcts")).size());
        assertEquals("1700000000", p.get("nbf").toString());
        assertEquals("1700000060", p.get("exp").toString());
        assertEquals(Map.of("jwk", Jwk.fromPublicKey(HOLDER.getPublic())), p.get("cnf"));
        assertEquals("{\"status_list\":{\"idx\":7,\"uri\":\"https://status.example/lists/1\"}}", json(p.get("status")));
        assertTrue(names(c).contains("iat"));
        assertEquals(4, ((List<?>) p.get("_sd")).size());

        SdJwtVc noKid = SdJwtVc.issue(request(), SigningKey.of(ISSUER, ""));
        assertFalse(Jws.unverifiedHeader(SdJwt.split(noKid.serialize()).issuerJwt()).members().containsKey("kid"));
        issue(request().claims(map("sub", "s", "cnf", map("kid", "x"))));
        issue(request().claims(map("iat", 5, "nbf", 5.5, "exp", 6, "aud", List.of("a"))));
    }

    private static void refused(IssueRequest r) {
        fails(Code.INVALID_ARGUMENT, r::validate);
        fails(Code.INVALID_ARGUMENT, () -> issue(r));
    }

    @Test // DC-012..019, DC-021..023, DC-025..031
    void issueRefusals() throws Exception {
        full().validate();
        refused(new IssueRequest().issuer(ISS));
        refused(request().vct("\uD800"));
        refused(request().issuer("\uD800"));
        refused(request().issuer("not a:uri"));
        refused(request().claims(map("iss", "x")));
        refused(request().claims(map("vct", "x")));
        refused(request().issuedAt(NOW).claims(map("iat", 1)));
        refused(request().notBefore(NOW).claims(map("nbf", 1)));
        refused(request().expiry(NOW).claims(map("exp", 1)));
        refused(request().holderKey(HOLDER.getPublic()).claims(map("cnf", map("kid", "x"))));
        refused(request().status(REF).claims(map("status", map("x", 1))));
        for (String name : List.of("iat", "nbf", "exp")) {
            refused(request().claims(map(name, "2024-01-01T00:00:00Z")));
        }
        for (Object aka : List.of(List.of(), "x", List.of(1), List.of(""), List.of(VCT))) {
            refused(request().claims(map("aka_vcts", aka)));
        }
        List<Object> integrity = new ArrayList<>(List.of(1, List.of(), "md5-xx", "junk"));
        integrity.add(null);
        for (Object v : integrity) {
            refused(request().claims(map("vct#integrity", v)));
        }
        refused(request().claims(map("status", "x")));
        refused(request().claims(map("status", map("status_list", map("idx", BigInteger.TWO.pow(63), "uri", REF.uri())))));
        refused(request().claims(map("aud", 1)));
        refused(request().claims(map("aud", List.of(1))));
        refused(request().claims(map("cnf", "x")));
        refused(request().claims(map("sub", "s", "cnf", map("jwk", "x"))));
        refused(request().status(new StatusRef(REF.uri(), -1)));
        refused(request().status(new StatusRef("not a uri", 0)));
        for (String name : List.of("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status")) {
            refused(request().claims(map("a", 1)).disclose(List.of(path(name, "x"))));
        }
        refused(request().disclose(List.of(path("missing"))));
        refused(request().minDigests(1));
        refused(new IssueRequest().vct(VCT).holderKey(HOLDER.getPublic()));
        new IssueRequest().vct(VCT).holderKey(HOLDER.getPublic()).claims(map("sub", "s")).validate();
        refused(request().claims(map("sub", "s", "cnf", map("kid", "k", "_sd", 1))));
        Object deep = "x";
        for (int i = 0; i < 64; i++) {
            deep = List.of(deep);
        }
        JoseException e = fails(Code.INVALID_ARGUMENT, request().claims(map("a", deep))::validate);
        assertFalse(e.is(Code.MALFORMED));
    }

    @Test // DC-012, DC-032..034
    void keysAndSigner() throws Exception {
        fails(Code.UNSUPPORTED_KEY, () -> issue(request().holderKey(generate("secp384r1").getPublic()).claims(map("sub", "s"))));
        AtomicInteger calls = new AtomicInteger();
        JwsSigner counting = JwsSigner.digest("ES256", d -> {
            calls.incrementAndGet();
            return new byte[64];
        });
        SigningKey key = new SigningKey(counting, ISSUER.getPublic(), "k1");
        request().validate();
        fails(Code.INVALID_ARGUMENT, () -> SdJwtVc.issue(request().minDigests(1), key));
        assertEquals(0, calls.get());
        fails(Code.SELF_CHECK, () -> SdJwtVc.issue(request(), key));
        fails(Code.SIGNER_FAILED, () -> SdJwtVc.issue(request(), new SigningKey(JwsSigner.digest("ES256", d -> {
            throw new java.io.IOException("kms down");
        }), ISSUER.getPublic(), "k1")));
        fails(Code.ALG_KEY_MISMATCH, () -> SdJwtVc.issue(request(),
                new SigningKey(signer(generate("secp256k1")), ISSUER.getPublic(), "k1")));
        SdJwtVc big = issue(request().claims(map("a", "x".repeat(1 << 20))));
        fails(Code.MALFORMED, () -> present(big, null));
    }

    private static final String META = "{\"vct\":\"urn:example:pid\",\"claims\":[{\"path\":[\"given_name\"],"
            + "\"mandatory\":true,\"sd\":\"always\"}]}";

    @Test // DC-035..037
    void typeMetadataAtIssuance() throws Exception {
        TypeMetadata m = TypeMetadata.load(TypeResolver.statics(META.getBytes(StandardCharsets.UTF_8)),
                new TypeRef(VCT, ""));
        for (IssueRequest r : List.of(request().typeMetadata(m), request().typeMetadata(m).claims(map("given_name", "A")))) {
            JoseException e = fails(Code.INVALID_ARGUMENT, r::validate);
            assertEquals(TypeMetadataException.Kind.VIOLATED, ((TypeMetadataException) e.getCause()).kind());
        }
        IssueRequest ok = request().typeMetadata(m).claims(map("given_name", "A", "list", List.of(1, 2)))
                .disclose(List.of(path("given_name"))).minDigests(3);
        assertEquals(2, ((List<?>) payload(issue(ok)).get("list")).size());
        for (IssueRequest r : List.of(ok.vct("urn:other"),
                request().typeMetadata(m).claims(map("vct#integrity", TypeMetadata.integrity(new byte[0]))))) {
            assertNull(fails(Code.INVALID_ARGUMENT, r::validate).getCause());
        }
    }

    private static SdJwtVc figure24() throws Exception {
        return SdJwtVc.parse(resource("draft19-fig24.txt"));
    }

    @Test // DC-038..040, DC-045, DC-047
    void presentFigure24() throws Exception {
        SdJwtVc c = figure24();
        String jwt = c.serialize().substring(0, c.serialize().indexOf('~'));
        assertEquals(List.of("18", "age_equal_or_over"), names(present(c, null, path("age_equal_or_over", "18"))));
        assertEquals(jwt + "~", present(c, null).serialize());
        assertEquals(List.of("given_name"), names(present(c, null, path("given_name"), path("given_name"))));
        assertEquals(List.of("nationalities"), names(present(c, null, path("nationalities", null))));
        assertEquals(List.of("locality", "address"), names(present(c, null, path("address", "locality"))));
        assertEquals(List.of("address"), names(present(c, null, path("address")))); // never descendants
        for (List<Object> p : List.of(path(), path("family_name_birth"), path("nationalities", null, "x"),
                path("age_equal_or_over", null), path("nationalities", 5), path("nationalities", -1),
                path("nationalities", 1.0), path("address", 0), path("nationalities", 0, "x"))) {
            assertFalse(fails(Code.INVALID_ARGUMENT, () -> present(c, null, p)).is(Code.MALFORMED), p.toString());
        }
    }

    @Test // DC-041..044, DC-046
    void presentArrays() throws Exception {
        SdJwtVc c = issue(request().claims(map("nationalities", List.of("VN", "FR", "US"),
                "degrees", List.of(map("type", "BSc"), map("name", "HU")),
                "mixed", List.of(map("type", "BSc"), "BA", List.of("MSc"))))
                .disclose(List.of(path("nationalities"), path("nationalities", 0), path("nationalities", 1),
                        path("nationalities", 2), path("degrees", 0), path("degrees", 1))));
        assertEquals(4, names(present(c, null, path("nationalities", null))).size());
        assertEquals(1, names(present(c, null, path("nationalities"))).size());
        assertEquals(1, names(present(c, null, path("degrees", null, "type"))).size());
        List<String> values = List.of("VN", "FR", "US");
        for (int i = 0; i < 3; i++) {
            List<Object> sent = new ArrayList<>();
            for (String d : SdJwt.split(present(c, null, path("nationalities", i)).serialize()).disclosures()) {
                SdJwt.Disclosure x = SdJwt.parseDisclosure(d);
                if (x.arrayElement()) {
                    sent.add(x.value());
                }
            }
            assertEquals(List.of(values.get(i)), sent);
        }
        for (List<Object> p : List.of(path("mixed", null, "type"), path("mixed", null, null), path("mixed", null, 0))) {
            fails(Code.INVALID_ARGUMENT, () -> present(c, null, p));
        }
    }

    @Test // DC-048..052
    void presentKeyBinding() throws Exception {
        SdJwtVc c = issue(full());
        assertTrue(present(c, null, path("given_name")).serialize().endsWith("~"));
        SdJwtVc bound = present(c, binding(), path("given_name"));
        SdJwt.Parts parts = SdJwt.split(bound.serialize());
        String sdJwt = bound.serialize().substring(0, bound.serialize().length() - parts.kbJwt().length());
        assertEquals(SdJwt.sdHash(sdJwt),
                Jose.decodeJsonObject(Jws.unverifiedPayload(parts.kbJwt())).get("sd_hash"));
        fails(Code.MALFORMED, () -> present(bound, null));
        fails(Code.SELF_CHECK, () -> present(c,
                new SdJwtVc.KeyBinding(signer(generate("secp256r1")), "aud", "n", NOW, null)));
        fails(Code.INVALID_ARGUMENT, () -> present(c, new SdJwtVc.KeyBinding(signer(HOLDER), "", "n", NOW, null)));
        fails(Code.INVALID_ARGUMENT, () -> present(c,
                new SdJwtVc.KeyBinding(signer(HOLDER), "aud", "n", NOW, Map.of("sd_hash", "x"))));
    }

    @Test // DC-053..059
    void presentCnf() throws Exception {
        fails(Code.INVALID_ARGUMENT, () -> present(issue(request()), binding()));
        fails(Code.KEY_BINDING_UNSUPPORTED, () -> present(raw("cnf", map("kid", "x")), binding()));
        JoseException okp = fails(Code.KEY_BINDING_UNSUPPORTED, () -> present(
                raw("cnf", map("jwk", map("kty", "OKP", "crv", "Ed25519", "x", "AA"))), binding()));
        assertTrue(okp.is(Code.UNSUPPORTED_KEY));
        Map<String, Object> jwk = Jwk.fromPublicKey(HOLDER.getPublic());
        for (String other : List.of("jku", "jwe")) {
            fails(Code.MALFORMED, () -> present(raw("cnf", map("jwk", jwk, other, "x")), binding()));
        }
        for (Object cnf : List.of(map("jwk", map("kty", "oct", "k", "AA")), "x", map("jwk", "x"),
                map("jwk", map("kty", "EC", "crv", "P-256", "x", jwk.get("x"), "y", jwk.get("x"))))) {
            JoseException e = fails(Code.MALFORMED, () -> present(raw("cnf", cnf), binding()));
            assertTrue(e.is(Code.BAD_JWK));
        }
        String hidden = disclosure("[\"s\",\"kid\",\"x\"]");
        SdJwtVc concealed = token("dc+sd-jwt", json(map("iss", ISS, "vct", VCT, "cnf",
                map("jwk", jwk, "_sd", List.of(SdJwt.sdHash(hidden))))), hidden);
        JoseException e = fails(Code.MALFORMED, () -> present(concealed, binding()));
        assertFalse(e.is(Code.BAD_JWK) || e.is(Code.KEY_BINDING_UNSUPPORTED));
        for (String header : List.of("{\"alg\":\"ES256\",\"crit\":[\"x\"]}", "{\"alg\":\"ES256\",\"b64\":false}")) {
            SdJwtVc ext = SdJwtVc.parse(disclosure(header) + ".e30.AA~");
            fails(Code.UNSUPPORTED_HEADER, () -> present(ext, null));
        }
    }
}
