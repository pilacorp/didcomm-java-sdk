package com.pila.credential.digitalcredential;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.IssuerNotSupportedException;
import com.pila.credential.digitalcredential.issuerkey.NoUsableKeyException;
import com.pila.credential.digitalcredential.issuermeta.IssuerMetadataResolver;
import com.pila.credential.digitalcredential.statuslist.StatusChecker;
import com.pila.credential.digitalcredential.statuslist.StatusList;
import com.pila.credential.digitalcredential.statuslist.StatusListChecker;
import com.pila.credential.digitalcredential.statuslist.StatusListException;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.digitalcredential.typemeta.TypeMetadataException;
import com.pila.credential.digitalcredential.typemeta.TypeResolver;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jwk;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.SdJwt;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.pila.credential.digitalcredential.DcException.Code.*;
import static com.pila.credential.digitalcredential.VcSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** DC-A05..A14: DC-060..160. */
class VerifyTest {
    private static final String ISS19 = "https://example.com/issuer";

    private static Map<String, Object> jwk19() {
        return map("kty", "EC", "crv", "P-256", "x", "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
                "y", "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8");
    }

    private static IssuerKeyResolver draft19() throws Exception {
        IssuerKey key = new IssuerKey("doc-signer-05-25-2022", Jwk.toPublicKey(jwk19()));
        return iss -> iss.equals(ISS19) ? List.of(key) : List.of();
    }

    private static VerifyOptions at19() {
        return VerifyOptions.create().now(Instant.ofEpochSecond(1788209978)).audience("https://example.com/verifier")
                .nonce("1234567890");
    }

    @Test // DC-060, DC-061, DC-075, DC-083, DC-084, DC-110, DC-111
    void draft19Examples() throws Exception {
        SdJwtVc fig8 = SdJwtVc.parse(resource("draft19-fig8.txt"));
        VerificationResult r = fig8.verify(draft19(), at19());
        assertEquals(json(Jose.decodeJsonObject(("{\"iss\":\"https://example.com/issuer\",\"iat\":1683000000,"
                + "\"exp\":1883000000,\"vct\":\"https://credentials.example.com/identity_credential\",\"cnf\":{\"jwk\":"
                + "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc\","
                + "\"y\":\"ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ\"}},\"is_over_65\":true,\"address\":"
                + "{\"street_address\":\"123 Main St\",\"locality\":\"Anytown\",\"region\":\"Anystate\","
                + "\"country\":\"US\"}}").getBytes())), json(r.claims()));
        assertTrue(r.keyBound());
        assertNull(r.status());
        assertFalse(r.statusSkipped());
        assertEquals(ISS19, r.issuer());
        assertEquals("https://credentials.example.com/identity_credential", r.vct());
        assertEquals(List.of(), r.akaVcts());
        assertEquals("1234567890", r.keyBindingClaims().get("nonce"));
        fig8.verify(draft19(), at19().acceptedIssuers("https://other.example", ISS19));

        String meta = json(map("issuer", ISS19, "jwks",
                map("keys", List.of(map("kid", "doc-signer-05-25-2022", "kty", "EC", "crv", "P-256",
                        "x", jwk19().get("x"), "y", jwk19().get("y"))))));
        String url = "https://example.com/.well-known/jwt-vc-issuer/issuer";
        FakeWeb web = new FakeWeb().json(url, meta);
        fig8.verify(new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null, null, web, false)), at19());
        FakeWeb http = new FakeWeb().redirect(url, "http://example.com/x");
        DcException e = rejects(ISSUER_KEY_UNAVAILABLE, () -> fig8.verify(
                new IssuerMetadataResolver(new IssuerMetadataResolver.Config(null, null, http, false)), at19()));
        assertEquals(BoundedHttp.Kind.REDIRECT_TARGET_NOT_ALLOWED, ((BoundedHttp.Failure) e.getCause()).kind());

        VerifyOptions notRequired = at19().keyBinding(VerifyOptions.KeyBindingMode.NOT_REQUIRED);
        rejects(KB_UNEXPECTED, () -> fig8.verify(draft19(), notRequired));
        VerificationResult ignored = fig8.verify(draft19(),
                at19().keyBinding(VerifyOptions.KeyBindingMode.NOT_REQUIRED).ignoreUncheckedKbJwt());
        assertFalse(ignored.keyBound());
        assertNull(ignored.keyBindingClaims());
        // Figure 10: no kid and no cnf
        SdJwtVc fig10 = SdJwtVc.parse(resource("draft19-fig10.txt"));
        assertFalse(fig10.verify(draft19(), VerifyOptions.create().now(Instant.ofEpochSecond(1788209978))).keyBound());
    }

    @Test // DC-062, DC-108 and interop: what Go v1.14.1 issued and presented
    void endToEndAndGo() throws Exception {
        VerificationResult r = verify(present(issue(full()), binding(), path("given_name")), options());
        assertEquals("An", r.claims().get("given_name"));
        assertFalse(r.claims().containsKey("address"));
        assertTrue(r.keyBound());
        assertFalse(verify(issue(request()), VerifyOptions.create()).keyBound());

        String[] go = resource("go-interop.txt").split("\n");
        @SuppressWarnings("unchecked")
        Map<String, Object> jwk = (Map<String, Object>) (Map<String, ?>) Jose.decodeJsonObject(go[3].getBytes());
        IssuerKeyResolver keys = iss -> List.of(new IssuerKey("k1", Jwk.toPublicKey(jwk)));
        FakeWeb web = new FakeWeb().put("https://status.example/lists/1", 200, go[2]);
        StatusListChecker checker = new StatusListChecker(
                new StatusListChecker.Config(keys, web, false, Duration.ofDays(36500), null, null));
        SdJwtVc pres = SdJwtVc.parse(go[1]);
        DcException e = rejects(SUSPENDED, () -> pres.verify(keys, options().status(checker)));
        assertNotNull(e);
        VerificationResult g = pres.verify(keys, options().status(checker).acceptedStatus(0, 2));
        assertEquals(2, g.status());
        assertEquals("{\"locality\":\"Hanoi\",\"n\":12345678901234567}", json(g.claims().get("address")));
        assertEquals(List.of("US"), ((List<?>) g.claims().get("nat")).subList(1, 2));
        SdJwtVc cred = SdJwtVc.parse(go[0]);
        assertEquals(go[4], cred.hash());
        rejects(KB_MISSING, () -> cred.verify(keys, options().withoutStatusCheck()));
        VerificationResult all = cred.verify(keys,
                options().withoutStatusCheck().keyBinding(VerifyOptions.KeyBindingMode.NOT_REQUIRED));
        assertEquals("Möbius <&>", all.claims().get("given_name"));
    }

    @Test // DC-063..074, DC-076
    void structureIssuerSignature() throws Exception {
        String payload = json(map("iss", ISS, "vct", VCT));
        for (String typ : List.of("vc+sd-jwt", "jwt", "")) {
            rejects(TYP_INVALID, () -> verify(token(typ, payload), options()));
        }
        verify(token("application/DC+SD-JWT", payload), options());
        String big = "k".repeat(30000);
        SdJwtVc dup = SdJwtVc.parse(disclosure("{\"" + big + "\":1,\"" + big + "\":2}") + ".e30.AA~");
        assertTrue(rejects(MALFORMED, () -> verify(dup, options())).getMessage().length() < 1024);
        for (String ext : List.of("\"crit\":[\"x\"]", "\"b64\":false")) {
            rejects(MALFORMED, () -> verify(SdJwtVc.parse(
                    disclosure("{\"alg\":\"ES256\",\"typ\":\"dc+sd-jwt\"," + ext + "}") + ".e30.AA~"), options()));
        }
        rejects(ALG_NOT_ALLOWED, () -> verify(SdJwtVc.parse(
                disclosure("{\"alg\":\"none\",\"typ\":\"dc+sd-jwt\",\"kid\":\"k1\"}") + "." + disclosure(payload)
                        + ".AA~"), options()));
        SdJwtVc ok = token("dc+sd-jwt", payload);
        rejects(ALG_NOT_ALLOWED, () -> verify(ok, options().allowedAlgs("ES256K")));
        String[] p = ok.serialize().replace("~", "").split("\\.");
        byte[] sig = Jose.decodeSegment(p[2]);
        sig[3] ^= 1;
        rejects(SIGNATURE_INVALID, () -> verify(SdJwtVc.parse(p[0] + "." + p[1] + "." + Jose.encodeSegment(sig) + "~"),
                options()));
        String dupClaim = "{\"iss\":\"" + ISS + "\",\"vct\":\"a\",\"vct\":\"b\"}";
        rejects(SIGNATURE_INVALID,
                () -> verify(SdJwtVc.parse(p[0] + "." + disclosure(dupClaim) + "." + p[2] + "~"), options()));
        rejects(MALFORMED, () -> verify(token("dc+sd-jwt", dupClaim), options()));
        rejects(MALFORMED, () -> verify(raw("iss", 1), options()));
        IssuerKeyResolver never = iss -> {
            throw new AssertionError("resolver asked");
        };
        rejects(MALFORMED, () -> raw("iss", "https://exämple.com").verify(never, options()));
        for (String iss : List.of("https:///x", "https:x")) {
            assertEquals(iss, verify(raw("iss", iss), options()).issuer());
        }
        List<String> asked = new ArrayList<>();
        VerificationResult noIss = raw("iss", null).verify(x -> {
            asked.add(x);
            return ISSUERS.keys(x);
        }, options());
        assertEquals(List.of(""), asked);
        assertEquals("", noIss.issuer());
        for (String other : List.of(ISS + "/", ISS.toUpperCase())) {
            rejects(ISSUER_NOT_ACCEPTED, () -> ok.verify(never, options().acceptedIssuers(other)));
        }
    }

    private static IssuerKeyResolver throwing(Exception e) {
        return iss -> {
            throw e;
        };
    }

    @Test // DC-077..082
    void resolverOutcomes() throws Exception {
        SdJwtVc c = issue(request());
        Exception no = new IssuerNotSupportedException("x");
        assertSame(no, rejects(ISSUER_NOT_SUPPORTED, () -> c.verify(throwing(no), options())).getCause());
        Thread.currentThread().interrupt(); // a definite answer wins over the interrupt
        rejects(ISSUER_KEY_NOT_FOUND, () -> c.verify(throwing(new NoUsableKeyException("x")), options()));
        Thread.interrupted();
        Exception down = new java.io.IOException("down");
        assertSame(down, rejects(ISSUER_KEY_UNAVAILABLE, () -> c.verify(throwing(down), options())).getCause());
        assertThrows(PolicyException.class, () -> c.verify(throwing(
                new JoseException(JoseException.Code.INVALID_ARGUMENT, "x")), options()));
        rejects(ISSUER_KEY_NOT_FOUND, () -> c.verify(iss -> List.of(new IssuerKey("k1", ISSUER.getPublic()),
                new IssuerKey("k1", HOLDER.getPublic())), options()));
        PolicyException p384 = assertThrows(PolicyException.class, () -> c.verify(
                iss -> List.of(new IssuerKey("k1", generate("secp384r1").getPublic())), options()));
        assertTrue(((JoseException) p384.getCause()).is(JoseException.Code.UNSUPPORTED_KEY));
    }

    @Test // DC-085..095, DC-099..105, DC-118
    void disclosuresAndClaims() throws Exception {
        for (String name : List.of("iss", "exp", "nbf", "vct", "status", "aka_vcts", "vct#integrity", "cnf")) {
            String d = disclosure("[\"s\",\"" + name + "\",\"x\"]");
            Map<String, Object> m = map("iss", ISS, "vct", VCT, "_sd", List.of(SdJwt.sdHash(d)));
            m.remove(name);
            rejects(DISCLOSURE_INVALID, () -> verify(token("dc+sd-jwt", json(m), d), options()));
        }
        String jwk = disclosure("[\"s\",\"jwk\",{}]");
        rejects(DISCLOSURE_INVALID, () -> verify(token("dc+sd-jwt", json(map("iss", ISS, "vct", VCT, "cnf",
                map("_sd", List.of(SdJwt.sdHash(jwk))))), jwk), options()));
        String d = disclosure("[\"s\",\"a\",1]");
        rejects(DISCLOSURE_INVALID, () -> verify(token("dc+sd-jwt", json(map("iss", ISS, "vct", VCT)), d), options()));
        rejects(DISCLOSURE_INVALID, () -> verify(raw("_sd_alg", "md5"), options()));
        rejects(DISCLOSURE_INVALID, () -> verify(token("dc+sd-jwt",
                json(map("iss", ISS, "vct", VCT, "_sd", List.of(SdJwt.sdHash("!!")))), "!!"), options()));

        long now = NOW.getEpochSecond();
        rejects(EXPIRED, () -> verify(raw("exp", now - 60), options()));
        verify(raw("exp", now - 30), options());
        rejects(EXPIRED, () -> verify(raw("exp", now - 30), options().clockSkew(Duration.ZERO)));
        rejects(NOT_YET_VALID, () -> verify(raw("nbf", now + 61), options()));
        rejects(MALFORMED, () -> verify(raw("exp", "x"), options()));
        rejects(MALFORMED, () -> verify(raw("nbf", true), options()));
        rejects(AUDIENCE_MISMATCH, () -> verify(raw("aud", "me"), options()));
        rejects(AUDIENCE_MISMATCH, () -> verify(raw("aud", "me"), options().credentialAudience("you")));
        verify(raw("aud", List.of("x", "me")), options().credentialAudience("me"));
        rejects(MALFORMED, () -> verify(raw("aud", 1), options().credentialAudience("me")));
        // iat is read like Go main (verify.go:327): a NumericDate or MALFORMED, a future one still verifies
        for (Object iat : List.of("x", true, map())) {
            rejects(MALFORMED, () -> verify(raw("iat", iat), options()));
        }
        verify(raw("iat", now + 1_000_000), options());
        rejects(MALFORMED, () -> verify(token("dc+sd-jwt", "{\"iss\":\"" + ISS + "\",\"vct\":\"v\",\"iat\":null}"), options()));
        for (Object vct : new Object[] {null, "", 1}) {
            rejects(MALFORMED, () -> verify(raw("vct", vct), options()));
        }
        rejects(MALFORMED, () -> verify(raw("aka_vcts", List.of(VCT)), options()));
        rejects(MALFORMED, () -> verify(raw("vct#integrity", 1), options()));
        rejects(MALFORMED, () -> verify(raw("vct#integrity", "nope"), options()));
        verify(raw(), options().acceptedVcts(VCT));
        assertEquals(List.of("urn:b"), verify(raw("aka_vcts", List.of("urn:b")), options().acceptedVcts("urn:b")).akaVcts());
        rejects(VCT_NOT_ACCEPTED, () -> verify(raw(), options().acceptedVcts(VCT.toUpperCase())));

        TypeResolver types = TypeResolver.statics(
                bytes("{\"vct\":\"urn:example:pid\",\"extends\":\"urn:parent\"}"), bytes("{\"vct\":\"urn:parent\"}"));
        rejects(VCT_NOT_ACCEPTED, () -> verify(raw(), options().acceptedVcts("urn:parent").typeMetadata(types)));
        verify(raw(), options().acceptedVcts("urn:parent").typeMetadata(types).extendedVctMatch());
        TypeResolver none = TypeResolver.statics(bytes("{\"vct\":\"urn:zzz\"}"));
        rejects(VCT_NOT_ACCEPTED,
                () -> verify(raw(), options().acceptedVcts("urn:parent").optionalTypeMetadata(none).extendedVctMatch()));
        verify(raw(), options().acceptedVcts(VCT).optionalTypeMetadata(none).extendedVctMatch());
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static SdJwtVc withKb(SdJwtVc sdJwt, String payload) throws Exception {
        String kb = Jws.sign(signer(HOLDER), HOLDER.getPublic(), Map.of("typ", "kb+jwt"), bytes(payload));
        return SdJwtVc.parse(sdJwt.serialize() + kb);
    }

    @Test // DC-106, DC-107, DC-109, DC-112..117, DC-119..121
    void keyBinding() throws Exception {
        SdJwtVc cred = issue(full());
        SdJwtVc stripped = present(cred, null, path("given_name"));
        rejects(KB_MISSING, () -> verify(stripped, options()));
        rejects(KB_MISSING, () -> verify(stripped, options().keyBinding(VerifyOptions.KeyBindingMode.REQUIRED)));
        rejects(KB_UNSUPPORTED,
                () -> verify(issue(request()), options().keyBinding(VerifyOptions.KeyBindingMode.REQUIRED)));
        SdJwtVc pres = present(cred, binding(), path("given_name"));
        String kbJwt = SdJwt.split(pres.serialize()).kbJwt();
        rejects(KB_UNEXPECTED, () -> verify(SdJwtVc.parse(issue(request()).serialize() + kbJwt), options()));
        rejects(KB_UNSUPPORTED, () -> verify(raw("cnf", map("kid", "x")), options()));
        Map<String, Object> jwk = Jwk.fromPublicKey(HOLDER.getPublic());
        rejects(MALFORMED, () -> verify(raw("cnf", map("jwk", jwk, "jku", "x")), options()));
        assertThrows(PolicyException.class, () -> verify(pres, VerifyOptions.create().now(NOW)));
        assertThrows(PolicyException.class, () -> verify(pres, VerifyOptions.create().now(NOW).audience("aud")));
        SdJwtVc k1Holder = issue(request().holderKey(generate("secp256k1").getPublic()).claims(map("sub", "s")));
        rejects(KB_INVALID, () -> verify(SdJwtVc.parse(k1Holder.serialize() + kbJwt), options()));
        rejects(KB_INVALID, () -> verify(pres, at(NOW.plusSeconds(11)).maxKbAge(Duration.ofSeconds(10))
                .clockSkew(Duration.ZERO)));
        rejects(KB_INVALID, () -> verify(pres, at(NOW.minusSeconds(1)).clockSkew(Duration.ZERO)));
        rejects(KB_INVALID, () -> verify(pres, at(NOW.plusSeconds(7 * 60))));
        verify(pres, at(NOW.plusSeconds(7 * 60)).maxKbAge(Duration.ofMinutes(10)));
        rejects(KB_AUDIENCE_MISMATCH, () -> verify(pres, VerifyOptions.create().now(NOW).audience("x").nonce("n")));
        rejects(KB_NONCE_MISMATCH, () -> verify(pres, VerifyOptions.create().now(NOW).audience("aud").nonce("x")));
        SdJwt.Parts parts = SdJwt.split(pres.serialize());
        rejects(KB_SD_HASH_MISMATCH, () -> verify(SdJwtVc.parse(parts.issuerJwt() + "~" + parts.kbJwt()), options()));
        String hash = SdJwt.sdHash(stripped.serialize());
        rejects(KB_INVALID, () -> verify(withKb(stripped, "{\"aud\":[\"aud\"],\"nonce\":\"n\",\"sd_hash\":\"" + hash
                + "\",\"iat\":" + NOW.getEpochSecond() + "}"), options()));
        // DC-115: the issuer alg is allowed, the KB alg is not
        java.security.KeyPair k1 = generate("secp256k1");
        SdJwtVc k1Bound = present(issue(request().holderKey(k1.getPublic()).claims(map("sub", "s"))),
                new SdJwtVc.KeyBinding(signer(k1), "aud", "n", NOW, null));
        verify(k1Bound, options());
        rejects(KB_INVALID, () -> verify(k1Bound, options().allowedAlgs("ES256")));
    }

    private static StatusChecker fixed(int value) {
        return (ref, iss) -> {
            assertEquals(REF, ref);
            assertEquals(ISS, iss);
            return value;
        };
    }

    private static StatusChecker failing(Exception e) {
        return (ref, iss) -> {
            throw e;
        };
    }

    private static SdJwtVc withStatus(Object status) throws Exception {
        return raw("status", status);
    }

    @Test // DC-122..129, DC-133..135
    void status() throws Exception {
        SdJwtVc c = issue(request().status(REF));
        rejects(REVOKED, () -> verify(c, options().status(fixed(1))));
        rejects(SUSPENDED, () -> verify(c, options().status(fixed(2))));
        rejects(STATUS_NOT_ACCEPTED, () -> verify(c, options().status(fixed(3))));
        assertEquals(0, verify(c, options().status(fixed(0))).status());
        assertEquals(2, verify(c, options().status(fixed(2)).acceptedStatus(0, 2)).status());
        VerificationResult skipped = verify(c, options().withoutStatusCheck());
        assertTrue(skipped.statusSkipped());
        assertNull(skipped.status());
        VerificationResult none = verify(issue(request()), options().status(fixed(1)));
        assertNull(none.status());
        assertFalse(none.statusSkipped());
        assertThrows(PolicyException.class, () -> verify(c, options()));
        for (Object bad : List.of("x", map(), List.of())) {
            rejects(MALFORMED, () -> verify(withStatus(bad), options().withoutStatusCheck()));
        }
        rejects(STATUS_UNAVAILABLE, () -> verify(withStatus(map("other", 1)), options()));
        for (Object bad : List.of("x", map("idx", 1), map("idx", 1, "uri", 1), map("idx", 1, "uri", "not a uri"))) {
            rejects(MALFORMED, () -> verify(withStatus(map("status_list", bad)), options().status(fixed(0))));
        }
        Exception down = new java.io.IOException("down");
        assertSame(down, rejects(STATUS_UNAVAILABLE, () -> verify(c, options().status(failing(down)))).getCause());
        Thread.currentThread().interrupt();
        rejects(MALFORMED, () -> verify(c, options().status(failing(new StatusListException(
                StatusListException.Kind.INDEX_OUT_OF_BOUNDS, "x")))));
        Thread.interrupted();
        assertThrows(PolicyException.class, () -> verify(c, options().status(
                failing(new JoseException(JoseException.Code.INVALID_ARGUMENT, "x")))));
        PolicyException key = assertThrows(PolicyException.class, () -> verify(c, options().status(failing(
                new JoseException(JoseException.Code.INVALID_ARGUMENT, "x",
                        new JoseException(JoseException.Code.UNSUPPORTED_KEY, "y"))))));
        assertTrue(((JoseException) key.getCause()).is(JoseException.Code.UNSUPPORTED_KEY));
    }

    @Test // DC-130..132
    void statusIndex() throws Exception {
        String uri = REF.uri();
        List<Long> seen = new ArrayList<>();
        StatusChecker record = (ref, iss) -> {
            seen.add(ref.index());
            return 0;
        };
        Object[][] good = {{"1.0", 1L}, {"1e3", 1000L}, {"1E+3", 1000L}, {"10e-1", 1L}, {"1.5e1", 15L}, {"-0", 0L},
                {"-0.0", 0L}, {"0e5", 0L}, {"9007199254740993", 9007199254740993L},
                {"9223372036854775807", Long.MAX_VALUE}};
        for (Object[] g : good) {
            SdJwtVc c = token("dc+sd-jwt", "{\"iss\":\"" + ISS + "\",\"vct\":\"v\",\"status\":{\"status_list\":{\"idx\":"
                    + g[0] + ",\"uri\":\"" + uri + "\"}}}");
            VerificationResult r = verify(c, options().status(record));
            assertEquals(g[1], seen.get(seen.size() - 1), (String) g[0]);
            assertTrue(json(r.claims()).contains("\"idx\":" + g[0] + ","), "claim kept as signed: " + g[0]);
        }
        int calls = seen.size();
        for (String bad : List.of("1.5", "-1", "1e-1", "-10e-1", "1.00000000000000000001", "\"1\"", "null")) {
            SdJwtVc c = token("dc+sd-jwt", "{\"iss\":\"" + ISS + "\",\"vct\":\"v\",\"status\":{\"status_list\":{\"idx\":"
                    + bad + ",\"uri\":\"" + uri + "\"}}}");
            rejects(MALFORMED, () -> verify(c, options().status(record)));
        }
        for (String past : List.of("1e400", "9223372036854775808")) {
            SdJwtVc c = token("dc+sd-jwt", "{\"iss\":\"" + ISS + "\",\"vct\":\"v\",\"status\":{\"status_list\":{\"idx\":"
                    + past + ",\"uri\":\"" + uri + "\"}}}");
            DcException e = rejects(MALFORMED, () -> verify(c, options().status(record)));
            assertEquals(StatusListException.Kind.INDEX_OUT_OF_BOUNDS, ((StatusListException) e.getCause()).kind());
            verify(c, options().withoutStatusCheck());
        }
        assertEquals(calls, seen.size());
    }

    @Test // DC-140
    void interrupted() throws Exception {
        SdJwtVc c = issue(request().status(REF));
        Exception down = new java.io.IOException("down");
        for (int step = 0; step < 3; step++) {
            Exception x = switch (step) {
                case 0 -> assertThrows(InterruptedException.class, () -> c.verify(iss -> {
                    Thread.currentThread().interrupt();
                    throw down;
                }, options()));
                case 1 -> assertThrows(InterruptedException.class, () -> verify(c, options().status((r, i) -> {
                    Thread.currentThread().interrupt();
                    throw down;
                })));
                default -> assertThrows(InterruptedException.class, () -> verify(c, options().typeMetadata(r -> {
                    Thread.currentThread().interrupt();
                    throw down;
                })));
            };
            assertSame(down, x.getCause());
            assertFalse(Thread.interrupted());
        }
        // a dependency timing out while the caller is not interrupted is a verdict
        rejects(STATUS_UNAVAILABLE, () -> verify(c, options().status(failing(new java.net.SocketTimeoutException()))));
    }

    private static void policy(VerifyOptions o) {
        IssuerKeyResolver never = iss -> {
            throw new AssertionError("resolver asked");
        };
        // the credential is never judged: it would be MALFORMED
        assertThrows(PolicyException.class, () -> SdJwtVc.parse("a.b.c~").verify(never, o));
    }

    @Test // DC-141..150
    void optionValidation() throws Exception {
        StatusChecker s = fixed(0);
        TypeResolver t = ref -> new byte[0];
        policy(VerifyOptions.create().nonce("a").nonce("a"));
        policy(VerifyOptions.create().status(s).withoutStatusCheck());
        policy(null);
        policy(VerifyOptions.create().status(null));
        assertThrows(PolicyException.class, () -> SdJwtVc.parse("a.b.c~").verify(null, VerifyOptions.create()));
        policy(VerifyOptions.create().acceptedStatus());
        policy(VerifyOptions.create().acceptedStatus(256));
        policy(VerifyOptions.create().acceptedIssuers());
        policy(VerifyOptions.create().acceptedIssuers(""));
        policy(VerifyOptions.create().allowedAlgs());
        PolicyException rs = assertThrows(PolicyException.class, () -> SdJwtVc.parse("a.b.c~")
                .verify(ISSUERS, VerifyOptions.create().allowedAlgs("RS256")));
        assertTrue(((JoseException) rs.getCause()).is(JoseException.Code.UNSUPPORTED_ALG));
        policy(VerifyOptions.create().keyBinding(null));
        policy(VerifyOptions.create().maxKbAge(Duration.ZERO));
        policy(VerifyOptions.create().clockSkew(Duration.ofSeconds(-1)));
        policy(VerifyOptions.create().now(null));
        policy(VerifyOptions.create().keyBinding(VerifyOptions.KeyBindingMode.REQUIRED));
        policy(VerifyOptions.create().keyBinding(VerifyOptions.KeyBindingMode.REQUIRED).audience("a"));
        policy(VerifyOptions.create().acceptedVcts());
        policy(VerifyOptions.create().acceptedVcts("a", ""));
        policy(VerifyOptions.create().extendedVctMatch().typeMetadata(t));
        policy(VerifyOptions.create().extendedVctMatch().acceptedVcts("a"));
        policy(VerifyOptions.create().allDisclosures());
        policy(VerifyOptions.create().typeMetadata(t).optionalTypeMetadata(t));
        policy(VerifyOptions.create().typeMetadata(null));
        policy(VerifyOptions.create().optionalTypeMetadata(null));
    }

    private static TypeResolver type(String claims) {
        return TypeResolver.statics(bytes("{\"vct\":\"urn:example:pid\",\"claims\":[" + claims + "]}"));
    }

    @Test // DC-151..160
    void typeMetadata() throws Exception {
        TypeResolver good = type("{\"path\":[\"given_name\"],\"mandatory\":true,\"sd\":\"allowed\"}");
        SdJwtVc cred = issue(request().claims(map("given_name", "A")).disclose(List.of(path("given_name"))));
        VerificationResult holder = verify(cred, options().typeMetadata(good).allDisclosures());
        assertEquals(1, holder.typeMetadata().claims().size());
        assertEquals(VCT, verify(cred, options().typeMetadata(good)).typeMetadata().vct());

        TypeResolver never = type("{\"path\":[\"given_name\"],\"sd\":\"never\"}");
        rejects(TYPE_METADATA_VIOLATED, () -> verify(cred, options().typeMetadata(never)));
        rejects(TYPE_METADATA_VIOLATED, () -> verify(cred, options().optionalTypeMetadata(never)));
        SdJwtVc withheld = present(cred, null);
        verify(withheld, options().typeMetadata(good));
        rejects(TYPE_METADATA_VIOLATED, () -> verify(withheld, options().typeMetadata(good).allDisclosures()));
        SdJwtVc bound = present(issue(request().holderKey(HOLDER.getPublic()).claims(map("sub", "s"))), binding());
        assertThrows(PolicyException.class, () -> verify(bound, options().typeMetadata(type("")).allDisclosures()));

        TypeResolver broken = type("{\"path\":[]}");
        rejects(TYPE_METADATA_INVALID, () -> verify(cred, options().typeMetadata(broken)));
        rejects(TYPE_METADATA_INVALID, () -> verify(cred, options().optionalTypeMetadata(broken)));
        TypeResolver absent = TypeResolver.statics(bytes("{\"vct\":\"urn:zzz\"}"));
        rejects(TYPE_METADATA_NOT_FOUND, () -> verify(cred, options().typeMetadata(absent)));
        VerificationResult skipped = verify(cred, options().optionalTypeMetadata(absent));
        assertNull(skipped.typeMetadata());
        assertEquals(TypeMetadataException.Kind.NOT_FOUND,
                ((TypeMetadataException) skipped.typeMetadataSkipped()).kind());
        Exception down = new java.io.IOException("down");
        TypeResolver failing = ref -> {
            throw down;
        };
        assertSame(down, rejects(TYPE_METADATA_UNAVAILABLE, () -> verify(cred, options().typeMetadata(failing))).getCause());
        assertSame(down, verify(cred, options().optionalTypeMetadata(failing)).typeMetadataSkipped());
        SdJwtVc pinned = raw("vct#integrity", com.pila.credential.digitalcredential.typemeta.TypeMetadata.integrity(new byte[0]));
        rejects(TYPE_METADATA_INVALID, () -> verify(pinned, options().typeMetadata(good)));
        SdJwtVc empty = raw("vct#integrity", "");
        rejects(TYPE_METADATA_INVALID, () -> verify(empty, options().typeMetadata(good)));
        assertNotNull(verify(empty, options().optionalTypeMetadata(good)).typeMetadataSkipped());
        TypeResolver wide = type("{\"path\":[\"a\",null]},".repeat(999) + "{\"path\":[\"a\",null]}");
        SdJwtVc big = raw("a", java.util.Collections.nCopies(2000, 1));
        for (VerifyOptions o : List.of(options().typeMetadata(wide), options().optionalTypeMetadata(wide))) {
            DcException e = rejects(TYPE_METADATA_INVALID, () -> verify(big, o));
            assertEquals(TypeMetadataException.Kind.CLAIMS, ((TypeMetadataException) e.getCause()).kind());
        }
    }
}
