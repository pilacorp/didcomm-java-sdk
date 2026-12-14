package com.pila.credential.vc;

import com.pila.credential.common.error.SDJWTRequiresJOSEException;
import com.pila.credential.common.processor.Processor;
import com.pila.credential.common.util.GoJson;
import com.pila.credential.common.util.Vcdm;
import com.pila.credential.common.verificationmethod.VerificationMethodResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.pila.credential.vc.CaseKit.*;
import static org.junit.jupiter.api.Assertions.*;

/** go-credential-sdk v1.14.1 parity, cases VC-001..VC-096: contents, parsing, readers, options, checks. */
public class VcContentsAndOptionsCasesTest {
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";
    private static final String V1 = "https://www.w3.org/2018/credentials/v1";

    private static CredentialContents base() {
        CredentialContents c = new CredentialContents();
        c.setContext(List.of(V2));
        c.setId("urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5");
        c.setTypes(List.of("VerifiableCredential"));
        c.setIssuer(ISSUER);
        c.setValidFrom(Instant.parse("2026-01-01T00:00:00Z"));
        c.setSubject(List.of(new Subject("did:example:subject", new HashMap<>())));
        return c;
    }

    private static Status status(String type, String index, String url) {
        Status s = new Status();
        s.setType(type);
        s.setStatusListIndex(index);
        s.setStatusListCredential(url);
        return s;
    }

    private static Map<String, Object> build(CredentialContents c) throws Exception {
        return CredentialHelper.serializeCredentialContents(c);
    }

    // VC-001, VC-002, VC-003
    @Test
    void requiredProperties() throws Exception {
        CredentialContents none = base();
        none.setContext(List.of());
        none.setId(null);
        none.setIssuer("");
        refused("at least one of: context, ID, or issuer", () -> build(none));

        List<java.util.function.Consumer<CredentialContents>> drop = List.of(
                c -> c.setContext(List.of()), c -> c.setTypes(List.of()), c -> c.setIssuer(null),
                c -> c.setSubject(List.of()));
        String[] names = {"@context", "type", "issuer", "credentialSubject"};
        for (int i = 0; i < names.length; i++) {
            CredentialContents c = base();
            drop.get(i).accept(c);
            refused("credential is missing " + names[i], () -> build(c));
        }
        for (String empty : new String[] {"null", "\"\"", "[]", "{}"}) {
            refused("credential is missing issuer", () -> JSONCredential.parseJSONCredential(bytes(
                    "{\"@context\":\"c\",\"type\":\"t\",\"issuer\":" + empty + ",\"credentialSubject\":{\"a\":1}}")));
        }
        assertFalse(build(base()).containsKey("credentialSchema"));
    }

    // VC-004, VC-005
    @Test
    void invalidContext() {
        List<Object> bad = Arrays.asList(null, "", 7, Map.of("@context", "x"), Map.of("", "x"), Map.of("a", ""));
        for (Object entry : bad) {
            CredentialContents c = base();
            c.setContext(new ArrayList<>(Arrays.asList(V2, entry)));
            refused("invalid @context", () -> build(c));
        }
    }

    // VC-006, VC-007, VC-008, VC-011, VC-016
    @Test
    void singleValueVersusArray() throws Exception {
        assertEquals("VerifiableCredential", build(base()).get("type"));
        assertInstanceOf(Map.class, build(base()).get("credentialSubject"));

        CredentialContents c = base();
        c.setTypes(List.of("VerifiableCredential", "Extra"));
        c.setSubject(List.of(new Subject("did:a", new HashMap<>(Map.of("id", "did:custom", "n", 1))),
                new Subject(null, new HashMap<>(Map.of("id", "did:custom")))));
        Schema one = new Schema();
        c.setSchemas(List.of(one));
        c.setValidFrom(Instant.parse("2026-01-01T00:00:00.987Z"));
        c.setValidUntil(null);
        Map<String, Object> m = build(c);
        assertEquals(List.of("VerifiableCredential", "Extra"), m.get("type"));
        List<?> subjects = (List<?>) m.get("credentialSubject");
        assertEquals(Map.of("id", "did:a", "n", 1), subjects.get(0));
        assertEquals(Map.of("id", "did:custom"), subjects.get(1));
        assertEquals(Map.of("id", "", "type", ""), m.get("credentialSchema"));
        c.setSchemas(List.of(one, one));
        assertEquals(2, ((List<?>) build(c).get("credentialSchema")).size());
        assertEquals("2026-01-01T00:00:00Z", m.get("validFrom"));
        assertFalse(m.containsKey("validUntil"));
    }

    // VC-009, VC-010, VC-012, VC-013, VC-014, VC-015
    @Test
    void statusAndTermsOfUse() throws Exception {
        CredentialContents c = base();
        c.setCredentialStatus(List.of(status("BitstringStatusListEntry", "1", null)));
        assertEquals(Map.of("type", "BitstringStatusListEntry", "statusListIndex", "1"),
                build(c).get("credentialStatus"));
        c.setCredentialStatus(List.of(status("A", null, null), status("B", null, null)));
        assertEquals(2, ((List<?>) build(c).get("credentialStatus")).size());
        c.setCredentialStatus(List.of(status("A", null, null), status("", null, null)));
        refused("credentialStatus[1].type is required", () -> build(c));

        c.setCredentialStatus(List.of());
        assertFalse(build(c).containsKey("termsOfUse"));
        c.setTermsOfUse(List.of(new TermsOfUse(null, "P")));
        assertEquals(List.of(Map.of("type", "P")), build(c).get("termsOfUse"));
        c.setTermsOfUse(List.of(new TermsOfUse("urn:1", "P"), new TermsOfUse(null, "Q")));
        assertEquals(List.of(Map.of("id", "urn:1", "type", "P"), Map.of("type", "Q")), build(c).get("termsOfUse"));
        c.setContext(List.of(V1));
        JWTCredential jwt = JWTCredential.newJWTCredential(c, opts());
        assertEquals(build(c).get("termsOfUse"), jwt.extractField("termsOfUse"));
        c.setTermsOfUse(List.of(new TermsOfUse("urn:1", null)));
        refused("termsOfUse[0].type is required", () -> build(c));
    }

    // VC-018, VC-019
    @Test
    void termsOfUseTypeInNQuads() throws Exception {
        CredentialContents c = base();
        c.setTermsOfUse(List.of(new TermsOfUse(null, "PresentationRequiredPolicy")));
        c.setContext(List.of(V2, Map.of("@vocab", "https://example.com/vocab#")));
        Map<String, Object> declared = JSON.readValue(GoJson.marshal(build(c)), LinkedHashMap.class);
        String nq = new String(Processor.canonicalizeDocument(declared), StandardCharsets.UTF_8);
        assertTrue(nq.contains("<https://example.com/vocab#PresentationRequiredPolicy>"), nq);
        c.setContext(List.of(V2));
        Map<String, Object> undeclared = JSON.readValue(GoJson.marshal(build(c)), LinkedHashMap.class);
        nq = new String(Processor.canonicalizeDocument(undeclared), StandardCharsets.UTF_8);
        assertTrue(nq.contains("<PresentationRequiredPolicy>"), nq);
    }

    // VC-020 (values from Go v1.14.1)
    @Test
    void fixedContentsAndSigningInput() throws Exception {
        JSONCredential c = JSONCredential.newJSONCredential(base());
        assertEquals("bc3fdc25b66ae2ad030d8e974dda41788d8b1dcb1b661881ccd790df5d481720", hex(sha256(c.getContents())));
        assertEquals("6b00af56257156342c796b8f11079faf0ab108675dd0706f8cc6aa8f824eef69",
                hex(sha256(c.getSigningInput())));
    }

    // VC-021, VC-022, VC-023, VC-034
    @Test
    void autoDetectRefusals() {
        refused("JSON string is empty", () -> CredentialParser.parseCredential(new byte[0]));
        for (String junk : new String[] {"{invalid}", "hello", "a.b", "{\"id\":1} x"}) {
            refused("failed to parse credential", () -> CredentialParser.parseCredential(bytes(junk)));
        }
        refused("credential is missing", () -> CredentialParser.parseCredential(bytes("{}")));
        for (String notObject : new String[] {"[]", "\"x\"", "null", "{} {}"}) {
            refused("invalid JSON format", () -> JSONCredential.parseJSONCredential(bytes(notObject)));
        }
    }

    // VC-024, VC-025, VC-026, VC-027, VC-028, VC-029, VC-030, VC-031, VC-032, VC-038, VC-039
    @Test
    void autoDetectFormats() throws Exception {
        Credential json = CredentialParser.parseCredential(bytes("{\"@context\":\"" + V1 + "\",\"type\":\"t\","
                + "\"issuer\":\"i\",\"credentialSubject\":{\"a\":1},\"extra\":2,\"proof\":{\"type\":\"Unknown\"}}"));
        assertEquals("JSON", json.getType());
        assertEquals(2, json.extractField("extra"));

        CredentialContents v1 = base();
        v1.setContext(List.of(V1));
        JWTCredential jwt = JWTCredential.newJWTCredential(v1, opts());
        jwt.addProofByProvider(p256(), opts());
        String token = (String) jwt.serialize();
        for (String wrapped : new String[] {token, "\"" + token + "\"", "  " + token + "\n", " \"" + token + "\" "}) {
            Credential parsed = CredentialParser.parseCredential(bytes(wrapped));
            assertEquals("JWT", parsed.getType());
            assertEquals(token, parsed.serialize());
        }
        assertEquals(ISSUER, map(new String(CredentialParser.parseCredential(bytes(token)).getContents())).get("issuer"));

        JOSECredential jose = JOSECredential.create(base(), opts());
        jose.addProofByProvider(p256(), opts());
        String vcjwt = (String) jose.serialize();
        assertEquals("JOSE", CredentialParser.parseCredential(bytes(vcjwt)).getType());
        assertEquals(ISSUER, map(new String(jose.getContents())).get("issuer"));
        String payload = segment(vcjwt, 1);
        for (String typ : new String[] {"application/vc+jwt", "vc+sd-jwt", "application/vc+sd-jwt"}) {
            String t = forge("{\"alg\":\"ES256\",\"kid\":\"" + ISSUER + "#key-1\",\"typ\":\"" + typ + "\"}", payload);
            assertEquals("JOSE", CredentialParser.parseCredential(bytes(t), opts()).getType());
        }
        String dc = forge("{\"alg\":\"ES256\",\"typ\":\"dc+sd-jwt\"}", payload);
        refused("unsupported SD-JWT typ", () -> CredentialParser.parseCredential(bytes(dc + "~")));

        for (String media : new String[] {"vc+jwt", "vc+sd-jwt"}) {
            String tok = media.equals("vc+jwt") ? vcjwt
                    : forge("{\"alg\":\"ES256\",\"kid\":\"" + ISSUER + "#key-1\",\"typ\":\"vc+sd-jwt\"}", payload) + "~";
            Map<String, Object> envelope = new HashMap<>(Map.of("@context", List.of(V2),
                    "type", List.of("EnvelopedVerifiableCredential"), "id", "data:application/" + media + "," + tok));
            Credential unwrapped = CredentialParser.parseCredential(bytes(envelope), opts().withVerifyProof());
            assertEquals("JOSE", unwrapped.getType());
            envelope.put("type", "VerifiableCredential");
            refused("not EnvelopedVerifiableCredential", () -> CredentialParser.parseCredential(bytes(envelope)));
            envelope.remove("type");
            refused("not EnvelopedVerifiableCredential", () -> CredentialParser.parseCredential(bytes(envelope)));
        }
        refused("invalid typ header", () -> CredentialParser.parseCredential(bytes(Map.of(
                "type", "EnvelopedVerifiableCredential", "id", "data:application/vc+jwt," + token))));
    }

    // VC-033, VC-051, VC-052
    @Test
    void parseWithValidationAndConstructorChecks() throws Exception {
        JSONCredential c = JSONCredential.newJSONCredential(base());
        c.addProofByProvider(p256(), opts());
        byte[] raw = bytes(c.serialize());
        refused("credentialSchema is required", () -> CredentialParser.parseCredentialWithValidation(raw, opts()));
        refused("no proof", () -> JSONCredential.newJSONCredential(base()).verify(opts()));
        refused("no proof", () -> JSONCredential.newJSONCredential(base(), opts().withVerifyProof()));
        refused("credentialSchema is required",
                () -> JSONCredential.newJSONCredential(base(), opts().withSchemaValidation()));
        c.verify(opts());
    }

    // VC-035, VC-036, VC-037, VC-040, VC-041, VC-042, VC-043, VC-044, VC-045, VC-046, VC-047
    @Test
    void fieldReaders() throws Exception {
        CredentialContents in = base();
        in.setSubject(List.of(new Subject("did:s", new HashMap<>(Map.of("a", Map.of("b", 1), "l", List.of(1))))));
        JSONCredential c = JSONCredential.newJSONCredential(in);
        assertEquals(1, c.extractField("credentialSubject.a.b"));
        assertEquals(ISSUER, c.extractField("issuer"));
        for (String miss : new String[] {"credentialSubject.l[0]", "credentialSubject.l.0", "nope", "", "issuer.x"}) {
            assertNull(c.extractField(miss), miss);
        }
        assertNull(Vcdm.extractField(new HashMap<>(), "a"));

        assertEquals("did:x", Vcdm.didFromField("did:x"));
        assertEquals("did:x", Vcdm.didFromField(Map.of("id", "did:x")));
        assertNull(Vcdm.didFromField(Map.of("name", "x")));
        assertNull(Vcdm.didFromField(""));
        assertNull(Vcdm.didFromField(null));

        Subject s = CredentialHelper.subjectFromJSON(new CredentialData(Map.of("id", "did:s", "k", "v")));
        assertEquals("did:s", s.getId());
        assertEquals(Map.of("k", "v"), s.getCustomFields());
        refused("field \"id\" must be a string",
                () -> CredentialHelper.subjectFromJSON(new CredentialData(Map.of("id", 1))));

        CredentialContents out = new CredentialContents();
        CredentialData d = new CredentialData(map("{\"@context\":[\"a\",{\"b\":\"c\"}],\"id\":\"urn:1\","
                + "\"type\":[\"A\",\"B\"],\"issuer\":{\"id\":\"did:i\"},\"validFrom\":\"2026-01-01T00:00:00Z\","
                + "\"validUntil\":\"2027-01-01T00:00:00Z\",\"credentialSubject\":[{\"id\":\"a\"},{\"id\":\"b\"}],"
                + "\"credentialSchema\":{\"id\":\"s\",\"type\":\"t\"},\"proof\":{},"
                + "\"credentialStatus\":{\"id\":\"i\",\"type\":\"t\",\"statusPurpose\":\"p\","
                + "\"statusListIndex\":\"1\",\"statusListCredential\":\"u\"}}"));
        CredentialHelper.parseContext(d, out);
        CredentialHelper.parseID(d, out);
        CredentialHelper.parseTypes(d, out);
        CredentialHelper.parseIssuer(d, out);
        CredentialHelper.parseDates(d, out);
        CredentialHelper.parseSubject(d, out);
        CredentialHelper.parseSchema(d, out);
        CredentialHelper.parseStatus(d, out);
        assertEquals(2, out.getContext().size());
        assertEquals("urn:1", out.getId());
        assertEquals(List.of("A", "B"), out.getTypes());
        assertEquals("did:i", out.getIssuer());
        assertEquals(Instant.parse("2027-01-01T00:00:00Z"), out.getValidUntil());
        assertEquals(2, out.getSubject().size());
        assertEquals("s", out.getSchemas().get(0).getId());
        assertEquals("u", out.getCredentialStatus().get(0).getStatusListCredential());
        refused("unsupported context type", () -> CredentialHelper.parseContext(
                new CredentialData(Map.of("@context", List.of(1))), new CredentialContents()));
        refused("unsupported type field", () -> CredentialHelper.parseTypes(
                new CredentialData(Map.of("type", 1)), new CredentialContents()));
        refused("unsupported subject format", () -> CredentialHelper.parseSubject(
                new CredentialData(Map.of("credentialSubject", 1)), new CredentialContents()));
    }

    // VC-048, VC-049, VC-050, VC-054
    @Test
    void optionDefaults() throws Exception {
        CredentialOptions o = new CredentialOptions();
        assertFalse(o.isValidateSchema() || o.isVerifyProof() || o.isCheckExpiration() || o.isCheckRevocation());
        assertEquals("https://api.ndadid.vn/api/v1/did", CredentialConfig.DEFAULT_BASE_URL);
        assertInstanceOf(VerificationMethodResolver.class, o.withResolver(null).effectiveResolver());
        assertSame(DIDS, opts().effectiveResolver());
        assertEquals("k", new CredentialOptions().withBaseURL("http://x").withVerificationMethodKey("k")
                .withVerificationMethodKey("").getVerificationMethodKey());
        JSONCredential.newJSONCredential(base(), opts().withVerificationMethodKey("key-9"));
    }

    // VC-055, VC-056, VC-057, VC-058, VC-059, VC-060, VC-061, VC-062
    @Test
    void signingOptionRules() throws Exception {
        CredentialContents v1 = base();
        v1.setContext(List.of(V1));
        CredentialContents future = base();
        future.setValidFrom(Instant.now().plusSeconds(3600));
        CredentialContents futureV1 = base();
        futureV1.setContext(List.of(V1));
        futureV1.setValidFrom(future.getValidFrom());

        AtomicInteger calls = new AtomicInteger();
        com.pila.credential.common.signer.SignerProvider counting = digest -> {
            calls.incrementAndGet();
            return p256().sign(digest);
        };
        CredentialOptions expiry = opts().withCheckExpiration();
        for (SignableCredential c : List.of(JWTCredential.newJWTCredential(futureV1, opts()),
                JOSECredential.create(future, opts()), JSONCredential.newJSONCredential(future))) {
            refused("not valid yet", () -> c.addProofByProvider(counting, expiry));
            assertEquals(0, calls.get());
        }
        ECDSASDCredential sd = ECDSASDCredential.newCredential(future);
        refused("not valid yet", () -> sd.addProofByProvider(counting, List.of("issuer"), expiry));
        refused("not valid yet",
                () -> JSONCredential.newJSONCredential(future).addCustomProof(externalProofZ(), expiry));
        assertEquals(0, calls.get());

        for (SignableCredential c : List.of(JWTCredential.newJWTCredential(v1, opts()),
                JOSECredential.create(base(), opts()))) {
            for (CredentialOptions bad : List.of(opts().withVerificationMethodKey("key-1"),
                    opts().withSDShuffle(true), opts().withSDHashAlgorithm("sha-256"),
                    opts().withSDSelectivePaths(List.of("a")), opts().withSDDisclosures(List.of("a")))) {
                refused("cannot be applied when signing", () -> c.addProofByProvider(counting, bad));
            }
            assertEquals(0, calls.get());
            c.addProofByProvider(p256(), opts().withVerifyProof());
            Object token = c.serialize();
            String hash = c.hash();
            refused("already signed", () -> c.addProofByProvider(p256(), opts()));
            assertEquals(token, c.serialize());
            assertEquals(hash, c.hash());
            c.addProofByProvider(p256(), opts().withReplaceProof());
            c.verify(opts());
            assertNotEquals(hash, c.hash());
        }
        JSONCredential json = JSONCredential.newJSONCredential(base());
        json.addProofByProvider(p256(), opts().withVerifyProof());
        refused("proof.verificationMethod",
                () -> json.addCustomProof(externalProofZ(), opts().withVerificationMethodKey("key-1")));
        refused("does not apply to JSON-LD", () -> json.addProofByProvider(p256(), opts().withReplaceProof()));
        refused("does not apply to JSON-LD", () -> json.addCustomProof(externalProofZ(), opts().withReplaceProof()));
        refused("does not apply to JSON-LD", () -> ECDSASDCredential.newCredential(base())
                .addProofByProvider(p256(), List.of(), opts().withReplaceProof()));
        assertInstanceOf(Map.class, map(new String(json.getContents())).get("proof"));
        for (SignableCredential c : List.of(JWTCredential.newJWTCredential(v1, opts()),
                JOSECredential.create(base(), opts()), JSONCredential.newJSONCredential(base()))) {
            assertThrows(IllegalArgumentException.class, () -> c.addProofByProvider(null));
        }
    }

    private static com.pila.credential.common.dto.Proof externalProofZ() {
        com.pila.credential.common.dto.Proof p = externalProof(ISSUER, "assertionMethod");
        p.setProofValue("z1111");
        return p;
    }

    // VC-053 (a failing content check and a bad proof are both fatal; expiry runs last)
    @Test
    void checkOrder() throws Exception {
        CredentialContents c = base();
        c.setValidUntil(Instant.parse("2026-02-01T00:00:00Z"));
        JSONCredential signed = JSONCredential.newJSONCredential(c);
        signed.addProofByProvider(p256(), opts());
        refused("credentialSchema is required",
                () -> signed.verify(opts().withSchemaValidation().withCheckExpiration()));
        refused("credential is expired", () -> signed.verify(opts().withCheckExpiration()));
    }

    // ---- schema ----

    private static final String SCHEMA = "{\"type\":\"object\",\"properties\":{\"credentialSubject\":{\"type\":"
            + "\"object\",\"required\":[\"age\"],\"properties\":{\"age\":{\"type\":\"number\",\"minimum\":0}}}}}";

    private static CredentialContents withSchema(Object age, String... ids) {
        CredentialContents c = base();
        c.setContext(List.of(V1));
        Map<String, Object> custom = new HashMap<>();
        if (age != null) {
            custom.put("age", age);
        }
        c.setSubject(List.of(new Subject("did:s", custom)));
        List<Schema> schemas = new ArrayList<>();
        for (String id : ids) {
            Schema s = new Schema();
            s.setId(id);
            s.setType("JsonSchema");
            schemas.add(s);
        }
        c.setSchemas(schemas);
        return c;
    }

    private static CredentialOptions loading(String schema) {
        return opts().withSchemaValidation().withSchemaLoader(id -> bytes(schema));
    }

    // DI-231 (file reference), DI-233, DI-234
    // VC-063, VC-064, VC-065, VC-066, VC-067, VC-068, VC-069, VC-070, VC-071, VC-072
    @Test
    void schemaValidation(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("schema.json"), SCHEMA);
        String url = file.toUri().toString();
        CredentialOptions byReference = opts().withSchemaValidation();
        JWTCredential ok = JWTCredential.newJWTCredential(withSchema(5, url), byReference);
        ok.addProofByProvider(p256(), opts());
        ok.verify(opts().withSchemaValidation());
        for (Object bad : new Object[] {-1, "5", null}) {
            refused("credential validation failed",
                    () -> JWTCredential.newJWTCredential(withSchema(bad, url), byReference));
        }
        CredentialContents noSubject = withSchema(5, url);
        noSubject.setSubject(List.of());
        refused("credential is missing credentialSubject",
                () -> JWTCredential.newJWTCredential(noSubject, byReference));

        List<String> asked = new ArrayList<>();
        JSONCredential.newJSONCredential(withSchema(1, "urn:schema"), opts().withSchemaValidation()
                .withSchemaLoader(id -> {
                    asked.add(id);
                    return bytes(SCHEMA);
                }));
        assertEquals(List.of("urn:schema"), asked);
        refused("schema is empty", () -> JSONCredential.newJSONCredential(withSchema(1, "u"), loading("")));
        refused("boom", () -> JSONCredential.newJSONCredential(withSchema(1, "u"),
                opts().withSchemaValidation().withSchemaLoader(id -> {
                    throw new Exception("boom");
                })));
        refused("credentialSchema is required",
                () -> JSONCredential.newJSONCredential(base(), opts().withSchemaValidation()));
        for (String schema : new String[] {"{}", "{\"id\":\"\"}", "{\"id\":7}"}) {
            refused("credentialSchema.id", () -> JSONCredential.parseJSONCredential(bytes(
                    "{\"@context\":\"c\",\"type\":\"t\",\"issuer\":\"i\",\"credentialSubject\":{\"a\":1},"
                            + "\"credentialSchema\":[" + schema + "]}"), loading(SCHEMA)));
        }
        refused("credential validation failed", () -> JSONCredential.newJSONCredential(withSchema(1, "a", "b"),
                opts().withSchemaValidation()
                        .withSchemaLoader(id -> bytes(id.equals("a") ? SCHEMA : "{\"required\":[\"nothing\"]}"))));

        CredentialContents sd = withSchema(5, "u");
        sd.setContext(List.of(V2));
        JOSECredential jose = JOSECredential.create(sd,
                opts().withSDSelectivePaths(List.of("credentialSubject.age")));
        jose.addProofByProvider(p256(), opts());
        JOSECredential.parse((String) jose.serialize(), loading(SCHEMA));
        refused("credential validation failed",
                () -> JOSECredential.parse(((String) jose.serialize()).split("~")[0] + "~", loading(SCHEMA)));
    }

    // DI-231: without a custom loader the schema is fetched by its URL
    @Test
    void schemaFetchedOverHttp() throws Exception {
        var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        List<String> paths = new ArrayList<>();
        server.createContext("/", x -> {
            paths.add(x.getRequestURI().getPath());
            byte[] body = SCHEMA.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/age.json";
            JSONCredential.newJSONCredential(withSchema(5, url), opts().withSchemaValidation());
            refused("credential validation failed",
                    () -> JSONCredential.newJSONCredential(withSchema(-1, url), opts().withSchemaValidation()));
            assertTrue(paths.contains("/age.json"), paths.toString());
        } finally {
            server.stop(0);
        }
    }

    // ---- validity window and time claims ----

    private static JSONCredential window(String from, String until) throws Exception {
        Map<String, Object> m = new HashMap<>(Map.of("@context", "c", "type", "t", "issuer", "i",
                "credentialSubject", Map.of("a", 1)));
        if (from != null) {
            m.put("validFrom", from);
        }
        if (until != null) {
            m.put("validUntil", until);
        }
        return JSONCredential.parseJSONCredential(bytes(m));
    }

    private static void expiry(Credential c, long leewayMs) throws Exception {
        // parse-time checks only: no proof involved
        JSONCredential.parseJSONCredential(c.getContents(),
                new CredentialOptions().withCheckExpiration().withLeewayMs(leewayMs));
    }

    // VC-073, VC-074, VC-075, VC-076, VC-077, VC-078, VC-079, VC-080, VC-081
    @Test
    void validityWindow() throws Exception {
        String past = Instant.now().minusSeconds(3600).toString().substring(0, 19) + "Z";
        String future = Instant.now().plusSeconds(3600).toString().substring(0, 19) + "Z";
        expiry(window(past, future), 0);
        expiry(window(null, null), 0);
        refused("credential is not valid yet", () -> expiry(window(future, null), 0));
        refused("credential is expired", () -> expiry(window(null, past), 0));
        refused("failed to parse validFrom", () -> expiry(window("2026-01-01", null), 0));
        refused("failed to parse validUntil", () -> expiry(window(null, "tomorrow"), 0));
        for (String bad : new String[] {"5", "null"}) {
            refused("must be a string", () -> JSONCredential.parseJSONCredential(bytes("{\"@context\":\"c\","
                    + "\"type\":\"t\",\"issuer\":\"i\",\"credentialSubject\":{\"a\":1},\"validFrom\":" + bad + "}"),
                    new CredentialOptions().withCheckExpiration()));
        }
        long twoHours = Duration.ofHours(2).toMillis();
        expiry(window(future, null), twoHours);
        expiry(window(null, past), twoHours);
        refused("not valid yet", () -> expiry(window(future, null), 1000));
        refused("expired", () -> expiry(window(null, past), 1000));
        assertEquals(0, new CredentialOptions().withLeeway(Duration.ofHours(-5)).getClockSkewLeewayMs());
        window(future, past);
        JSONCredential.parseJSONCredential(bytes("{\"@context\":\"c\",\"type\":\"t\",\"issuer\":\"i\","
                + "\"credentialSubject\":{\"a\":1},\"issuanceDate\":\"" + future + "\",\"expirationDate\":\"" + past
                + "\"}"), new CredentialOptions().withCheckExpiration());
    }

    // VC-082, VC-083, VC-084, VC-085
    @Test
    void timeClaims() throws Exception {
        long now = Instant.now().getEpochSecond();
        refused("signature expired at", () -> Vcdm.checkTimeClaims(Map.of("exp", now), 0));
        refused("signature expired at", () -> Vcdm.checkTimeClaims(Map.of("exp", now - 10), 10_000));
        Vcdm.checkTimeClaims(Map.of("exp", now - 10), 60_000);
        refused("not valid before", () -> Vcdm.checkTimeClaims(Map.of("nbf", now + 100), 0));
        Vcdm.checkTimeClaims(Map.of("nbf", now + 100), 200_000);
        refused("invalid exp type", () -> Vcdm.checkTimeClaims(Map.of("exp", "soon"), 0));
        refused("invalid nbf value", () -> Vcdm.checkTimeClaims(Map.of("nbf", 0), 0));
        refused("invalid exp value", () -> Vcdm.checkTimeClaims(Map.of("exp", -1), 0));
        Map<String, Object> nulls = new HashMap<>();
        nulls.put("exp", null);
        Vcdm.checkTimeClaims(nulls, 0);
        Vcdm.checkTimeClaims(Map.of(), 0);
    }

    // VC-086, VC-087, VC-088, VC-089
    @Test
    void timeClaimsPerFormat() throws Exception {
        long now = Instant.now().getEpochSecond();
        String vc = "\"@context\":[\"" + V2 + "\"],\"type\":\"VerifiableCredential\",\"issuer\":\"" + ISSUER
                + "\",\"credentialSubject\":{\"id\":\"did:s\"},\"validUntil\":\"2099-01-01T00:00:00Z\"";
        String header = "{\"alg\":\"ES256\",\"kid\":\"" + ISSUER + "#key-1\",\"typ\":\"JWT\"}";
        for (String claim : new String[] {"\"exp\":" + (now - 60), "\"nbf\":" + (now + 3600)}) {
            JWTCredential c = JWTCredential.parseJWTCredential(forge(header, "{\"vc\":{" + vc + "}," + claim + "}"));
            c.verify(opts());
            refused("signature", () -> c.verify(opts().withCheckExpiration()));
        }
        String jose = header.replace("\"JWT\"", "\"vc+jwt\"");
        JOSECredential expired = JOSECredential.parse(forge(jose, "{" + vc + ",\"exp\":" + (now - 60) + "}"));
        refused("signature expired at", () -> expired.verify(opts()));
        JOSECredential.parse(forge(jose, "{" + vc + ",\"exp\":" + (now + 60) + "}"))
                .verify(opts().withCheckExpiration());
    }

    // ---- revocation ----

    private static CredentialOptions revocation(byte[] list) {
        return opts().withCheckRevocation().withStatusFetcher(url -> list);
    }

    private static void parseStatus(String status, CredentialOptions o) throws Exception {
        JSONCredential.parseJSONCredential(bytes("{\"@context\":\"c\",\"type\":\"t\",\"issuer\":\"i\","
                + "\"credentialSubject\":{\"a\":1}" + (status == null ? "" : ",\"credentialStatus\":" + status) + "}"), o);
    }

    // VC-090, VC-091, VC-092, VC-093, VC-094, VC-095, VC-096
    @Test
    void revocationCheck() throws Exception {
        byte[] list = statusList("revocation", 9);
        for (String none : new String[] {null, "null", "{}"}) {
            parseStatus(none, revocation(list));
        }
        String revoked = "{\"statusListCredential\":\"u\",\"statusListIndex\":\"9\"}";
        refused("credential is revoked", () -> parseStatus(revoked, revocation(list)));
        parseStatus(revoked.replace("\"9\"", "\"8\""), revocation(list));
        CredentialContents v1 = base();
        v1.setContext(List.of(V1));
        v1.setCredentialStatus(List.of(status("BitstringStatusListEntry", "9", "u")));
        refused("credential is revoked", () -> JWTCredential.newJWTCredential(v1, revocation(list)));
        v1.setCredentialStatus(List.of(status("BitstringStatusListEntry", "8", "u")));
        JWTCredential.newJWTCredential(v1, revocation(list));

        for (String bad : new String[] {"[" + revoked + "]", "\"x\"", "1"}) {
            refused("credentialStatus must be an object", () -> parseStatus(bad, revocation(list)));
        }
        for (String bad : new String[] {"{\"statusListIndex\":\"1\"}", "{\"statusListCredential\":\"u\"}",
                "{\"statusListCredential\":\"\",\"statusListIndex\":\"1\"}",
                "{\"statusListCredential\":\"u\",\"statusListIndex\":1}"}) {
            refused("credentialStatus.statusList", () -> parseStatus(bad, revocation(list)));
        }
        refused("invalid credentialStatus.statusListIndex",
                () -> parseStatus(revoked.replace("\"9\"", "\"nine\""), revocation(list)));
        // strconv.Atoi takes ASCII digits only (Arabic-Indic and fullwidth digits are not numbers to it)
        for (String digit : new String[] {"\u0663", "\uff13"}) {
            refused("invalid credentialStatus.statusListIndex",
                    () -> parseStatus(revoked.replace("\"9\"", "\"" + digit + "\""), revocation(list)));
        }
        parseStatus(revoked.replace("\"9\"", "\"+08\""), revocation(list));
        refused("failed to check revocation", () -> parseStatus(revoked,
                opts().withCheckRevocation().withStatusFetcher(url -> {
                    throw new Exception("offline");
                })));
    }

    // VC-165, VC-166, VC-169 helper check: SD refusal happens before any DID resolution
    @Test
    void sdRefusalBeforeResolution() {
        CredentialOptions noNetwork = new CredentialOptions().withResolver(did -> {
            throw new AssertionError("resolved " + did);
        });
        assertThrows(SDJWTRequiresJOSEException.class,
                () -> JWTCredential.newJWTCredential(base(), noNetwork.withSDShuffle(true)));
    }
}
