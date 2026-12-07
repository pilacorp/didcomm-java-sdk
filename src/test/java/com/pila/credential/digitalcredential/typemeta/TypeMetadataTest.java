package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.common.util.BoundedHttp;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.digitalcredential.FakeWeb;
import com.pila.credential.digitalcredential.RedirectPolicy;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Recreated;
import com.pila.credential.jose.SdJwt;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind.*;
import static org.junit.jupiter.api.Assertions.*;

/** DC-A32..A38: DC-296..321, DC-326..347. */
class TypeMetadataTest {
    private static final String A = "https://a.example/t";
    private static final String B = "https://b.example/t";
    private static final String VCT42 = "https://betelgeuse.example.com/education_credential/v42";

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String doc(String vct, String extra) {
        return "{\"vct\":\"" + vct + "\"" + extra + "}";
    }

    private static TypeMetadata load(String vct, String... docs) throws Exception {
        return load(new TypeRef(vct, ""), docs);
    }

    private static TypeMetadata load(TypeRef ref, String... docs) throws Exception {
        return TypeMetadata.load(TypeResolver.statics(Arrays.stream(docs).map(TypeMetadataTest::utf8)
                .toArray(byte[][]::new)), ref);
    }

    private static void fails(TypeMetadataException.Kind kind, org.junit.jupiter.api.function.Executable e) {
        TypeMetadataException x = assertThrows(TypeMetadataException.class, e);
        assertEquals(kind, x.kind(), x.getMessage());
    }

    private static byte[] resource(String name) throws Exception {
        try (var in = TypeMetadataTest.class.getResourceAsStream("/digitalcredential/" + name)) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            return in.readAllBytes();
        }
    }

    @Test // DC-296, DC-326, DC-336
    void figure30() throws Exception {
        byte[] doc = resource("figure30.json");
        String integrity = TypeMetadata.integrity(doc);
        TypeMetadata m = TypeMetadata.load(TypeResolver.statics(doc), new TypeRef(VCT42, integrity));
        assertEquals(7, m.claims().size());
        assertEquals(Arrays.asList("degrees", null), m.claims().get(4).path());
        assertEquals("always", m.claims().get(4).sd());
        assertTrue(m.claims().get(0).mandatory());
        assertEquals("Name", m.claims().get(0).display().get(1).label());
        assertEquals("address_street_address", m.claims().get(2).svgId());
        assertEquals(2, m.display().size());
        assertEquals("de-DE", m.display().get(1).locale());
        assertEquals("#12107c", m.display().get(0).rendering().simple().backgroundColor());
        assertEquals("landscape", m.display().get(0).rendering().svgTemplates().get(0).properties().orientation());
        assertArrayEquals(doc, m.documents().get(0));
        assertEquals(integrity, Encoded.parse(doc).integrity());
        assertArrayEquals(doc, Encoded.parse(doc).bytes());

        Map<String, Object> payload = Jose.decodeJsonObject(resource("figure29.json"));
        List<List<Object>> disclose = new ArrayList<>(List.of(List.of("name"), List.of("address"),
                List.of("address", "street_address")));
        for (int i = 0; i < 3; i++) {
            disclose.add(List.of("degrees", i));
            disclose.add(List.of("degrees", i, "date_awarded"));
        }
        m.validateIssuance(payload, disclose);
        disclose.add(List.of("degrees", 1, "field_of_study"));
        fails(VIOLATED, () -> m.validateIssuance(payload, disclose));
        assertThrows(JoseException.class, () -> m.validateIssuance(payload, List.of(List.of("nope"))));
        assertThrows(JoseException.class, () -> m.validateIssuance(null, List.of()));
        assertThrows(JoseException.class, () -> m.validateClaims(null, false));
    }

    private static String display(String inner) {
        return ",\"display\":[{\"locale\":\"en\",\"name\":\"n\"" + inner + "}]";
    }

    private static String simple(String inner) {
        return display(",\"rendering\":{\"simple\":{" + inner + "}}");
    }

    @Test // DC-297..307, DC-309..312
    void loadRejects() throws Exception {
        String child = doc(A, ",\"extends\":\"" + B + "\"");
        fails(INVALID, () -> load(new TypeRef(A, TypeMetadata.integrity(new byte[0])), doc(A, "")));
        fails(INVALID, () -> load(new TypeRef(A, "md5-xx"), doc(A, "")));
        fails(CYCLE, () -> load(A, child, doc(B, ",\"extends\":\"" + A + "\"")));
        String[] chain = new String[9];
        for (int i = 0; i < 9; i++) {
            chain[i] = doc("https://c.example/" + i, i < 8 ? ",\"extends\":\"https://c.example/" + (i + 1) + "\"" : "");
        }
        fails(INVALID, () -> load("https://c.example/0", chain));
        assertEquals(8, load("https://c.example/1", chain).chain().size());
        fails(INVALID, () -> load(A, child));
        fails(NOT_FOUND, () -> load(B, doc(A, "")));
        fails(INVALID, () -> TypeMetadata.load(r -> utf8(doc(B, "")), new TypeRef(A, "")));
        String parent = doc(B, ",\"claims\":[{\"path\":[\"x\"],\"sd\":\"always\",\"mandatory\":true}]");
        for (String change : List.of("\"sd\":\"allowed\"", "\"mandatory\":false", "\"sd\":\"never\"")) {
            fails(CLAIMS, () -> load(A, doc(A, ",\"extends\":\"" + B + "\",\"claims\":[{\"path\":[\"x\"],"
                    + change + "}]"), parent));
        }
        fails(INVALID, () -> load(A, doc(A, display(",\"rendering\":{\"svg_templates\":[{\"uri\":\"https://a.example/1\","
                + "\"properties\":{\"contrast\":\"high\"}},{\"uri\":\"https://a.example/2\"}]}"))));
        for (String uri : List.of("http://a.example/l", "https://bücher.example/l", "data:image/svg+xml,<svg/>",
                "data:nocomma", "ftp://a/x")) {
            fails(INVALID, () -> load(A, doc(A, simple("\"logo\":{\"uri\":\"" + uri + "\"}"))));
        }
        load(A, doc(A, simple("\"logo\":{\"uri\":\"data:image/svg+xml,%3Csvg%2F%3E\"}")));
        fails(INVALID, () -> load(A, doc(A, ",\"display\":[{\"locale\":\"en_US\",\"name\":\"n\"}]")));
        fails(CLAIMS, () -> load(A, doc(A,
                ",\"claims\":[{\"path\":[\"x\"],\"display\":[{\"locale\":\"en_US\",\"label\":\"X\"}]}]")));
        fails(INVALID, () -> load(A, doc(A, simple("\"text_color\":\"white\""))));
        for (String color : List.of("#FFF", "#12107c", "rgb(18, 16, 124)", "RGB(10%,0%,0%)")) {
            load(A, doc(A, simple("\"text_color\":\"" + color + "\"")));
        }
        for (String color : List.of("#FFFF", "rgb(1,2)", "rgb(1,2,3%)", "rgb(1.5,2,3)")) {
            fails(INVALID, () -> load(A, doc(A, simple("\"background_color\":\"" + color + "\""))));
        }
        fails(CLAIMS, () -> load(A, doc(A,
                ",\"claims\":[{\"path\":[\"x\"],\"svg_id\":\"s\"},{\"path\":[\"y\"],\"svg_id\":\"s\"}]")));
        fails(CLAIMS, () -> load(A,
                doc(A, ",\"extends\":\"" + B + "\",\"claims\":[{\"path\":[\"y\"],\"svg_id\":\"s3\"}]"),
                doc(B, ",\"extends\":\"https://g.example/t\",\"claims\":[{\"path\":[\"y\"],\"svg_id\":\"s1\"}]"),
                doc("https://g.example/t",
                        ",\"claims\":[{\"path\":[\"x\"],\"svg_id\":\"s1\"},{\"path\":[\"y\"],\"svg_id\":\"s2\"}]")));
        fails(CLAIMS, () -> load(A, doc(A, ",\"extends\":\"" + B + "\",\"claims\":[{\"path\":[\"x\"],\"svg_id\":\"d\"},"
                + "{\"path\":[\"x\"],\"svg_id\":\"d\"}]"), doc(B, ",\"claims\":[{\"path\":[\"x\"],\"svg_id\":\"s1\"}]")));
        fails(CLAIMS, () -> load(A, doc(A, ",\"claims\":null")));
        fails(INVALID, () -> load(A, doc(A, ",\"extends\":\"" + B + "\",\"claims\":null")));
        for (String integrity : List.of("", "  ", "md5-x")) {
            fails(INVALID, () -> load(A, doc(A, ",\"extends\":\"" + B + "\",\"extends#integrity\":\"" + integrity + "\""),
                    doc(B, "")));
        }
        fails(INVALID, () -> load(A, doc(A, simple("\"logo\":{\"uri\":\"https://a.example/l\",\"uri#integrity\":\"md5-x\"}"))));
        fails(INVALID, () -> load(A, doc(A, display(
                ",\"rendering\":{\"svg_templates\":[{\"uri\":\"https://a.example/1\",\"uri#integrity\":1}]}"))));
    }

    @Test // DC-308, DC-313..316
    void formats() throws Exception {
        for (String ok : List.of("en", "en-US", "de-DE-1996", "x-private", "i-klingon", "zh-Hant-TW", "sl-rozaj-biske",
                "en-a-bbb-x-a")) {
            assertTrue(DocumentReader.wellFormedLangTag(ok), ok);
        }
        for (String bad : List.of("", "en_US", "e", "en-", "en--US", "x", "en-x", "en-a", "123", "abcdefghi")) {
            assertFalse(DocumentReader.wellFormedLangTag(bad), bad);
        }
        for (String bad : List.of(" ".repeat((256 << 10) + 1), "[]", "{}", "{\"vct\":1}", doc(A, ",\"name\":1"),
                doc(A, ",\"description\":1"), doc(A, ",\"extends\":1"), doc(A, ",\"extends\":\"\""),
                doc(A, ",\"display\":{}"), doc(A, ",\"display\":[" + "{\"locale\":\"en\",\"name\":\"n\"},".repeat(100)
                        + "{\"locale\":\"en\",\"name\":\"n\"}]"),
                doc(A, display(",\"rendering\":{\"svg_templates\":[{\"uri\":\"https://a.example/1\",\"properties\":"
                        + "{\"orientation\":\"x\"}}]}")),
                doc(A, display(",\"rendering\":{\"svg_templates\":[{\"uri\":\"https://a.example/1\",\"properties\":{}}]}")))) {
            fails(INVALID, () -> Encoded.parse(utf8(bad)));
        }
        String many = "{\"path\":[\"x\"]},".repeat(1000) + "{\"path\":[\"x\"]}";
        for (String claim : List.of("{\"path\":[]}", "{\"path\":[" + "1,".repeat(64) + "1]}", "{\"path\":[true]}",
                "{\"path\":[-1]}", "{\"path\":[1.5]}", "{}", "{\"path\":[\"a\"],\"sd\":\"x\"}",
                "{\"path\":[\"a\"],\"mandatory\":1}", "{\"path\":[\"a\"],\"svg_id\":\"1a\"}", many)) {
            fails(CLAIMS, () -> Encoded.parse(utf8(doc(A, ",\"claims\":[" + claim + "]"))));
        }
        TypeMetadata m = load(A, doc(A, ",\"claims\":[{\"path\":[1]},{\"path\":[1.0]},{\"path\":[1e0]}]"));
        assertEquals(m.claims().get(0).path(), m.claims().get(1).path());
        assertEquals(m.claims().get(0).path(), m.claims().get(2).path());
    }

    @Test // DC-317..321
    void mergeEncodeAndLoadArguments() throws Exception {
        String parent = doc(B, ",\"display\":[{\"locale\":\"en\",\"name\":\"parent\"},{\"locale\":\"de\",\"name\":\"p\"}],"
                + "\"claims\":[{\"path\":[\"a\"],\"mandatory\":true,\"svg_id\":\"s\"},{\"path\":[\"b\"],\"sd\":\"never\"}]");
        String child = doc(A, ",\"name\":\"child\",\"extends\":\"" + B + "\",\"display\":[{\"locale\":\"en\",\"name\":\"c\"}],"
                + "\"claims\":[{\"path\":[\"a\"],\"sd\":\"always\"},{\"path\":[\"c\"]}],\"unknown\":1");
        TypeMetadata m = load(A, child, parent);
        assertEquals(List.of(A, B), m.chain());
        assertEquals("child", m.name());
        assertEquals(1, m.display().size());
        assertEquals(3, m.claims().size());
        assertEquals(new Document.Claim(List.of("a"), null, true, "always", "s"), m.claims().get(0));
        assertEquals("never", m.claims().get(1).sd());
        assertEquals("allowed", m.claims().get(2).sd());
        assertEquals(child, new String(m.documents().get(0), StandardCharsets.UTF_8));

        // bytes as Go's Document.Encode writes them
        Document full = new Document("https://a.example/t?x=<&>", "n ", "d é", B, "sha256-AAAA",
                List.of(new Document.Display("en", "N", null, new Document.Rendering(new Document.SimpleRendering(
                        new Document.Image("https://a.example/l", "sha256-abc=", "alt"), null, null, "#fff"),
                        List.of(new Document.SvgTemplate("https://a.example/s", null,
                                new Document.SvgProperties("portrait", null, null)))))),
                List.of(new Document.Claim(Arrays.asList("a", null, 1), List.of(new Document.ClaimDisplay("en", "L", null)),
                        true, "always", "x"), new Document.Claim(List.of("b"), null, false, null, null)));
        assertEquals("sha256-u1EsLQ0TfsnpLZlyFIWe+mvdVbSvFADgbSlG4vMfimY=", full.encode().integrity());
        assertEquals("https://a.example/t?x=<&>", full.encode().vct());

        fails(CLAIMS, () -> new Document(A, null, null, null, null, null, List.of(
                new Document.Claim(List.of("a"), null, false, null, "s"),
                new Document.Claim(List.of("b"), null, false, null, "s"))).encode());
        fails(INVALID, () -> new Document("", null, null, null, null, null, null).encode());
        fails(INVALID, () -> new Document(A, null, null, null, "sha256-AAAA", null, null).encode());
        assertThrows(JoseException.class, () -> TypeMetadata.load(null, new TypeRef(A, "")));
        assertThrows(JoseException.class, () -> load("", doc(A, "")));
    }

    private static Recreated.Node issued(String payload, String... disclosures) throws Exception {
        return Recreated.of(Jose.decodeJsonObject(utf8(payload)), List.of(disclosures)).issued();
    }

    private static TypeMetadata claim(String claim) throws Exception {
        return load(A, doc(A, ",\"claims\":[" + claim + "]"));
    }

    @Test // DC-327..335, DC-337
    void validateClaims() throws Exception {
        String d = Jose.encodeSegment(utf8("[\"s\",\"x\",1]"));
        String el = Jose.encodeSegment(utf8("[\"s\",2]"));
        Recreated.Node disclosed = issued("{\"_sd\":[\"" + SdJwt.sdHash(d) + "\"]}", d);
        Recreated.Node clear = issued("{\"x\":1}");
        fails(VIOLATED, () -> claim("{\"path\":[\"x\"],\"sd\":\"always\"}").validateClaims(clear, false));
        fails(VIOLATED, () -> claim("{\"path\":[\"x\"],\"sd\":\"never\"}").validateClaims(disclosed, false));
        claim("{\"path\":[\"x\"],\"sd\":\"always\"}").validateClaims(disclosed, false);

        TypeMetadata mandatory = claim("{\"path\":[\"x\"],\"mandatory\":true}");
        fails(VIOLATED, () -> mandatory.validateClaims(issued("{}"), false));
        Recreated.Node hidden = issued("{\"_sd\":[\"h\"]}");
        mandatory.validateClaims(hidden, false);
        fails(VIOLATED, () -> mandatory.validateClaims(hidden, true));

        for (String path : List.of("[\"x\",\"y\"]", "[\"x\",0]", "[\"x\",null]")) {
            fails(VIOLATED, () -> claim("{\"path\":" + path + "}").validateClaims(clear, false));
        }
        Recreated.Node array = issued("{\"a\":[{\"...\":\"h\"},{\"...\":\"" + SdJwt.sdHash(el) + "\"}]}", el);
        claim("{\"path\":[\"a\",1],\"mandatory\":true}").validateClaims(array, false);
        fails(VIOLATED, () -> claim("{\"path\":[\"a\",2],\"mandatory\":true}").validateClaims(array, false));
        claim("{\"path\":[\"a\",2]}").validateClaims(array, false);
        claim("{\"path\":[\"a\",0],\"sd\":\"always\"}").validateClaims(array, false);
        fails(VIOLATED, () -> claim("{\"path\":[\"a\",0],\"sd\":\"never\"}").validateClaims(array, false));
        fails(VIOLATED, () -> claim("{\"path\":[\"a\",1],\"mandatory\":true}").validateClaims(array, true));

        TypeMetadata every = claim("{\"path\":[\"a\",null,\"k\"],\"mandatory\":true}");
        fails(VIOLATED, () -> every.validateClaims(issued("{\"a\":[{\"k\":1},{}]}"), false));
        every.validateClaims(issued("{\"a\":[]}"), false);
        every.validateClaims(issued("{\"a\":[{\"...\":\"h\"}]}"), false);

        TypeMetadata wide = load(A, doc(A, ",\"claims\":[" + "{\"path\":[\"a\",null]},".repeat(999)
                + "{\"path\":[\"a\",null]}]"));
        Recreated.Node big = issued("{\"a\":[" + "1,".repeat(2000) + "1]}");
        fails(CLAIMS, () -> wide.validateClaims(big, false));
    }

    private static HttpTypeResolver http(FakeWeb web) {
        return new HttpTypeResolver(new HttpTypeResolver.Config(null, null, web, false));
    }

    @Test // DC-338..346
    void resolvers() throws Exception {
        FakeWeb web = new FakeWeb();
        HttpTypeResolver trusting = new HttpTypeResolver(
                new HttpTypeResolver.Config(List.of("https://b.example"), null, web, false));
        fails(NOT_FOUND, () -> trusting.metadata(new TypeRef(A, "")));
        for (String vct : List.of("urn:x:y", "http://a.example/t", A + "#f", "not a uri", "https://u@a.example/t")) {
            fails(NOT_FOUND, () -> http(web).metadata(new TypeRef(vct, "")));
        }
        assertTrue(web.requests.isEmpty());
        web.put(A, 404, "").put(B, 503, "");
        fails(NOT_FOUND, () -> http(web).metadata(new TypeRef(A, "")));
        assertEquals(503, assertThrows(BoundedHttp.StatusException.class,
                () -> http(web).metadata(new TypeRef(B, ""))).code());

        String body = doc(A, "");
        FakeWeb served = new FakeWeb().json(A, body, "cache-control", "max-age=31536000");
        HttpTypeResolver r = http(served);
        Instant t0 = Instant.ofEpochSecond(1_000_000);
        r.now = () -> t0;
        TypeRef wrong = new TypeRef(A, TypeMetadata.integrity(new byte[0]));
        r.metadata(wrong);
        r.metadata(wrong);
        assertEquals(2, served.requests.size());
        TypeRef right = new TypeRef(A, TypeMetadata.integrity(utf8(body)));
        r.metadata(right);
        r.now = () -> t0.plusSeconds(400L * 86400);
        r.metadata(right);
        assertEquals(3, served.requests.size());
        r.now = () -> t0;
        r.metadata(new TypeRef(A, ""));
        r.now = () -> t0.plusSeconds(86399);
        r.metadata(new TypeRef(A, ""));
        assertEquals(4, served.requests.size());
        r.now = () -> t0.plusSeconds(86400);
        r.metadata(new TypeRef(A, ""));
        assertEquals(5, served.requests.size());

        // DC-342: when full, expired entries go first, then the oldest integrity-pinned
        var cache = new com.pila.credential.digitalcredential.internal.BudgetCache<String, String>(10);
        cache.put("pin1", "1", t0, null, 4, t0);
        cache.put("pin2", "2", t0.plusSeconds(1), null, 4, t0);
        cache.put("new", "n", t0.plusSeconds(2), t0.plusSeconds(100), 4, t0);
        assertNull(cache.get("pin1", t0));
        assertNotNull(cache.get("pin2", t0));
        assertNotNull(cache.get("new", t0));

        assertEquals(Kind.ADDRESS_BLOCKED, assertThrows(BoundedHttp.Failure.class,
                () -> new HttpTypeResolver().metadata(new TypeRef("https://127.0.0.1:1/t", ""))).kind());
        FakeWeb moved = new FakeWeb().redirect(A, B).json(B, body);
        for (TypeRef ref : List.of(new TypeRef(A, ""), right)) {
            assertEquals(Kind.REDIRECT_NOT_ALLOWED,
                    assertThrows(BoundedHttp.Failure.class, () -> http(moved).metadata(ref)).kind());
        }
        new HttpTypeResolver(new HttpTypeResolver.Config(null, RedirectPolicy.any(), moved, false)).metadata(right);
        assertThrows(IllegalArgumentException.class,
                () -> new HttpTypeResolver(new HttpTypeResolver.Config(List.of("http://a"), null, null, false)));
        assertThrows(IllegalArgumentException.class,
                () -> new HttpTypeResolver(new HttpTypeResolver.Config(null, RedirectPolicy.to(), null, false)));
        assertThrows(IllegalArgumentException.class, () -> TypeResolver.statics(utf8(body), utf8(body)));
        assertThrows(IllegalArgumentException.class, () -> TypeResolver.statics());
        assertThrows(IllegalArgumentException.class, () -> TypeResolver.statics(utf8("{}")));
    }

    @Test // DC-347
    void multi() throws Exception {
        TypeResolver none = TypeResolver.statics(utf8(doc(B, "")));
        TypeResolver has = TypeResolver.statics(utf8(doc(A, "")));
        TypeResolver broken = ref -> {
            throw new java.io.IOException("down");
        };
        TypeRef ref = new TypeRef(A, "");
        TypeResolver.multi(none, has, broken).metadata(ref);
        assertThrows(java.io.IOException.class, () -> TypeResolver.multi(none, broken, has).metadata(ref));
        fails(NOT_FOUND, () -> TypeResolver.multi(none, none).metadata(ref));
        Thread.currentThread().interrupt();
        assertThrows(InterruptedException.class, () -> TypeResolver.multi(has).metadata(ref));
        Thread.interrupted();
        assertThrows(IllegalArgumentException.class, () -> TypeResolver.multi());
        assertThrows(NullPointerException.class, () -> TypeResolver.multi(has, null));
    }
}
