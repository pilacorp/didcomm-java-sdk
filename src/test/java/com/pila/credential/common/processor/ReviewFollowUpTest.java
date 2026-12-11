package com.pila.credential.common.processor;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.common.schema.JsonSchemaValidator;
import com.pila.credential.common.util.Rfc3339;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeParseException;
import java.util.Map;

class ReviewFollowUpTest {
    @Test
    void doubleLexicalMatchesJsonGold() {
        assertEquals("3.103636273531341E3", JsonLdSdProcessor.goDoubleLexical(3103.6362735313405));
        assertEquals("1.0E20", JsonLdSdProcessor.goDoubleLexical(1e20));
        assertEquals("-2.5E-5", JsonLdSdProcessor.goDoubleLexical(-0.000025));
    }

    @Test
    void rfc3339IsStrict() {
        assertThrows(DateTimeParseException.class, () -> Rfc3339.parse("2024-01-01T00:00Z"));
        assertThrows(DateTimeParseException.class, () -> Rfc3339.parse("2024-01-01T00:00:00+01:00:30"));
        assertNotNull(Rfc3339.parse("2024-01-01T00:00:00Z"));
    }

    @Test
    void schemaFormatAndRegexBudget() throws Exception {
        byte[] fmt = "{\"type\":\"string\",\"format\":\"date-time\"}".getBytes(StandardCharsets.UTF_8);
        assertFalse(JsonSchemaValidator.validate(fmt, "nope").isEmpty());
        assertTrue(JsonSchemaValidator.validate(fmt, "2024-01-01T00:00:00Z").isEmpty());
        byte[] evil = "{\"type\":\"string\",\"pattern\":\"(.*a){25}x\"}".getBytes(StandardCharsets.UTF_8);
        assertFalse(JsonSchemaValidator.validate(evil, "a".repeat(40)).isEmpty()); // no match, and no stall
    }

    /** Expected N-Quads are the output of go-credential-sdk's processor.Canonicalize (6cd59d4) for this input. */
    @Test
    void nativeNumbersCanonicalizeLikeGo() throws Exception {
        Map<String, Object> doc = new com.fasterxml.jackson.databind.ObjectMapper().readValue(
                "{\"@context\":{\"@vocab\":\"http://ex.org/\",\"c\":{\"@id\":\"http://ex.org/c\","
                        + "\"@type\":\"http://www.w3.org/2001/XMLSchema#string\"}},\"@id\":\"http://ex.org/s\","
                        + "\"a\":3103.6362735313405,\"b\":1e20,\"c\":1.5,\"d\":0.00001,\"e\":123456789012345678,"
                        + "\"f\":1e300,\"g\":-2.5,\"h\":100,\"i\":1e21}",
                new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {
                });
        String x = "^^<http://www.w3.org/2001/XMLSchema#";
        String s = "<http://ex.org/s> <http://ex.org/";
        String expected = s + "a> \"3.103636273531341E3\"" + x + "double> .\n"
                + s + "b> \"1.0E20\"" + x + "double> .\n"
                + s + "c> \"1.5E0\" .\n"
                + s + "d> \"1.0E-5\"" + x + "double> .\n"
                + s + "e> \"123456789012345680\"" + x + "integer> .\n"
                + s + "f> \"1.0E300\"" + x + "double> .\n"
                + s + "g> \"-2.5E0\"" + x + "double> .\n"
                + s + "h> \"100\"" + x + "integer> .\n"
                + s + "i> \"1.0E21\"" + x + "double> .\n";
        assertEquals(expected, new String(Processor.canonicalizeDocumentNativeTypes(doc), StandardCharsets.UTF_8));
    }

    /** Accepted/refused as Go's time.Parse(time.RFC3339, s) does (go1.26). */
    @Test
    void rfc3339MatchesGo() {
        for (String ok : new String[] {"2024-01-01T00:00:00,5Z", "2024-01-01T00:00:00+19:00", "2024-01-01T00:00:00+24:00",
                "2024-01-01T00:00:00-00:60", "2024-01-01T00:00:00.1234567890123Z", "2024-01-01T1:00:00Z",
                "2024-01-01T9:05:07+07:00"}) {
            assertNotNull(Rfc3339.parse(ok), ok);
        }
        for (String bad : new String[] {"2024-01-01T00:00:00+25:00", "2024-01-01T00:00:00+00:61",
                "2024-01-01T24:00:00Z", "2024-1-01T00:00:00Z", "2024-01-1T00:00:00Z", "2024-01-01T00:0:00Z", "2024-01-01T00:00:0Z", "2024-02-30T00:00:00Z", "2024-01-01T00:00:60Z", "2024-01-01t00:00:00Z"}) {
            assertThrows(DateTimeParseException.class, () -> Rfc3339.parse(bad), bad);
        }
        assertEquals(Rfc3339.parse("2024-01-01T00:00:00-00:60"), Rfc3339.parse("2024-01-01T01:00:00Z"));
    }

    @Test
    void schemaPatternsAreLinearTimeAndStackSafe() throws Exception {
        // RE2 matching: these took seconds / overflowed the stack with java.util.regex
        byte[] slow = "{\"type\":\"string\",\"pattern\":\"(.*a){12}x\"}".getBytes(StandardCharsets.UTF_8);
        long t0 = System.nanoTime();
        assertEquals(1, JsonSchemaValidator.validate(slow, "a".repeat(40)).size());
        byte[] deep = "{\"type\":\"string\",\"pattern\":\"^(a|b)*$\"}".getBytes(StandardCharsets.UTF_8);
        assertTrue(JsonSchemaValidator.validate(deep, "ab".repeat(20_000)).isEmpty());
        assertTrue((System.nanoTime() - t0) / 1e9 < 2);
    }

    /** Hashes are Go's DIDDocument.Hash() for the same metadata (json.Unmarshal merges the U+FFFD keys). */
    @Test
    void didDocumentHashMergesLoneSurrogateKeys() throws Exception {
        com.fasterxml.jackson.databind.ObjectMapper om = new com.fasterxml.jackson.databind.ObjectMapper();
        var type = new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {
        };
        com.pila.credential.common.verificationmethod.DIDDocument doc =
                new com.pila.credential.common.verificationmethod.DIDDocument();
        doc.setId("did:example:a");
        doc.setDidDocumentMetadata(om.readValue("{\"\\ud800\":1,\"\\udbff\":2}", type));
        assertEquals("0xeed5f92bc85b0724125edc3b9efdfeffcb97130955bdf0ff9c90d439ba081cfa",
                com.pila.credential.didv2.Documents.hashDIDDocument(doc));
        doc.setDidDocumentMetadata(om.readValue("{\"\\ud800\":2,\"\\udbff\":1}", type));
        assertEquals("0xc425b54b2782f796e8177bd85f1ba01cba143409526c5a460b1424fd19bbf7c0",
                com.pila.credential.didv2.Documents.hashDIDDocument(doc));
    }

    /** Go's DIDDocument.Hash() (go-credential-sdk v1.14.1) for the same JSON: keys that differ by lone surrogates merge at every depth. */
    @Test
    void didDocumentHashMergesLoneSurrogateKeysInArraysAndJwk() throws Exception {
        String base = "{\"@context\":[\"https://www.w3.org/ns/did/v1\"],\"id\":\"did:example:a\",\"controller\":\"did:example:c\","
                + "\"verificationMethod\":%s,\"authentication\":[],\"assertionMethod\":[],\"didDocumentMetadata\":%s}";
        String jwkVm = "[{\"id\":\"did:example:a#k\",\"type\":\"JsonWebKey2020\",\"controller\":\"did:example:a\","
                + "\"publicKeyJwk\":{\"kty\":\"EC\",\"\\ud800\":1,\"\\udbff\":2,\"l\":[{\"z\\ud800\":3,\"z\\udc00\":4}]}}]";
        String[][] cases = {
                {"[]", "{\"arr\":[{\"\\ud800\":1,\"\\udbff\":2}]}",
                        "0x58cc9006e07766f97f1159d1cb098640b58d0273efbabddc70b3cab4e66eb902"},
                {"[]", "{\"a\":[{\"a\\ud800\":1,\"a\\udc00\":2}],\"b\":{\"x\":[[{\"\\udbff\":1,\"\\ud800\":2}]]}}",
                        "0x83117018536726bd5520d0587a1ae3ffd54e3375c54f1aed595bf5d1f846eddc"},
                {jwkVm, "{}", "0xba66371ff2172679723bb60a2dc2ce0c2bb51846efdd61b3203a45e1e86544c8"}};
        for (String[] c : cases) {
            var doc = new com.fasterxml.jackson.databind.ObjectMapper().readValue(base.formatted(c[0], c[1]),
                    com.pila.credential.common.verificationmethod.DIDDocument.class);
            assertEquals(c[2], com.pila.credential.didv2.Documents.hashDIDDocument(doc), c[1]);
        }
    }

    /** Go json.Marshal fails on NaN and Inf; Jackson wrote the string "NaN" and it was hashed. */
    @Test
    void didDocumentHashRefusesNonFiniteMetadata() {
        for (double bad : new double[] {Double.NaN, Double.POSITIVE_INFINITY}) {
            var doc = new com.pila.credential.common.verificationmethod.DIDDocument();
            doc.setId("did:example:a");
            doc.setDidDocumentMetadata(Map.of("n", java.util.List.of(bad)));
            assertThrows(Exception.class, () -> com.pila.credential.didv2.Documents.hashDIDDocument(doc));
        }
    }

    /** Go's numbers (strconv shortest) on every JDK: Double.toString is shortest only from JDK 19 (JDK-4511638). */
    @Test
    void shortestDigitsDoNotDependOnTheJdk() throws Exception {
        assertEquals("9147391385328943000", com.pila.credential.didv2.Rfc8785.numberToJson(9147391385328943000.0));
        assertEquals("9.147391385328943e+18", Processor.goFloatV(9147391385328943000.0)); // Go's %v
        assertEquals("1e+23", com.pila.credential.didv2.Rfc8785.numberToJson(1e23));
        assertEquals("1e+23", Processor.goFloatV(1e23));
        assertEquals("5e-324", com.pila.credential.didv2.Rfc8785.numberToJson(Double.MIN_VALUE));
        // JDK 17 Double.toString gives -3.5513726707168345E25 here (17 digits, round-trips, not closest); Go gives ...6e+25
        assertEquals("-3.5513726707168346e+25", Processor.goFloatV(Double.longBitsToDouble(0xc53d6052fb81bd5aL)));
        assertEquals("7.120236347223045e-307", Processor.goFloatV(Double.longBitsToDouble(0x0060000000000000L)));
        java.util.Random rnd = new java.util.Random(7);
        for (int i = 0; i < 20000; i++) {
            double a = i < 2046 ? Math.scalb(1.0, i - 1022) : Math.abs(Double.longBitsToDouble(rnd.nextLong()));
            if (Double.isNaN(a) || Double.isInfinite(a) || a == 0) continue;
            java.math.BigDecimal s = Processor.shortestDecimal(a);
            assertEquals(a, s.doubleValue(), String.valueOf(a));
            java.math.BigDecimal t = new java.math.BigDecimal(Double.toString(a)).stripTrailingZeros();
            assertTrue(s.precision() <= t.precision(), String.valueOf(a));
            if (Runtime.version().feature() >= 19 && t.precision() > 2) {
                assertEquals(0, t.compareTo(s), String.valueOf(a)); // the JDK's own is shortest there
            }
        }
    }

    /** Expected lines are go-credential-sdk's CanonicalizeDocument ("legacy") and Canonicalize output (go1.26, json-gold v0.7.0). */
    @Test
    void negativeZeroSurvivesLikeGo() throws Exception {
        String dbl = "{\"@type\":\"http://www.w3.org/2001/XMLSchema#double\",\"@id\":\"http://ex.org/d\"}";
        String ctx = "{\"@context\":{\"@vocab\":\"http://ex.org/\",\"d\":" + dbl + "},\"@id\":\"http://ex.org/s\",";
        String xsd = "^^<http://www.w3.org/2001/XMLSchema#";
        String s = "<http://ex.org/s> <http://ex.org/";
        Map<String, Object> neg = com.pila.credential.common.util.GoJson.parseObject(
                (ctx + "\"d\":-0.0,\"n\":-0,\"m\":-0.0}").getBytes(StandardCharsets.UTF_8));
        assertEquals(s + "d> \"-0.0E0\"" + xsd + "double> .\n" + s + "m> \"0\"" + xsd + "integer> .\n"
                + s + "n> \"0\"" + xsd + "integer> .\n",
                new String(Processor.canonicalizeDocumentNativeTypes(neg), StandardCharsets.UTF_8));
        assertEquals(s + "d> \"-0\" .\n" + s + "m> \"-0\" .\n" + s + "n> \"-0\" .\n",
                new String(Processor.canonicalizeDocument(neg), StandardCharsets.UTF_8));
        Map<String, Object> pos = com.pila.credential.common.util.GoJson.parseObject(
                (ctx + "\"d\":0,\"n\":0.0}").getBytes(StandardCharsets.UTF_8));
        assertEquals(s + "d> \"0.0E0\"" + xsd + "double> .\n" + s + "n> \"0\"" + xsd + "integer> .\n",
                new String(Processor.canonicalizeDocumentNativeTypes(pos), StandardCharsets.UTF_8));
        assertEquals(s + "d> \"0\" .\n" + s + "n> \"0\" .\n",
                new String(Processor.canonicalizeDocument(pos), StandardCharsets.UTF_8));
    }

    private static String canonJson(String json) throws Exception {
        var om = new com.fasterxml.jackson.databind.ObjectMapper();
        Map<String, Object> ctx = new java.util.LinkedHashMap<>();
        ctx.put("@vocab", "http://ex.org/");
        ctx.put("js", Map.of("@id", "http://ex.org/js", "@type", "@json"));
        Map<String, Object> doc = new java.util.LinkedHashMap<>();
        doc.put("@context", ctx);
        doc.put("@id", "http://ex.org/s");
        doc.put("js", om.readValue(json, Object.class));
        return new String(Processor.canonicalizeDocumentNativeTypes(doc), StandardCharsets.UTF_8);
    }

    /** Titanium wrote at most 7 decimals, so a tampered @json number still hashed the same. */
    @Test
    void jsonLiteralNumbersCannotBeEditedWithoutChangingTheHash() throws Exception {
        String signed = canonJson("{\"maximum\":0.12345678}");
        for (String edited : new String[] {"0.12345679", "0.123456789", "0.1234568", "0.12345677", "0.2"}) {
            assertNotEquals(signed, canonJson("{\"maximum\":" + edited + "}"), edited);
        }
    }

    /** Expected lexical forms are go-credential-sdk's processor.Canonicalize output (json-gold v0.7.0). */
    @Test
    void jsonLiteralsMatchGo() throws Exception {
        String rdfJson = "^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> .\n";
        String p = "<http://ex.org/s> <http://ex.org/js> \"";
        assertEquals(p + "{\\\"b\\\":[1,1e+21,3103.6362735313405,1e-7,0,100,100000000000000000000,0.5],"
                + "\\\"maximum\\\":0.12345678,\\\"n\\\":null,\\\"s\\\":\\\"x\u00e9\\\\n\\\","
                + "\\\"t\\\":true,\\\"z\\\":{\\\"a\\\":2,\\\"y\\\":1.5}}\"" + rdfJson,
                canonJson("{\"maximum\":0.12345678,\"b\":[1,1e21,3103.6362735313405,1e-7,-0,100,1e20,0.5],"
                        + "\"s\":\"x\u00e9\\n\",\"t\":true,\"n\":null,\"z\":{\"y\":1.5,\"a\":2}}"));
        assertEquals(p + "1.5E0\"" + rdfJson, canonJson("1.5"));
        assertEquals(p + "1.0E21\"" + rdfJson, canonJson("1e21"));
        assertEquals(p + "true\"" + rdfJson, canonJson("true"));
        assertEquals(p + "{}\"" + rdfJson, canonJson("{}"));
        assertEquals(p + "123456789012345680\"" + rdfJson, canonJson("123456789012345678"));
        assertEquals(p + "1.0E-1\"" + rdfJson, canonJson("0.1"));
        assertEquals(p + "JSON Canonicalization error Unexpected EOF reached\"" + rdfJson, canonJson("[]"));
        assertEquals(p + "JSON Canonicalization error Expected '{' but got 's'\"" + rdfJson, canonJson("\"str\""));
        // a string that holds an array is canonicalized too (json-gold passes it to Transform, which takes arrays)
        assertEquals(p + "[1]\"" + rdfJson, canonJson("\"[1]\""));
        assertNotEquals(canonJson("\"[1]\""), canonJson("\"[999]\""));
        assertEquals(p + "[2,{\\\"a\\\":1,\\\"b\\\":2}]\"" + rdfJson, canonJson("\" [ 2.0 , {\\\"b\\\":2,\\\"a\\\":1} ] \""));
    }

    /** Go json.Unmarshal refuses a number float64 cannot hold, a UTF-8 BOM, and UTF-16/32; GoJson.marshal formats >2^53 as float64. */
    @Test
    void goJsonRefusesNumbersOutOfFloat64Range() throws Exception {
        for (String bad : new String[] {"{\"name\":1e400}", "{\"a\":[2e999]}", "{\"a\":-1e400}", "{\"a\":1" + "0".repeat(400) + "}",
            "\uFEFF{\"a\":1}"}) {
            assertThrows(java.io.IOException.class, () -> com.pila.credential.common.util.GoJson
                    .parseObject(bad.getBytes(StandardCharsets.UTF_8)), bad);
        }
        assertThrows(java.io.IOException.class, () -> com.pila.credential.common.util.GoJson
                .parseObject("{\"a\":1}".getBytes(StandardCharsets.UTF_16BE)));
        assertDoesNotThrow(() -> com.pila.credential.common.util.GoJson
                .parseObject("{\"a\":1e308,\"b\":1e-400}".getBytes(StandardCharsets.UTF_8)));
        // GoJson.marshal writes parsed big integers via Go's float64 representation
        Map<String, Object> big = com.pila.credential.common.util.GoJson
                .parseObject("{\"n\":12345678901234567891}".getBytes(StandardCharsets.UTF_8));
        assertEquals("{\"n\":12345678901234567000}",
                new String(com.pila.credential.common.util.GoJson.marshal(big), StandardCharsets.UTF_8));
    }

    @Test
    void round2ReviewRegressions() throws Exception {
        // Basic auth with username-only and empty userinfo appends ':' like Go's SetBasicAuth
        assertEquals("Basic YWxpY2U6", com.pila.credential.common.util.BoundedHttp.basicAuth(java.net.URI.create("http://alice@host/")));
        assertEquals("Basic Og==", com.pila.credential.common.util.BoundedHttp.basicAuth(java.net.URI.create("http://@host/")));
        assertEquals("Basic YWxpY2U6czNjcmV0", com.pila.credential.common.util.BoundedHttp.basicAuth(java.net.URI.create("http://alice:s3cret@host/")));
        // Underscore hostnames accepted by RemoteContextLoader scheme check and HttpTransport constructor
        assertDoesNotThrow(() -> new com.pila.credential.digitalcredential.didresolver.HttpTransport("https://my_host.example/1.0/identifiers"));
        var addrErr = assertThrows(JsonLdLimitException.class,
                () -> RemoteContextLoader.current().load("http://my_host.example/ctx.json"));
        assertNotEquals(JsonLdLimitException.Kind.SCHEME, addrErr.kind());
        // CredentialStatus: dotless i ('ı') and dotted I ('İ') do NOT fold to 'i', and UTF-8 BOM fails closed
        byte[] bitSet = com.pila.credential.common.util.Gzip.compress(new byte[] {1});
        String revokedB64 = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bitSet);
        String clearB64 = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                com.pila.credential.common.util.Gzip.compress(new byte[] {0}));
        String dotlessBody = "{\"data\":{\"credentialSubject\":{\"statusPurpose\":\"revocation\",\"encodedList\":\""
                + revokedB64 + "\",\"encodedL\u0131st\":\"" + clearB64 + "\"}}}";
        assertTrue(com.pila.credential.common.credentialstatus.CredentialStatus.fetchAndCheckRevocation(
                "http://status.example/1", 0, u -> dotlessBody.getBytes(StandardCharsets.UTF_8)));
        assertThrows(Exception.class, () -> com.pila.credential.common.credentialstatus.CredentialStatus.fetchAndCheckRevocation(
                "http://status.example/1", 0, u -> ("\uFEFF" + dotlessBody).getBytes(StandardCharsets.UTF_8)));
        // JWTVerifier.verifyJWT refuses 1e400 (non-float64 number) and leading BOM in JWT segments
        var b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        String hdr = b64.encodeToString("{\"alg\":\"ES256K\",\"kid\":\"did:x:1#k1\",\"typ\":\"vc+jwt\"}".getBytes(StandardCharsets.UTF_8));
        String badBody = b64.encodeToString("{\"iss\":\"did:x:1\",\"x\":1e400}".getBytes(StandardCharsets.UTF_8));
        var verifier = new com.pila.credential.common.jwt.JWTVerifier(did -> {
            throw new AssertionError("resolver must not be reached when payload fails GoJson decode");
        });
        assertThrows(Exception.class, () -> verifier.verifyJWT(hdr + "." + badBody + ".AAAA"));
    }

    /** Go decodes an invalid UTF-8 byte inside a string as U+FFFD, one per byte; "-0" is float64 negative zero. */
    @Test
    void goJsonDecodesLikeGo() throws Exception {
        byte[] raw = {'{', '"', 'a', '"', ':', '"', (byte) 0xff, (byte) 0xe2, (byte) 0x82, 'x', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"', '}'};
        assertEquals("���x���",
                com.pila.credential.common.util.GoJson.parseObject(raw).get("a"));
        Map<String, Object> m = com.pila.credential.common.util.GoJson
                .parseObject("{\"n\":-0,\"m\":[-0]}".getBytes(StandardCharsets.UTF_8));
        assertEquals(-0.0, (Double) m.get("n"));
        assertEquals(-0.0, (Double) ((java.util.List<?>) m.get("m")).get(0));
        assertEquals(0, ((Number) com.pila.credential.common.util.GoJson
                .parseObject("{\"n\":0}".getBytes(StandardCharsets.UTF_8)).get("n")).intValue());
    }

    /** Go #236: ecdsa hex signature byte 65 is 0, 1, 27 or 28 (crypto/ecdsa-rdfc-2019.go). */
    @Test
    void recoveryByteOfA65ByteHexSignatureIsChecked() throws Exception {
        var own = new com.pila.credential.common.signer.P256SignerProvider("11".repeat(32)).getPublic();
        for (String v : new String[] {"00", "01", "1b", "1c"}) {
            assertFalse(com.pila.credential.common.crypto.Crypto.verifyEcdsaHex(own, "01".repeat(64) + v, new byte[32]), v);
        }
        for (String v : new String[] {"02", "05", "1a", "1d", "ff"}) {
            assertThrows(Exception.class, () -> com.pila.credential.common.crypto.Crypto
                    .verifyEcdsaHex(own, "01".repeat(64) + v, new byte[32]), v);
        }
    }

    /** Go RawURLEncoding.Strict(): the unused low bits must be zero ("AB" and "AA" would be the same byte). */
    @Test
    void strictBase64UrlHasOneSpelling() {
        assertArrayEquals(new byte[] {0}, com.pila.credential.common.util.Base64Url.decodeStrict("AA"));
        assertArrayEquals(new byte[] {0}, com.pila.credential.common.util.Base64Url.decode("AB")); // lax, as Go's default
        assertThrows(IllegalArgumentException.class, () -> com.pila.credential.common.util.Base64Url.decodeStrict("AB"));
        assertThrows(IllegalArgumentException.class, () -> com.pila.credential.common.util.Base64Url.decodeStrict("AA=="));
        assertArrayEquals(new byte[] {0}, com.pila.credential.common.util.Base64Url.decodeStrict("A\r\nA"));
    }

    /** A host default locale with its own digits (ar, fa, mr) must not change `revoked`, so not the DID document hash. */
    @Test
    void revokedTextIsAsciiUnderAnArabicLocale() throws Exception {
        java.util.Locale saved = java.util.Locale.getDefault();
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("ar-u-nu-arab"));
            assertEquals("2025-01-02T03:04:05.5Z", com.pila.credential.didv2.Rfc3339Nano.format(
                    java.time.Instant.parse("2025-01-02T03:04:05.500Z")));
            assertEquals("2025-01-02T03:04:05.5+07:30", com.pila.credential.didv2.Rfc3339Nano.format(
                    java.time.OffsetDateTime.parse("2025-01-02T03:04:05.500+07:30")));
            assertEquals("2025-01-02T03:04:05.5-07:30", com.pila.credential.didv2.Rfc3339Nano.normalize("2025-01-02T3:04:05.50-07:30"));
        } finally {
            java.util.Locale.setDefault(saved);
        }
    }

    /** Spring Boot fat jar + ForkJoinPool: the thread's context loader cannot see the SDK, or is null. */
    @Test
    void bundledContextsDoNotDependOnTheContextClassLoader() throws Exception {
        Thread t = Thread.currentThread();
        ClassLoader saved = t.getContextClassLoader();
        try {
            for (ClassLoader cl : new ClassLoader[] {new java.net.URLClassLoader(new java.net.URL[0], null), null}) {
                t.setContextClassLoader(cl);
                assertNotNull(LocalContextDocumentLoader.localBytes(java.net.URI.create("https://www.w3.org/ns/credentials/v2")));
            }
        } finally {
            t.setContextClassLoader(saved);
        }
    }

    private static Map<String, Object> langDoc(String ctxLang, String valueLang) {
        Map<String, Object> ctx = new java.util.LinkedHashMap<>();
        ctx.put("@vocab", "http://ex.org/");
        if (ctxLang != null) ctx.put("@language", ctxLang);
        Map<String, Object> doc = new java.util.LinkedHashMap<>();
        doc.put("@context", ctx);
        doc.put("@id", "http://ex.org/s");
        doc.put("p", valueLang == null ? "Hello" : Map.of("@value", "Hello", "@language", valueLang));
        return doc;
    }

    /** json-gold lowercases a tag (also a context's default) and keeps it; every path keeps it (see illFormedLanguageTagsFollowGoOnEveryPath). */
    @Test
    void languageTagsAreLowercasedAndNeverDropped() throws Exception {
        String want = "<http://ex.org/s> <http://ex.org/p> \"Hello\"@en-in .\n";
        for (Map<String, Object> d : java.util.List.of(langDoc(null, "EN-IN"), langDoc("EN-IN", null))) {
            assertEquals(want, new String(Processor.canonicalizeDocumentNativeTypes(d), StandardCharsets.UTF_8));
            assertEquals(want, new String(Processor.canonicalizeDocumentLossless(d), StandardCharsets.UTF_8));
            assertEquals(want, new String(Processor.canonicalizeDocument(d), StandardCharsets.UTF_8));
        }
    }

    private static Map<String, Object> tagDoc(String tag) {
        Map<String, Object> name = new java.util.LinkedHashMap<>();
        name.put("@id", "https://example.org/name");
        Map<String, Object> doc = new java.util.LinkedHashMap<>();
        doc.put("@context", Map.of("name", name, "p", "https://example.org/p"));
        doc.put("@id", "urn:x");
        doc.put("name", Map.of("@value", "v", "@language", tag));
        doc.put("p", Map.of("@value", "w", "@language", tag));
        return doc;
    }

    /**
     * Go efc0bc9 (CanonicalizeDocument, CanonicalizeDocumentLossless and Canonicalize probed): json-gold writes every tag
     * lowercased, keeps ill-formed ones (empty, "sgn-BE-FR", too long) and drops the statements of a tag its own regex
     * ^[a-zA-Z]+(-[a-zA-Z0-9]+)*$ refuses ("en_US", "123", "en-"): no N-Quads, SHA-256 of nothing. Same on all three paths.
     */
    @Test
    void illFormedLanguageTagsFollowGoOnEveryPath() throws Exception {
        String[][] want = {
            {"en-US", "en-us", "86e4bf43b78c96f0140dcc346fbebdac50b5f5fb6e6e0820a5580b3381ba60c9"},
            {"EN", "en", "39d95ff473fa136b534526579ffa8594a764d15eeb13384fc54a287dd29bcf7e"},
            {"a", "a", "b047259934acb12415e14077aa06fde613382c2eb2348afeb8e233b17dde9e5c"},
            {"", "", "a319b4ecfbd0f161edd4e2cdece959fb344c204fdd430cfc1c134878a1f989fc"},
            {"x-pila0", "x-pila0", "c165292c97b580df8473ce04e046dee80967e17499d73d3091472783f3b55ebc"},
            {"x-pila-0", "x-pila-0", "e318180d5ed498063e2403240211e17dc04cbde7dd5b282ac87db7ed383bdec9"},
            {"x-pila-0abc", "x-pila-0abc", "6b5e4820ed80dc5d8249bdb2e2a33ab9bf9bb857640599a09dbfb2b7da4c35b9"},
            {"toolongsubtag-x", "toolongsubtag-x", "8ac33ceb0d45d76759cf03eb7d829622a856063d6bb7094a037b52d7f5e150c5"},
            {"sgn-BE-FR", "sgn-be-fr", "64a6c3d07f3eb8165d4d3da079f6f30b4c83c312110d548b3e40aab25ad2c0ef"},
            {"i-klingon", "i-klingon", "e7b2b4564f5c47d7c84a6b4889002e37fed5dbf9951566ea207b07be4d97978e"},
            {"en-abcdefghi", "en-abcdefghi", "93aa886f960c67b5f77bcfec2cb58e26880b9e25d80e8f9d522c65491f3bba94"},
        };
        for (String[] w : want) {
            String nq = "<urn:x> <https://example.org/name> \"v\"@" + w[1] + " .\n<urn:x> <https://example.org/p> \"w\"@" + w[1] + " .\n";
            for (var f : java.util.List.<ThrowingFn>of(Processor::canonicalizeDocument, Processor::canonicalizeDocumentLossless,
                    Processor::canonicalizeDocumentNativeTypes)) {
                byte[] out = f.apply(tagDoc(w[0]));
                assertEquals(nq, new String(out, StandardCharsets.UTF_8), w[0]);
                assertEquals(w[2], java.util.HexFormat.of().formatHex(Processor.computeDigest(out)), w[0]);
            }
        }
        String nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for (String dropped : new String[] {"en_US", "123", "en-", "en--US", "en-US-"}) {
            for (ThrowingFn f : java.util.List.<ThrowingFn>of(Processor::canonicalizeDocument, Processor::canonicalizeDocumentLossless)) {
                byte[] out = f.apply(tagDoc(dropped));
                assertEquals("", new String(out, StandardCharsets.UTF_8), dropped);
                assertEquals(nothing, java.util.HexFormat.of().formatHex(Processor.computeDigest(out)), dropped);
            }
            assertThrows(Exception.class, () -> Processor.canonicalizeDocumentNativeTypes(tagDoc(dropped)), dropped); // Go: "produced no N-Quads"
        }
    }

    @FunctionalInterface
    private interface ThrowingFn {
        byte[] apply(Map<String, Object> doc) throws Exception;
    }

    /** Go #236 still refuses an undefined term on the lossless path, with or without a language tag in the document. */
    @Test
    void losslessStillRefusesUndefinedTermNextToIllFormedTag() {
        Map<String, Object> doc = langDoc(null, "sgn-BE-FR");
        doc.put("@context", Map.of("p", "http://ex.org/p"));
        doc.put("undefinedTerm", "x");
        assertThrows(Exception.class, () -> Processor.canonicalizeDocumentLossless(doc));
    }

    private static Map<String, Object> legacyVc(String context, String cccd, String type) {
        Map<String, Object> subject = new java.util.LinkedHashMap<>();
        subject.put("id", "did:example:subject");
        subject.put("cccd", cccd);
        Map<String, Object> doc = new java.util.LinkedHashMap<>();
        doc.put("@context", java.util.List.of(context));
        doc.put("type", java.util.List.of("VerifiableCredential", type));
        doc.put("issuer", "did:example:issuer");
        doc.put("credentialSubject", subject);
        return doc;
    }

    /** Go #236 (canonicalize_lossless_test.go, legacy_hex_lossless_test.go): proofs refuse a claim no context defines. */
    @Test
    void legacyProofCanonicalizerRefusesUndefinedTerms() throws Exception {
        String v1 = "https://www.w3.org/2018/credentials/v1";
        // credentials/v1 does not define cccd: the lenient bytes drop it, so editing it changed nothing
        assertArrayEquals(Processor.canonicalizeDocument(legacyVc(v1, "001", "VerifiableCredential")),
                Processor.canonicalizeDocument(legacyVc(v1, "999", "VerifiableCredential")));
        assertThrows(Exception.class, () -> Processor.canonicalizeDocumentLossless(legacyVc(v1, "001", "VerifiableCredential")));
        com.pila.credential.common.jsonmap.JSONMap m = new com.pila.credential.common.jsonmap.JSONMap(legacyVc(v1, "001", "VerifiableCredential"));
        assertThrows(Exception.class, m::canonicalize);
        assertDoesNotThrow(m::canonicalizeFull); // the identity of a legacy VC stays lenient, as Go's Hash()
        // fully defined terms: same bytes as before, so issued proofs still verify; an undefined *type* stays accepted
        String ex = "https://www.w3.org/ns/credentials/examples/v2";
        Map<String, Object> defined = legacyVc("https://www.w3.org/ns/credentials/v2", "001", "VerifiableCredential");
        defined.put("@context", java.util.List.of("https://www.w3.org/ns/credentials/v2", ex));
        assertArrayEquals(Processor.canonicalizeDocument(defined), Processor.canonicalizeDocumentLossless(defined));
        Map<String, Object> relativeType = legacyVc(v1, "001", "IdentifyCredential");
        ((Map<String, Object>) relativeType.get("credentialSubject")).remove("cccd");
        assertDoesNotThrow(() -> Processor.canonicalizeDocumentLossless(relativeType));
    }

    @Test
    void patternsCompileAtSchemaLoad() {
        // Go: "pattern must be a valid regex", even under a property no value reaches
        byte[] bad = "{\"properties\":{\"absent\":{\"pattern\":\"(\"}}}".getBytes(StandardCharsets.UTF_8);
        assertThrows(Exception.class, () -> JsonSchemaValidator.validate(bad, Map.of("other", 1)));
        byte[] badPp = "{\"patternProperties\":{\"(\":{}}}".getBytes(StandardCharsets.UTF_8);
        assertThrows(Exception.class, () -> JsonSchemaValidator.validate(badPp, Map.of()));
        // a data value that merely looks like a keyword is not a pattern
        byte[] ok = "{\"enum\":[{\"pattern\":\"(\"}]}".getBytes(StandardCharsets.UTF_8);
        assertDoesNotThrow(() -> JsonSchemaValidator.validate(ok, Map.of("pattern", "(")));
    }

    @Test
    void repeatCountsAboveRe2sLimitAreRefusedAtSchemaLoad() {
        for (String bad : new String[] {"(a{500}){3}", "a{1001}", "((a{10}){10}){11}", "(a{1,500}){3}", "(a{500,}){3}"}) {
            byte[] schema = ("{\"pattern\":\"" + bad + "\"}").getBytes(StandardCharsets.UTF_8);
            assertThrows(Exception.class, () -> JsonSchemaValidator.validate(schema, "a"), bad);
        }
        for (String ok : new String[] {"(a{500}){2}", "a{1000}", "[a{5000}]", "\\{9999\\}", "(a{10}){10}"}) {
            byte[] schema = ("{\"pattern\":\"" + ok.replace("\\", "\\\\") + "\"}").getBytes(StandardCharsets.UTF_8);
            assertDoesNotThrow(() -> JsonSchemaValidator.validate(schema, "a"), ok);
        }
    }
}
