package com.pila.credential.common.processor;

import com.apicatalog.jsonld.JsonLdError;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.pila.credential.common.processor.JsonLdTestSupport.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** docs/parity/04, canonicalizer and loader cases. Expected output is go-credential-sdk v1.14.1's. */
class CanonicalizationCasesTest {

    private static final String XSD = "http://www.w3.org/2001/XMLSchema#";
    private static final String V2 = "https://www.w3.org/ns/credentials/v2";

    private static Map<String, Object> json(String text) throws Exception {
        return new ObjectMapper().readValue(text, new TypeReference<Map<String, Object>>() {
        });
    }

    private static String canon(Map<String, Object> doc) throws Exception {
        return new String(Processor.canonicalizeDocumentNativeTypes(doc), StandardCharsets.UTF_8);
    }

    private static String canonOf(String members) throws Exception {
        return canon(json("{\"@context\":{\"@vocab\":\"https://ex.org/#\"},\"@id\":\"urn:x:1\"," + members + "}"));
    }

    private static String line(String predicate, String object) {
        return "<urn:x:1> <https://ex.org/#" + predicate + "> " + object + " .\n";
    }

    private static String typed(String value, String type) {
        return "\"" + value + "\"^^<" + XSD + type + ">";
    }

    private static String a(String... objects) {
        StringBuilder b = new StringBuilder();
        for (String o : objects) {
            b.append(line("a", o));
        }
        return b.toString();
    }

    // DI-161, DI-162, DI-163, DI-164, DI-165, DI-166, DI-167, DI-168, DI-170
    @Test
    void literals() throws Exception {
        assertEquals(a(typed("-7", "integer"), typed("0", "integer"), typed("42", "integer")),
                canonOf("\"a\":[42,-7,0]"));
        assertEquals(a(typed("9007199254740992", "integer")), canonOf("\"a\":9007199254740993"));
        assertEquals(a(typed("-5.0E-1", "double"), typed("1.0E-6", "double"), typed("1.0E308", "double"),
                typed("3.14E0", "double")), canonOf("\"a\":[3.14,-0.5,0.000001,1e308]"));
        assertEquals(a(typed("10000000000", "integer"), typed("2", "integer")), canonOf("\"a\":[2.0,1.0e10]"));
        assertEquals(a(typed("false", "boolean"), typed("true", "boolean")), canonOf("\"a\":[true,false]"));
        assertEquals(a("\" padded \"", "\"\"", "\"42\"", "\"héllo 😀\"", "\"plain\"",
                        "\"q\\\"b\\\\s\\nn\\rr\\tt\b\f\u0001\u007f\""),
                canonOf("\"a\":[\"plain\",\"\",\"42\",\" padded \",\"héllo 😀\","
                        + "\"q\\\"b\\\\s\\nn\\rr\\tt\\b\\f\\u0001\\u007f\"]"));
        assertEquals(line("c", "\"k\""), canonOf("\"a\":null,\"b\":[],\"c\":\"k\""));
        String mixed = a(typed("1", "integer"), "\"a\"", "\"b\"", "\"c\"", typed("true", "boolean"));
        assertEquals(mixed, canonOf("\"a\":[\"b\",\"a\",\"b\",1,true,[\"c\",[\"a\"]]]"));
        assertEquals(mixed, canonOf("\"a\":[true,\"c\",1,\"a\",\"b\"]"));
        assertEquals(a(typed("30", "integer")), canonOf("\"a\":30"));
        assertEquals(a("\"30\""), canonOf("\"a\":\"30\""));
        assertNotEquals(canonOf("\"a\":30"), canonOf("\"a\":\"30\""));
    }

    // DI-171
    @Test
    void sampleVc11Document() throws Exception {
        String p = "<http://example.edu/credentials/1872> <";
        String cred = "https://www.w3.org/2018/credentials#";
        String rdfType = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <";
        String subject = "<did:example:ebfeb1f712ebc6f1c276e12ec21>";
        assertEquals(subject + " <https://example.org/v#degree> _:c14n0 .\n"
                + p + rdfType + "https://example.org/v#UniversityDegreeCredential> .\n"
                + p + rdfType + cred + "VerifiableCredential> .\n"
                + p + cred + "credentialSubject> " + subject + " .\n"
                + p + cred + "issuanceDate> " + typed("2010-01-01T19:23:24Z", "dateTime") + " .\n"
                + p + cred + "issuer> <https://example.edu/issuers/565049> .\n"
                + "_:c14n0 <" + rdfType + "https://example.org/v#BachelorDegree> .\n"
                + "_:c14n0 <https://example.org/v#name> \"Bachelor of Science and Arts\" .\n",
                canon(json("{\"@context\":[\"https://www.w3.org/2018/credentials/v1\","
                        + "{\"@vocab\":\"https://example.org/v#\"}],"
                        + "\"id\":\"http://example.edu/credentials/1872\","
                        + "\"type\":[\"VerifiableCredential\",\"UniversityDegreeCredential\"],"
                        + "\"issuer\":\"https://example.edu/issuers/565049\",\"issuanceDate\":\"2010-01-01T19:23:24Z\","
                        + "\"credentialSubject\":{\"id\":\"did:example:ebfeb1f712ebc6f1c276e12ec21\","
                        + "\"degree\":{\"type\":\"BachelorDegree\",\"name\":\"Bachelor of Science and Arts\"}}}")));
    }

    // DI-169
    @Test
    void nestedObjects() throws Exception {
        assertEquals(line("a", "<urn:x:2>") + line("b", "_:c14n1") + line("c", "<urn:x:3>") + line("c", "_:c14n0")
                        + "<urn:x:2> <https://ex.org/#p> \"v\" .\n<urn:x:3> <https://ex.org/#p> \"2\" .\n"
                        + "_:c14n0 <https://ex.org/#p> \"1\" .\n_:c14n1 <https://ex.org/#p> \"w\" .\n",
                canonOf("\"a\":{\"@id\":\"urn:x:2\",\"p\":\"v\"},\"b\":{\"p\":\"w\"},"
                        + "\"c\":[{\"p\":\"1\"},{\"@id\":\"urn:x:3\",\"p\":\"2\"}]"));
    }

    // DI-172, DI-173, DI-174, DI-175, DI-176, DI-177, DI-178
    @Test
    void refusals() throws Exception {
        String v2 = "{\"@context\":\"" + V2 + "\"";
        String vocab = "{\"@context\":[\"" + V2 + "\",{\"@vocab\":\"https://ex.org/#\"}]";
        String[][] cases = {
            {"{}", "no N-Quads"},
            {v2 + "}", "no N-Quads"},
            {v2 + ",\"id\":\"urn:x:1\"}", "no N-Quads"},
            {"{\"id\":\"urn:x:1\",\"name\":\"a\"}", ""},
            {v2 + ",\"id\":\"urn:x:1\",\"type\":\"VerifiableCredential\",\"nope\":\"a\"}", "nope"},
            {v2 + ",\"id\":\"urn:x:1\",\"type\":[\"VerifiableCredential\",\"NopeType\"],\"issuer\":\"did:x:1\"}",
                "NopeType"},
            {v2 + ",\"id\":\"rel\",\"type\":\"VerifiableCredential\",\"issuer\":\"did:x:1\"}", "rel"},
            {v2 + ",\"id\":\"urn:x:1\",\"type\":\"VerifiableCredential\",\"issuer\":\"rel\"}", "rel"},
            {vocab + ",\"id\":\"urn:x:1\",\"type\":\"VerifiableCredential\",\"issuer\":\"did:x:1\","
                    + "\"credentialSubject\":{\"id\":\"rel\",\"a\":\"b\"}}", "rel"},
            {"{\"@context\":42,\"@id\":\"urn:x\"}", ""},
        };
        for (String[] c : cases) {
            Map<String, Object> doc = json(c[0]);
            Exception e = assertThrows(Exception.class, () -> canon(doc), c[0]);
            assertTrue(e.getMessage().contains(c[1]), c[0] + ": " + e.getMessage());
        }
        assertEquals("<urn:x:1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://ex.org/#AnyType> .\n"
                        + "<urn:x:1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
                        + "<https://www.w3.org/2018/credentials#VerifiableCredential> .\n"
                        + "<urn:x:1> <https://ex.org/#nope> \"a\" .\n"
                        + "<urn:x:1> <https://www.w3.org/2018/credentials#issuer> <did:x:1> .\n",
                canon(json(vocab + ",\"id\":\"urn:x:1\",\"type\":[\"VerifiableCredential\",\"AnyType\"],"
                        + "\"issuer\":\"did:x:1\",\"nope\":\"a\"}")));
        Exception e = assertThrows(IllegalArgumentException.class, () -> canon(null));
        assertTrue(e.getMessage().contains("nil"), e.getMessage());
    }

    private static String nq(String... lines) {
        StringBuilder b = new StringBuilder();
        for (String l : lines) {
            String[] p = l.split(" ");
            for (int i = 0; i < p.length; i++) {
                b.append(p[i].startsWith("_:") ? p[i] : "<http://example.org/vocab#" + p[i] + ">").append(' ');
            }
            b.append(".\n");
        }
        return b.toString();
    }

    private static String canonQuads(String input) throws Exception {
        return String.join("", Processor.canonicalizeNQuadsWithIdMap(List.of(input)).nquads());
    }

    // DI-183: rdf-canon suite inputs test020, test023, test030, test057 and test044
    @Test
    void urdna2015SuiteInputs() throws Exception {
        assertEquals(nq("test A _:c14n2", "test B _:c14n0", "_:c14n0 next _:c14n1", "_:c14n2 next _:c14n1"),
                canonQuads(nq("test A _:b0", "test B _:b1", "_:b0 next _:b2", "_:b1 next _:b2")));
        assertEquals(nq("_:c14n0 next _:c14n1", "_:c14n1 next _:c14n2", "_:c14n2 next _:c14n0"),
                canonQuads(nq("_:b0 next _:b1", "_:b1 next _:b2", "_:b2 next _:b0")));
        assertEquals(nq("test A _:c14n0", "test B _:c14n1", "test C _:c14n2", "_:c14n0 next _:c14n1",
                        "_:c14n1 next _:c14n2", "_:c14n2 next _:c14n0"),
                canonQuads(nq("test A _:b0", "test B _:b1", "test C _:b2", "_:b0 next _:b1", "_:b1 next _:b2",
                        "_:b2 next _:b0")));
        String foaf = "<http://xmlns.com/foaf/0.1/";
        assertEquals("_:c14n1 " + foaf + "homepage> <http://manu.sporny.org/> _:c14n0 .\n_:c14n1 " + foaf
                        + "name> \"Manu Sporny\" _:c14n0 .\n",
                canonQuads("_:b1 " + foaf + "homepage> <http://manu.sporny.org/> _:g .\n_:b1 " + foaf
                        + "name> \"Manu Sporny\" _:g .\n"));
        // test044 (two interchangeable cubic graphs) is refused by Go's blank-node cap as well
        List<String> quads = new ArrayList<>();
        int[][] edges = {{1, 2, 3}, {0, 3, 4}, {0, 4, 5}, {0, 1, 5}, {1, 2, 5}, {3, 2, 4}};
        for (int g = 0; g < 2; g++) {
            for (int i = 0; i < edges.length; i++) {
                for (int j : edges[i]) {
                    quads.add(nq("_:b" + (g * 6 + i) + " p _:b" + (g * 6 + j)));
                }
            }
        }
        Exception e = assertThrows(Exception.class, () -> canonQuads(String.join("", quads)));
        assertTrue(JsonLdLimitException.has(e, JsonLdLimitException.Kind.BLANK_NODE_WORK), e.toString());
    }

    // DI-190: Go bounds serialization of this list at 100 MiB
    @Test
    void largeInputsStayLinear() throws Exception {
        List<Object> numbers = new ArrayList<>();
        for (int i = 0; i < 3000; i++) {
            numbers.add(i);
        }
        List<String> quads = Processor.toRdfNQuads(m(
                "@context", m("values", m("@id", "https://example.org/values", "@container", "@list")),
                "@id", "https://example.org/subject", "values", numbers));
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        long before = bean.getThreadAllocatedBytes(Thread.currentThread().getId());
        Processor.canonicalizeNQuadsWithIdMap(quads);
        long allocated = bean.getThreadAllocatedBytes(Thread.currentThread().getId()) - before;
        assertTrue(allocated < 100L << 20, "allocated " + (allocated >> 20) + " MiB");
    }

    // DI-191, DI-204, DI-208
    @Test
    void everyLoadIsAFreshCopyAndBundledOnesSpendNoLoad() throws Exception {
        ContextBudget spent = new ContextBudget();
        spent.loads = ContextBudget.MAX_CONTEXT_LOADS;
        var first = spent.loadDocument(URI.create(V2), null);
        assertNotSame(first, spent.loadDocument(URI.create(V2), null));
        assertEquals(ContextBudget.MAX_CONTEXT_LOADS, spent.loads);
        assertEquals(1024, ContextBudget.MAX_CONTEXT_LOADS);

        AtomicInteger hits = new AtomicInteger();
        try (Server srv = new Server(ex -> {
            hits.incrementAndGet();
            writeContext(ex, "term");
        }).useTestClient()) {
            ContextBudget budget = new ContextBudget();
            var a = budget.loadDocument(URI.create(srv.url), null);
            String content = a.getJsonContent().orElseThrow().toString();
            var b = budget.loadDocument(URI.create(srv.url), null);
            assertNotSame(a, b);
            assertEquals(content, b.getJsonContent().orElseThrow().toString());
            assertEquals(1, hits.get());
        }
        ContextBudget over = new ContextBudget();
        over.loads = ContextBudget.MAX_CONTEXT_LOADS;
        assertThrows(JsonLdError.class, () -> over.loadDocument(URI.create("https://example.org/c"), null));
    }

    // DI-187, DI-201, DI-202, DI-203, DI-205, DI-208, DI-209, DI-210, DI-212, DI-214: Go's limits
    @Test
    void limitsAreGos() {
        assertEquals(20000, JsonLdLimits.MAX_BLANK_NODE_WORK);
        assertEquals(1 << 20, RemoteContextLoader.MAX_CONTEXT_BYTES);
        assertEquals(java.time.Duration.ofSeconds(10), RemoteContextLoader.fetchTimeout);
        assertEquals(16, RemoteContextLoader.MAX_CONTEXT_REQUESTS);
        assertEquals(64, RemoteContextLoader.MAX_CACHED_CONTEXTS);
        assertEquals(30_000_000_000L, ContextBudget.MAX_CONTEXT_LOAD_NANOS);
        assertEquals(4L << 20, ContextBudget.MAX_CONTEXT_BYTES_PER_OPERATION);
        assertEquals(1000, ContextBudget.MAX_INLINE_CONTEXT_TERMS);
        assertEquals(10000, ContextBudget.MAX_CONTEXT_TERMS);
        assertEquals(1024, ContextBudget.MAX_CONTEXT_TERM_BYTES);
    }
}
