package com.pila.credential.common.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

/** Expected verdicts are gojsonschema v1.2.0's (probe run for each row). */
class JsonSchemaGoParityTest {
    private static final ObjectMapper OM = new ObjectMapper();

    private static boolean valid(String schema, String instance) throws Exception {
        return JsonSchemaValidator.validate(schema.getBytes(StandardCharsets.UTF_8), OM.readValue(instance, Object.class)).isEmpty();
    }

    @Test
    void enumConstAndUniqueItemsCompareNumbersAsFloat64() throws Exception {
        assertTrue(valid("{\"enum\":[1]}", "1.0"));
        assertTrue(valid("{\"enum\":[{\"a\":1,\"b\":[1.0]}]}", "{\"b\":[1],\"a\":1.00}"));
        assertFalse(valid("{\"uniqueItems\":true}", "[1,1.0]"));
        assertTrue(valid("{\"uniqueItems\":true}", "[1,\"1\",true]"));
        assertTrue(valid("{\"const\":12345678901234567890}", "12345678901234567891")); // both are one float64
        // gojsonschema marshalWithoutNumber writes -0.0 as "-0" and 0.0 as "0", so -0 != 0 in const/enum/uniqueItems
        assertFalse(JsonSchemaValidator.validate("{\"const\":0}".getBytes(StandardCharsets.UTF_8), -0.0d).isEmpty());
        assertFalse(JsonSchemaValidator.validate("{\"const\":-0}".getBytes(StandardCharsets.UTF_8), 0).isEmpty());
        assertTrue(JsonSchemaValidator.validate("{\"const\":-0}".getBytes(StandardCharsets.UTF_8), -0.0d).isEmpty());
        assertFalse(JsonSchemaValidator.validate("{\"enum\":[0]}".getBytes(StandardCharsets.UTF_8), -0.0d).isEmpty());
    }

    @Test
    void fragmentDoesNotCompileUnreachedSiblingPatternsAndDraftRulesMatchGo() throws Exception {
        byte[] fragDoc = "{\"definitions\":{\"good\":{\"type\":\"string\"},\"bad\":{\"pattern\":\"(\"}}}"
                .getBytes(StandardCharsets.UTF_8);
        assertEquals(0, JsonSchemaValidator.validate(fragDoc, "/definitions/good", "s").size());
        assertThrows(Exception.class, () -> JsonSchemaValidator.validate(fragDoc, "/definitions/bad", "s"));
        // Hybrid (no $schema) and draft-04 boolean exclusiveMinimum/exclusiveMaximum
        assertFalse(valid("{\"minimum\":5,\"exclusiveMinimum\":true}", "5"));
        assertTrue(valid("{\"minimum\":5,\"exclusiveMinimum\":true}", "6"));
        assertTrue(valid("{\"minimum\":5,\"exclusiveMinimum\":false}", "5"));
        assertFalse(valid("{\"maximum\":5,\"exclusiveMaximum\":true}", "5"));
        assertThrows(Exception.class, () -> valid("{\"exclusiveMinimum\":true}", "5"));
        // Draft-04 ignores draft-06/07 keywords (const, contains, propertyNames, if/then/else) and refuses boolean schemas
        String d4 = "\"$schema\":\"http://json-schema.org/draft-04/schema#\",";
        assertTrue(valid("{" + d4 + "\"const\":1}", "2"));
        assertTrue(valid("{" + d4 + "\"contains\":{\"type\":\"string\"}}", "[1]"));
        assertTrue(valid("{" + d4 + "\"propertyNames\":{\"minLength\":5}}", "{\"a\":1}"));
        assertTrue(valid("{" + d4 + "\"if\":{\"type\":\"number\"},\"then\":{\"minimum\":10}}", "1"));
        assertThrows(Exception.class, () -> valid("{" + d4 + "\"properties\":{\"a\":false}}", "{\"a\":1}"));
        // Draft-07 refuses boolean exclusiveMinimum
        assertThrows(Exception.class, () -> valid("{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"minimum\":5,\"exclusiveMinimum\":true}", "6"));
    }

    @Test
    void refPointersArePercentDecoded() throws Exception {
        String schema = "{\"properties\":{\"p\":{\"$ref\":\"#/definitions/a%20b\"}},\"definitions\":{\"a b\":{\"type\":\"string\"}}}";
        assertTrue(valid(schema, "{\"p\":\"s\"}"));
        assertFalse(valid(schema, "{\"p\":5}"));
    }

    @Test
    void fragmentSelectsTheSchemaButRefsStayInTheDocument() throws Exception {
        byte[] doc = ("{\"definitions\":{\"person\":{\"required\":[\"name\"]},\"t\":{\"$ref\":\"#/definitions/person\"}},\"required\":[\"zzz\"]}")
                .getBytes(StandardCharsets.UTF_8);
        assertEquals(1, JsonSchemaValidator.validate(doc, "/definitions/person", OM.readValue("{}", Object.class)).size());
        assertEquals(1, JsonSchemaValidator.validate(doc, "/definitions/t", OM.readValue("{}", Object.class)).size());
        assertEquals(0, JsonSchemaValidator.validate(doc, "/definitions/person", OM.readValue("{\"name\":1}", Object.class)).size());
        assertEquals(1, JsonSchemaValidator.validate(doc, "foo", OM.readValue("{}", Object.class)).size()); // not a pointer: the whole document
        assertThrows(Exception.class, () -> JsonSchemaValidator.validate(doc, "/definitions/nope", OM.readValue("{}", Object.class)));
    }

    @Test
    void recursiveRefHasNoInstanceDepthLimit() throws Exception {
        String schema = "{\"properties\":{\"n\":{\"$ref\":\"#\"}}}";
        assertTrue(valid(schema, "{\"n\":".repeat(200) + "{}" + "}".repeat(200)));
    }

    @Test
    void oneRegexCheckForPatternAndFormat() throws Exception {
        for (String re : new String[] {"(a{3}){334}", "a{1001}", "(a{500}){3}"}) {
            assertFalse(FormatChecks.isFormat("regex", re), re);
            assertThrows(Exception.class, () -> valid("{\"pattern\":" + OM.writeValueAsString(re) + "}", "\"\""), re);
        }
        // braces of \x{..}, \p{..} and \Q..\E are not repeat counts
        for (String re : new String[] {"^\\x{41}{600}$", "\\p{Greek}{900}", "\\Qa{5000}\\E"}) {
            assertTrue(FormatChecks.isFormat("regex", re), re);
        }
        assertTrue(valid("{\"pattern\":\"^\\\\x{41}{600}$\"}", "\"" + "A".repeat(600) + "\""));
    }
}
