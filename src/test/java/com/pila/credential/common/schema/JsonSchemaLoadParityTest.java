package com.pila.credential.common.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Load-time parity with gojsonschema v1.2.0 (schema.go parseSchema): keyword value/type checks, {@code $ref}
 * targets compiled whether or not the instance reaches them, draft-04 boolean additionalProperties/additionalItems,
 * and the draft of a selected fragment. Every expectation below is the verdict of a gojsonschema v1.2.0 run
 * ({@code NewReferenceLoader(file + fragment)}); a Go panic counts as a refusal.
 */
class JsonSchemaLoadParityTest {
    private static final ObjectMapper OM = new ObjectMapper();
    private static final String D4 = "\"$schema\":\"http://json-schema.org/draft-04/schema#\",";
    private static final String D6 = "\"$schema\":\"http://json-schema.org/draft-06/schema#\",";
    private static final String D7 = "\"$schema\":\"http://json-schema.org/draft-07/schema#\",";

    /** "ERR" when loading or validating throws, else "valid" / "invalid". */
    private static String verdict(String schema, String fragment, String instance) throws Exception {
        try {
            return JsonSchemaValidator.validate(schema.getBytes(StandardCharsets.UTF_8), fragment,
                    OM.readValue(instance, Object.class)).isEmpty() ? "valid" : "invalid";
        } catch (Exception e) {
            return "ERR";
        }
    }

    private static final String[] VALUES = {
        "null",
        "true",
        "false",
        "0",
        "1",
        "-1",
        "1.0",
        "1e2",
        "-0",
        "2.5",
        "\"a\"",
        "\"\"",
        "\"(\"",
        "[]",
        "[1]",
        "[\"a\"]",
        "[\"a\",\"a\"]",
        "[1,1.0]",
        "[true]",
        "[{}]",
        "{}",
        "{\"a\":1}",
        "{\"a\":{}}",
        "{\"a\":true}",
        "{\"a\":[]}",
        "{\"a\":[\"x\"]}",
        "{\"(\":{}}",
        "{\"a\":[1]}",
        "9223372036854775807",
        "9223372036854775808",
        "\"string\"",
        "[\"string\",\"string\"]",
        "[\"string\",\"null\"]",
        "{\"type\":\"string\"}",
    };

    // Index into VALUES of the keyword values gojsonschema v1.2.0 refuses at load: {drafts, keyword, refused indexes}.
    // Drafts: - none (hybrid), 4, 6, 7. Every other value of VALUES must load.
    private static final String[][] REFUSED = {
        {"-467", "type", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,33"},
        {"-467", "enum", "0,1,2,3,4,5,6,7,8,9,10,11,12,16,17,20,21,22,23,24,25,26,27,28,29,30,31,33"},
        {"-467", "const", ""},
        {"-67", "properties", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,24,25,27,28,29,30,31,32,33"},
        {"4", "properties", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,23,24,25,27,28,29,30,31,32,33"},
        {"-467", "required", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,33"},
        {"-467", "additionalProperties", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"-67", "patternProperties", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,24,25,26,27,28,29,30,31,32,33"},
        {"4", "patternProperties", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "items", "0,3,4,5,6,7,8,9,10,11,12,14,15,16,17,28,29,30,31,32"},
        {"4", "items", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,28,29,30,31,32"},
        {"-467", "additionalItems", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"-467", "minItems", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-467", "maxItems", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-467", "uniqueItems", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "contains", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"4", "contains", ""},
        {"-467", "minLength", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-467", "maxLength", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-467", "pattern", "0,1,2,3,4,5,6,7,8,9,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
        {"-467", "format", "0,1,2,3,4,5,6,7,8,9,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
        {"-467", "minimum", "0,1,2,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"-467", "maximum", "0,1,2,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"-", "exclusiveMinimum", "0,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"4", "exclusiveMinimum", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"67", "exclusiveMinimum", "0,1,2,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"-", "exclusiveMaximum", "0,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"4", "exclusiveMaximum", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"67", "exclusiveMaximum", "0,1,2,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"-467", "multipleOf", "0,1,2,3,5,8,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,30,31,32,33"},
        {"-467", "minProperties", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-467", "maxProperties", "0,1,2,5,6,7,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,29,30,31,32,33"},
        {"-67", "propertyNames", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"4", "propertyNames", ""},
        {"-67", "dependencies", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,27,28,29,30,31,32,33"},
        {"4", "dependencies", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,23,27,28,29,30,31,32,33"},
        {"-67", "allOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"4", "allOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "anyOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"4", "anyOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "oneOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"4", "oneOf", "0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "not", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"4", "not", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"-7", "if", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"46", "if", ""},
        {"-7", "then", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"46", "then", ""},
        {"-7", "else", "0,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,28,29,30,31,32"},
        {"46", "else", ""},
        {"-67", "definitions", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,24,25,27,28,29,30,31,32,33"},
        {"4", "definitions", "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,21,23,24,25,27,28,29,30,31,32,33"},
        {"-467", "$ref", "0,1,2,3,4,5,6,7,8,9,10,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33"},
        {"-67", "$id", "0,1,2,3,4,5,6,7,8,9,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
        {"4", "$id", ""},
        {"-4", "id", "0,1,2,3,4,5,6,7,8,9,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
        {"67", "id", ""},
        {"-467", "title", "0,1,2,3,4,5,6,7,8,9,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
        {"-467", "description", "0,1,2,3,4,5,6,7,8,9,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,31,32,33"},
    };

    private static final String[][] LOAD_CASES = {
        {"{\"minLength\":5,\"maxLength\":2}", "ERR"},
        {"{\"minProperties\":5,\"maxProperties\":2}", "ERR"},
        {"{\"minItems\":5,\"maxItems\":2}", "ok"},
        {"{\"required\":[\"a\",\"a\"]}", "ERR"},
        {"{\"enum\":[1,1.0]}", "ERR"},
        {"{\"enum\":[{\"a\":1,\"b\":2},{\"b\":2,\"a\":1}]}", "ERR"},
        {"{\"enum\":[0,-0.0]}", "ok"},
        {"{\"enum\":[]}", "ok"},
        {"{\"required\":[]}", "ok"},
        {"{\"type\":[]}", "ok"},
        {"{\"exclusiveMinimum\":true}", "ERR"},
        {"{\"exclusiveMinimum\":true,\"minimum\":1}", "ok"},
        {"{\"exclusiveMinimum\":1}", "ok"},
        {"{\"minimum\":\"a\",\"exclusiveMinimum\":true}", "ERR"},
        {"{\"multipleOf\":0}", "ERR"},
        {"{\"multipleOf\":-2}", "ERR"},
        {"{\"multipleOf\":0.5}", "ok"},
        {"{\"multipleOf\":-0.0}", "ERR"},
        {"{\"multipleOf\":\"2\"}", "ERR"},
        {"{\"required\":\"a\"}", "ERR"},
        {"{\"additionalProperties\":\"no\"}", "ERR"},
        {"{\"uniqueItems\":\"yes\"}", "ERR"},
        {"{\"$ref\":\"#/definitions/x\",\"pattern\":\"(\",\"definitions\":{\"x\":{}}}", "ok"},
        {"{\"$ref\":\"#/definitions/x\",\"definitions\":{\"x\":{\"pattern\":\"(\"}}}", "ERR"},
        {"{\"$ref\":\"#/definitions/x\",\"definitions\":{\"x\":5}}", "ERR"},
        {"{\"$ref\":\"#/definitions/nope\"}", "ERR"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#\"}}}", "ok"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"pattern\":\"(\"}}}", "ERR"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"minLength\":-1}}}", "ERR"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":true}}", "ok"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":true}}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"const\":1,\"exclusiveMinimum\":true}}}", "ERR"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"exclusiveMinimum\":true}}}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"exclusiveMinimum\":true,\"minimum\":1}}}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"additionalProperties\":false,\"additionalItems\":false}", "ok"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"additionalProperties\":false,\"additionalItems\":false,\"items\":[{}]}", "ok"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"type\":\"string\"}},\"additionalProperties\":false}", "ok"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"items\":[true]}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"items\":true}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"dependencies\":{\"a\":true}}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"not\":true}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"allOf\":[true]}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"a\":true}}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-06/schema#\",\"definitions\":{\"a\":true},\"properties\":{\"a\":true,\"b\":false}}", "ok"},
        {"true", "ok"},
        {"false", "ok"},
        {"5", "ERR"},
        {"\"s\"", "ERR"},
        {"[]", "ERR"},
        {"null", "ERR"},
        {"{\"$schema\":5}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"id\":5}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"id\":5}", "ok"},
        {"{\"id\":5}", "ERR"},
        {"{\"$id\":5}", "ERR"},
        {"{\"$id\":\"http://x/y\"}", "ok"},
        {"{\"$ref\":\"http://example.invalid/x\"}", "ERR"},
        {"{\"allOf\":[{\"$ref\":\"#/definitions/x\"},{\"$ref\":\"#/definitions/x\",\"pattern\":\"(\"}],\"definitions\":{\"x\":{}}}", "ERR"},
        {"{\"allOf\":[{\"$ref\":\"#/definitions/x\",\"pattern\":\"(\"},{\"$ref\":\"#/definitions/x\"}],\"definitions\":{\"x\":{}}}", "ok"},
        {"{\"$ref\":\"#/definitions/x\",\"definitions\":{\"x\":{\"$ref\":\"#/definitions/y\"},\"y\":{\"pattern\":\"(\"}}}", "ERR"},
        {"{\"$ref\":\"#/type\",\"type\":\"string\"}", "ERR"},
        {"{\"$ref\":\"#/required\",\"required\":[\"a\"]}", "ERR"},
        {"{\"$ref\":\"#/properties/a\",\"properties\":{\"a\":{\"minLength\":-1}}}", "ERR"},
        {"{\"$ref\":\"#/definitions/a%20b\",\"definitions\":{\"a b\":{\"pattern\":\"(\"}}}", "ERR"},
        {"{\"$ref\":\"#/definitions/x~0y\",\"definitions\":{\"x~y\":{\"pattern\":\"(\"}}}", "ERR"},
        {"{\"properties\":{\"a\":{\"$ref\":\"#/definitions/r\"}},\"definitions\":{\"r\":{\"properties\":{\"n\":{\"$ref\":\"#/definitions/r\"}}}}}", "ok"},
        {"{\"definitions\":{\"a\":{\"type\":\"string\"}},\"id\":\"x\",\"$id\":5}", "ok"},
        {"{\"definitions\":{\"a\":{\"type\":\"string\"}},\"id\":5,\"$id\":\"x\"}", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"properties\":{\"a\":{\"$ref\":\"#/definitions/b\"}},\"definitions\":{\"b\":{\"exclusiveMinimum\":1}}}", "ok"},
    };

    private static final String[][] VERDICTS = {
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/bad\"}}}}}", "/definitions/good", "{}", "ERR"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/bad\"}}}}}", "/definitions/good", "\"s\"", "ERR"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/bad\"}}}}}", "/definitions/good", "{\"a\":\"x\"}", "ERR"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"allOf\":[{\"$ref\":\"#/definitions/mid\"}]},\"mid\":{\"items\":{\"$ref\":\"#/definitions/bad\"}}}}", "/definitions/good", "5", "ERR"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"type\":\"string\"}}}", "/definitions/good", "\"s\"", "valid"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"$ref\":\"#/definitions/good2\"},\"good2\":{\"type\":\"string\"}}}", "/definitions/good", "\"s\"", "valid"},
        {"{\"definitions\":{\"bad\":{\"pattern\":\"(\"},\"good\":{\"$ref\":\"#/definitions/loop\"},\"loop\":{\"properties\":{\"n\":{\"$ref\":\"#/definitions/loop\"}}}}}", "/definitions/good", "{}", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"type\":\"string\"}},\"additionalProperties\":false}", "", "{\"a\":\"x\"}", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"type\":\"string\"}},\"additionalProperties\":false}", "", "{\"a\":\"x\",\"b\":1}", "invalid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"properties\":{\"a\":{\"type\":\"string\"}},\"additionalProperties\":true}", "", "{\"a\":\"x\",\"b\":1}", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"items\":[{\"type\":\"string\"}],\"additionalItems\":false}", "", "[\"x\"]", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"items\":[{\"type\":\"string\"}],\"additionalItems\":false}", "", "[\"x\",1]", "invalid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"items\":[{\"type\":\"string\"}],\"additionalItems\":true}", "", "[\"x\",1]", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"additionalItems\":false}", "", "[1,2]", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"items\":[{\"type\":\"string\"}],\"additionalItems\":false}", "", "[\"x\",1]", "invalid"},
        {"{\"items\":[{\"type\":\"string\"}],\"additionalItems\":false}", "", "[\"x\"]", "valid"},
        {"{\"items\":[],\"additionalItems\":false}", "", "[1]", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"if\":{\"type\":\"number\"},\"then\":{\"minimum\":10}}}}", "/definitions/f", "1", "invalid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"const\":1}}}", "/definitions/f", "2", "invalid"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"definitions\":{\"f\":{\"minimum\":5,\"exclusiveMinimum\":true}}}", "/definitions/f", "6", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"definitions\":{\"f\":{\"minimum\":5,\"exclusiveMinimum\":true}}}", "/definitions/f", "5", "invalid"},
        {"{\"$schema\":5,\"definitions\":{\"f\":{\"type\":\"string\"}}}", "/definitions/f", "\"s\"", "valid"},
        {"{\"$schema\":5,\"definitions\":{\"f\":{\"type\":\"string\"}}}", "", "\"s\"", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"if\":{\"type\":\"number\"},\"then\":{\"minimum\":10}}}}", "/definitions/f", "1", "invalid"},
        {"{\"definitions\":{\"f\":{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"const\":1}}}", "/definitions/f", "2", "valid"},
        {"{\"definitions\":{\"f\":{\"$schema\":5}}}", "/definitions/f", "2", "ERR"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/g\"}}},\"g\":{\"const\":1}}}", "/definitions/f", "{\"a\":2}", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"definitions\":{\"f\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/g\"}}},\"g\":{\"const\":1}}}", "/definitions/f", "{\"a\":2}", "invalid"},
        {"{\"definitions\":{\"f\":{\"properties\":{\"a\":{\"$ref\":\"#/definitions/g\"}}},\"g\":{\"const\":1}}}", "/definitions/f", "{\"a\":2}", "invalid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"$ref\":\"#/definitions/g\"},\"g\":{\"const\":1}}}", "/definitions/f", "2", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"f\":{\"$ref\":\"#/definitions/g\"},\"g\":{\"if\":{\"type\":\"number\"},\"then\":{\"minimum\":10}}}}", "", "1", "valid"},
        {"{\"$schema\":\"http://json-schema.org/draft-04/schema#\",\"definitions\":{\"g\":{\"const\":1}},\"properties\":{\"a\":{\"$ref\":\"#/definitions/g\"}}}", "", "{\"a\":2}", "valid"},
        {"{\"required\":\"a\"}", "", "{}", "ERR"},
        {"{\"additionalProperties\":\"no\"}", "", "{}", "ERR"},
        {"{\"uniqueItems\":\"yes\"}", "", "[1]", "ERR"},
        {"{\"multipleOf\":0}", "", "1", "ERR"},
        {"{\"multipleOf\":-2}", "", "1", "ERR"},
    };

    @Test
    void keywordValuesAreCheckedAtLoadLikeGo() throws Exception {
        for (String[] row : REFUSED) {
            Set<Integer> refused = new HashSet<>();
            if (!row[2].isEmpty()) {
                Arrays.stream(row[2].split(",")).forEach(s -> refused.add(Integer.parseInt(s)));
            }
            String kw = row[1];
            for (char d : row[0].toCharArray()) {
                String prefix = d == '4' ? D4 : d == '6' ? D6 : d == '7' ? D7 : "";
                if (kw.equals("exclusiveMinimum")) prefix += "\"minimum\":0,";
                if (kw.equals("exclusiveMaximum")) prefix += "\"maximum\":0,";
                for (int i = 0; i < VALUES.length; i++) {
                    if (kw.equals("$ref") && VALUES[i].equals("\"\"")) continue; // Go overflows its stack on a self reference
                    String schema = "{" + prefix + "\"" + kw + "\":" + VALUES[i] + "}";
                    assertEquals(refused.contains(i) ? "ERR" : "ok", "ERR".equals(verdict(schema, "", "null")) ? "ERR" : "ok",
                            "draft " + d + " " + schema);
                }
            }
        }
    }

    @Test
    void schemasLoadOrFailLikeGo() throws Exception {
        for (String[] c : LOAD_CASES) {
            assertEquals(c[1], "ERR".equals(verdict(c[0], "", "null")) ? "ERR" : "ok", c[0]);
        }
    }

    @Test
    void verdictsMatchGo() throws Exception {
        for (String[] c : VERDICTS) {
            assertEquals(c[3], verdict(c[0], c[1], c[2]), c[0] + " # " + c[1] + " | " + c[2]);
        }
    }
}
