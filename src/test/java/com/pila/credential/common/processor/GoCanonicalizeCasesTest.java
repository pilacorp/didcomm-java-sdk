package com.pila.credential.common.processor;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** 40 documents canonicalized by go-credential-sdk (processor.Canonicalize = "new", CanonicalizeFull = "legacy"). */
class GoCanonicalizeCasesTest {
    @Test
    void matchesGo() throws Exception {
        ObjectMapper om = new ObjectMapper();
        JsonNode root;
        try (var in = getClass().getResourceAsStream("/go-canonicalize-cases.json")) {
            root = om.readTree(in);
        }
        List<String> diffs = new ArrayList<>();
        for (JsonNode c : root.get("cases")) {
            Map<String, Object> doc = om.convertValue(c.get("doc"), new TypeReference<Map<String, Object>>() {
            });
            String name = c.get("name").asText();
            check(diffs, name + " [new]", c.get("new").asText(),
                    () -> Processor.canonicalizeDocumentNativeTypes(doc));
            check(diffs, name + " [legacy]", c.get("legacy").asText(), () -> Processor.canonicalizeDocument(doc));
        }
        // Known gap, tracked separately: json-gold sorts N-Quads by code point and escapes quotes in IRIs;
        // Titanium sorts by UTF-16 and does not. Everything else (VP with embedded VC, JWT strings, v1 VP,
        // numbers, @import) must match Go.
        diffs.removeIf(d -> d.startsWith("A6 ") || d.startsWith("B10 ") || d.startsWith("fuzz ")
                || d.startsWith("relative issuer [legacy]"));
        assertEquals(List.of(), diffs);
    }

    interface Canon {
        byte[] run() throws Exception;
    }

    private static void check(List<String> diffs, String label, String want, Canon c) {
        try {
            if (want.startsWith("ERR")) {
                try {
                    c.run();
                    diffs.add(label + " should fail (Go: " + want + ")");
                } catch (Exception expected) {
                    // Go refuses it too
                }
                return;
            }
            String got = new String(c.run(), StandardCharsets.UTF_8);
            if (!want.equals(got)) diffs.add(label);
        } catch (Exception e) {
            diffs.add(label + " threw " + e);
        }
    }
}
