package com.pila.credential.vc;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** DI-227 to DI-230 and DI-232 (docs/parity/04-proofs-and-canonicalization.md). */
class ParitySchemaTest {

    private static Map<String, Object> credential(Object schema) {
        Map<String, Object> m = new HashMap<>();
        m.put("@context", List.of("https://www.w3.org/ns/credentials/v2"));
        m.put("type", List.of("VerifiableCredential"));
        m.put("issuer", "did:example:i");
        m.put("credentialSubject", Map.of("age", 1));
        m.put("credentialSchema", schema);
        return m;
    }

    @Test
    void schemaCases() {
        Map<String, String> schemas = Map.of("a", "{\"type\":\"object\"}", "b", "{\"required\":[\"missing\"]}");
        CredentialOptions opts = new CredentialOptions().withSchemaValidation()
                .withSchemaLoader(id -> schemas.getOrDefault(id, "").getBytes(StandardCharsets.UTF_8));
        assertDoesNotThrow(() -> CredentialSupport.validateSchema(credential(Map.of("id", "a")), opts));
        for (Object schema : List.of(Map.of(), Map.of("id", ""), Map.of("id", 1), Map.of("id", "empty"),
                List.of(Map.of("id", "a"), Map.of("id", "b")))) {
            assertThrows(Exception.class, () -> CredentialSupport.validateSchema(credential(schema), opts),
                    String.valueOf(schema));
        }
        for (String key : List.of("@context", "type", "issuer", "credentialSubject", "credentialSchema")) {
            Map<String, Object> m = credential(Map.of("id", "a"));
            m.put(key, "");
            assertThrows(Exception.class, () -> CredentialSupport.validateSchema(m, opts), key);
        }
    }
}
