package com.pila.credential.common;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.InputStream;

/** go-fixtures/parity-common-proofs.json: values produced by go-credential-sdk v1.14.1. */
final class Vectors {
    /** Throwaway test key (also used to produce the vectors). */
    static final String SECP_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

    private final JsonNode json;

    private Vectors(JsonNode json) {
        this.json = json;
    }

    static Vectors load() throws Exception {
        try (InputStream in = Vectors.class.getResourceAsStream("/go-fixtures/parity-common-proofs.json")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            return new Vectors(new ObjectMapper().readTree(in));
        }
    }

    String get(String name) {
        return json.get(name).asText();
    }

    static String hex(byte[] b) {
        return org.bouncycastle.util.encoders.Hex.toHexString(b);
    }
}
