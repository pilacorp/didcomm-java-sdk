package com.pila.credential.common.jsonmap;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.common.dto.Proof;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A Proof built in code (external signing) carries id, expires, nonce, previousProof and an array domain. */
class ProofFieldsTest {
    @Test
    void codeBuiltProofConfigKeepsThem() throws Exception {
        JSONMap doc = new JSONMap();
        doc.put("@context", List.of("https://www.w3.org/ns/credentials/v2"));
        Proof p = new Proof();
        p.setType("DataIntegrityProof");
        p.setCryptosuite("ecdsa-rdfc-2019");
        p.setId("urn:uuid:p1");
        p.setExpires("2030-01-01T00:00:00Z");
        p.setNonce("n1");
        p.setPreviousProof(List.of("urn:uuid:p0"));
        p.setDomain(List.of("a.example", "b.example"));
        Map<String, Object> cfg = doc.ecdsaProofConfig(p);
        assertEquals("urn:uuid:p1", cfg.get("id"));
        assertEquals("2030-01-01T00:00:00Z", cfg.get("expires"));
        assertEquals("n1", cfg.get("nonce"));
        assertEquals(List.of("urn:uuid:p0"), cfg.get("previousProof"));
        assertEquals(List.of("a.example", "b.example"), cfg.get("domain"));
    }

    /** Go dto.Proof.ToMap drops "" only for typed scalars; domain, previousProof and extra members keep it (it hashes a triple). */
    @Test
    void emptyStringsAreDroppedOnlyForTypedScalars() throws Exception {
        JSONMap doc = new JSONMap();
        doc.put("@context", List.of("https://www.w3.org/ns/credentials/v2"));
        Map<String, Object> raw = new LinkedHashMap<>();
        for (String k : new String[] {"type", "challenge", "domain", "previousProof", "id", "customX", "nonce"}) {
            raw.put(k, "type".equals(k) ? "DataIntegrityProof" : "");
        }
        Map<String, Object> cfg = doc.ecdsaProofConfig(JSONMap.parseRawToProof(raw));
        cfg.remove("@context");
        assertEquals(Map.of("type", "DataIntegrityProof", "customX", "", "domain", "", "previousProof", ""), cfg);
    }

    @Test
    void parsedProofExposesThem() throws Exception {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("type", "DataIntegrityProof");
        raw.put("id", "urn:uuid:p1");
        raw.put("nonce", "n1");
        raw.put("previousProof", "urn:uuid:p0");
        raw.put("domain", List.of("a.example"));
        Proof p = JSONMap.parseRawToProof(raw);
        assertEquals("urn:uuid:p1", p.getId());
        assertEquals("n1", p.getNonce());
        assertEquals("urn:uuid:p0", p.getPreviousProof());
        assertEquals(List.of("a.example"), p.getDomain());
    }
}
