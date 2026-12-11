package com.pila.credential.common.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonIgnore;
import lombok.Getter;
import lombok.Setter;

/**
 * Proof represents a Linked Data Proof for a Verifiable Credential.
 */
@Getter
@Setter
public class Proof {
    @JsonProperty("type")
    private String type;

    @JsonProperty("created")
    private String created;

    @JsonProperty("verificationMethod")
    private String verificationMethod;

    @JsonProperty("proofPurpose")
    private String proofPurpose;

    @JsonProperty("proofValue")
    private String proofValue;

    @JsonProperty("jws")
    private String jws;

    @JsonProperty("disclosures")
    private String[] disclosures;

    @JsonProperty("cryptosuite")
    private String cryptosuite;

    @JsonProperty("challenge")
    private String challenge;

    /** A string or an array of strings (Go {@code StringOrStrings}). */
    @JsonProperty("domain")
    private Object domain;

    @JsonProperty("id")
    private String id;

    @JsonProperty("expires")
    private String expires;

    @JsonProperty("nonce")
    private String nonce;

    /** A string or an array of strings (Go {@code StringOrStrings}). */
    @JsonProperty("previousProof")
    private Object previousProof;

    /** Raw signature of the external JWT flow; never part of a proof object. */
    @JsonIgnore
    private byte[] signature;

    /**
     * Every property of the proof object this was parsed from, in document order. The proof
     * configuration is the whole proof minus its signature field (Data Integrity 4.4), so
     * verification hashes this, not the typed fields. Null for a proof built in code.
     */
    @JsonIgnore
    private java.util.Map<String, Object> raw;

    /**
     * The proof as a JSON proof object (Go {@code dto.Proof.ToMap}): the properties it was parsed from, then every
     * non-empty typed field on top. A one-value domain / previousProof is written as a plain string.
     */
    public java.util.Map<String, Object> toMap() {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        if (raw != null) {
            m.putAll(raw);
        }
        String[][] scalars = { { "type", type }, { "created", created }, { "verificationMethod", verificationMethod },
                { "proofPurpose", proofPurpose }, { "proofValue", proofValue }, { "jws", jws },
                { "cryptosuite", cryptosuite }, { "id", id }, { "expires", expires }, { "challenge", challenge },
                { "nonce", nonce } };
        for (String[] f : scalars) {
            put(m, f[0], f[1]);
        }
        putStrings(m, "domain", domain);
        putStrings(m, "previousProof", previousProof);
        return m;
    }

    /**
     * domain / previousProof: Go's omitempty is on the slice, so {@code [""]} (and a parsed {@code ""}) stays, as
     * the proof configuration hashes it.
     */
    private void putStrings(java.util.Map<String, Object> m, String key, Object value) {
        boolean emptyMember = value instanceof java.util.List<?> l ? l.size() == 1 && "".equals(l.get(0))
                : "".equals(value) && raw != null && "".equals(raw.get(key));
        put(m, key, value);
        if (emptyMember) {
            m.put(key, "");
        }
    }

    private static void put(java.util.Map<String, Object> m, String key, Object value) {
        if (value instanceof java.util.List<?> l && l.size() == 1) {
            value = l.get(0);
        } else if (value == null) {
            // unset: a parsed null or empty value is dropped, a value of an unexpected type is kept as read
            Object read = m.get(key);
            if (read == null || "".equals(read)) {
                m.remove(key);
            }
            return;
        }
        if ("".equals(value) || (value instanceof java.util.List<?> e && e.isEmpty())) {
            m.remove(key);
        } else {
            m.put(key, value);
        }
    }
}
