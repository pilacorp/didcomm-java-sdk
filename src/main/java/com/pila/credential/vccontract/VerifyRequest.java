package com.pila.credential.vccontract;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.ArrayList;
import java.util.List;

/**
 * Merkle proof components for the deprecated on-chain verifyVC path. JSON uses Go's field names; the Java
 * names are accepted on input.
 */
public class VerifyRequest {
    /** Issuer's Ethereum address (0x...). */
    @JsonProperty("IssuerAddress")
    @JsonAlias("issuerAddress")
    public String issuerAddress;
    @JsonProperty("TreeIndex")
    @JsonAlias("treeIndex")
    public long treeIndex;
    /** VC hash as 32-byte hex, with or without 0x. */
    @JsonProperty("Leaf")
    @JsonAlias("leaf")
    public String leaf;
    /** Ordered sibling hashes; empty for a single-leaf tree. */
    @JsonProperty("Proof")
    @JsonAlias("proof")
    public List<String> proof = new ArrayList<>();

    /** Checks the request is well-formed before hitting the chain; throws IllegalArgumentException. */
    public void validate() {
        Validation.validateProofFields(issuerAddress, leaf, proof);
    }
}
