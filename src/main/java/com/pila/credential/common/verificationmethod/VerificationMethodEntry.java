package com.pila.credential.common.verificationmethod;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Getter;
import lombok.Setter;

/**
 * VerificationMethodEntry represents a single verification method in a DID Document.
 */
@Getter
@Setter
@com.fasterxml.jackson.annotation.JsonIgnoreProperties(ignoreUnknown = true)
public class VerificationMethodEntry {
    @JsonProperty("id")
    private String id;

    @JsonProperty("type")
    private String type;

    @JsonProperty("controller")
    private String controller;

    @JsonProperty("publicKeyHex")
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private String publicKeyHex;

    @JsonProperty("publicKeyJwk")
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private JWK publicKeyJwk;

    @JsonProperty("publicKeyMultibase")
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private String publicKeyMultibase;

    @JsonProperty("revoked")
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private String revoked;

    @JsonProperty("revocationReason")
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private String revocationReason;
}
