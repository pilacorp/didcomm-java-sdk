package com.pila.credential.didv1;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/** The result of {@link DIDGenerator#generateDID}; Jackson writes the Go wire format. */
public record DID(String did, Secret secret, DIDDocument document, EthereumDIDRegistry.SubmitDIDTX transaction) {

    public record Secret(String privateKeyHex) {
        @Override
        public String toString() {
            return "Secret[redacted]";
        }
    }

    public record DIDDocument(
            @JsonProperty("@context") List<String> context,
            String id,
            String controller,
            List<VerificationMethod> verificationMethod,
            List<String> authentication,
            List<String> assertionMethod,
            @JsonProperty("didDocumentMetadata") Map<String, Object> documentMetadata) {
    }

    public record VerificationMethod(String id, String type, String controller,
            @JsonInclude(JsonInclude.Include.NON_EMPTY) String publicKeyHex) {
    }
}
