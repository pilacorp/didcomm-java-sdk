package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.typemeta.TypeMetadata;

import java.util.List;
import java.util.Map;

/**
 * What a successful {@link SdJwtVc#verify} established.
 *
 * @param claims              the processed payload, numbers kept exact
 * @param issuer              "" when the token has no iss
 * @param akaVcts             empty when absent
 * @param keyBound            a Key Binding JWT was checked
 * @param keyBindingClaims    all its claims, or null
 * @param status              the accepted status value, or null (no status, or skipped)
 * @param statusSkipped       the credential has a status that was not checked
 * @param typeMetadata        the merged metadata, or null
 * @param typeMetadataSkipped why optional metadata was not processed, or null
 */
public record VerificationResult(Map<String, Object> claims, String issuer, String vct, List<String> akaVcts,
        boolean keyBound, Map<String, Object> keyBindingClaims, Integer status, boolean statusSkipped,
        TypeMetadata typeMetadata, Exception typeMetadataSkipped) {
}
