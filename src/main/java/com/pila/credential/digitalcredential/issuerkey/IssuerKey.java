package com.pila.credential.digitalcredential.issuerkey;

import java.security.PublicKey;

/**
 * A key an issuer publishes (Go {@code issuerkey.PublicKey}).
 *
 * @param kid may be empty or null
 * @param key the curve decides the alg
 */
public record IssuerKey(String kid, PublicKey key) {
}
