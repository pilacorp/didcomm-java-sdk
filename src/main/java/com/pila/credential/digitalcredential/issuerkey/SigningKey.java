package com.pila.credential.digitalcredential.issuerkey;

import com.pila.credential.jose.Jwk;
import com.pila.credential.jose.JwsSigner;

import java.security.KeyPair;
import java.security.PublicKey;

/** An issuer's signing key: the signer, the public half that checks it, and the kid (may be empty or null). */
public record SigningKey(JwsSigner signer, PublicKey publicKey, String kid) {
    public static SigningKey of(KeyPair pair, String kid) throws com.pila.credential.jose.JoseException {
        Jwk.alg(pair.getPublic());
        return new SigningKey(JwsSigner.of(pair), pair.getPublic(), kid);
    }
}
