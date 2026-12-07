package com.pila.credential.digitalcredential.issuerkey;

/** The issuer answered, and the answer gives no key. */
public class NoUsableKeyException extends Exception {
    public NoUsableKeyException(String message) {
        super(message);
    }
}
