package com.pila.credential.digitalcredential.issuerkey;

/** The resolver does not handle this issuer at all. */
public class IssuerNotSupportedException extends Exception {
    public IssuerNotSupportedException(String message) {
        super(message);
    }
}
