package com.pila.credential.digitalcredential.typemeta;

/** A Type Metadata failure. */
public class TypeMetadataException extends Exception {
    public enum Kind {
        /** No document for the root type. */
        NOT_FOUND,
        /** A document is invalid (a missing parent included). */
        INVALID,
        /** The claim metadata is invalid. */
        CLAIMS,
        /** The extends chain loops. */
        CYCLE,
        /** The payload violates the claim metadata. */
        VIOLATED
    }

    private final Kind kind;

    public TypeMetadataException(Kind kind, String message) {
        super("typemeta: " + message);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
