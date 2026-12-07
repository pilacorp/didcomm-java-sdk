package com.pila.credential.digitalcredential.statuslist;

/** Why {@link StatusListChecker} refused a Status List Token or reference. */
public class StatusListException extends Exception {
    public enum Kind {
        INDEX_OUT_OF_BOUNDS, URI_NOT_SUPPORTED, TOKEN_TYPE, SUBJECT_MISMATCH, ISSUER_MISMATCH, ISSUED_IN_FUTURE,
        TOO_OLD
    }

    private final Kind kind;

    public StatusListException(Kind kind, String message) {
        super("statuslist: " + message);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
