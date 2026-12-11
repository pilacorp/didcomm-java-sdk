package com.pila.credential.digitalcredential;

/** A received token is rejected, with a stable code (Go {@code dc.Error}). */
public class DcException extends Exception {
    public enum Code {
        MALFORMED, TYP_INVALID, ISSUER_NOT_SUPPORTED, ISSUER_NOT_ACCEPTED, ISSUER_KEY_NOT_FOUND,
        ISSUER_KEY_UNAVAILABLE, ALG_NOT_ALLOWED, SIGNATURE_INVALID, DISCLOSURE_INVALID, EXPIRED, NOT_YET_VALID,
        AUDIENCE_MISMATCH, VCT_NOT_ACCEPTED, KB_MISSING, KB_UNEXPECTED, KB_UNSUPPORTED, KB_INVALID,
        KB_AUDIENCE_MISMATCH, KB_NONCE_MISMATCH, KB_SD_HASH_MISMATCH, TYPE_METADATA_NOT_FOUND,
        TYPE_METADATA_UNAVAILABLE, TYPE_METADATA_INVALID, TYPE_METADATA_VIOLATED, REVOKED, SUSPENDED,
        STATUS_NOT_ACCEPTED, STATUS_UNAVAILABLE
    }

    private final Code code;

    DcException(Code code, String message, Throwable cause) {
        super("dc: " + code + ": " + message, cause);
        this.code = code;
    }

    DcException(Code code, Throwable cause) {
        this(code, cause.getMessage(), cause);
    }

    DcException(Code code, String message) {
        this(code, message, null);
    }

    public Code code() {
        return code;
    }
}
