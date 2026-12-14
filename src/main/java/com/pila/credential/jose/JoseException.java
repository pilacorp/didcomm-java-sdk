package com.pila.credential.jose;

import java.util.EnumSet;

/**
 * Every refusal of the jose layer. Go matches error sentinels with {@code errors.Is}; here one exception carries
 * the set of {@link Code}s it matches ({@link #is}), so a failure can be, say, both KB_INVALID and MALFORMED.
 */
public class JoseException extends Exception {
    public enum Code {
        /** Received data has the wrong shape. */
        MALFORMED,
        /** A caller mistake. */
        INVALID_ARGUMENT,
        /** An alg the caller supplied is not implemented (never an alg read from a token). */
        UNSUPPORTED_ALG,
        UNSUPPORTED_KEY,
        ALG_NOT_ALLOWED,
        ALG_KEY_MISMATCH,
        BAD_SIGNATURE,
        /** jws.ErrBadKey: a supported kind of key that is broken. */
        BAD_KEY,
        /** jwk.ErrBadKey. */
        BAD_JWK,
        UNSUPPORTED_HEADER,
        SIGNER_FAILED,
        SELF_CHECK,
        EXPIRED,
        NOT_YET_VALID,
        AUDIENCE,
        KB_INVALID,
        KB_AUDIENCE,
        KB_NONCE,
        KB_SD_HASH,
        /** A cnf this SDK cannot bind to (Go dc.ErrKeyBindingUnsupported). */
        KEY_BINDING_UNSUPPORTED
    }

    private final EnumSet<Code> codes;

    public JoseException(Code code, String message) {
        super(message);
        this.codes = EnumSet.of(code);
    }

    /** A JoseException cause also lends its codes. */
    public JoseException(Code code, String message, Throwable cause) {
        super(message, cause);
        this.codes = EnumSet.of(code);
        if (cause instanceof JoseException j) {
            codes.addAll(j.codes);
        }
    }

    public boolean is(Code code) {
        return codes.contains(code);
    }
}
