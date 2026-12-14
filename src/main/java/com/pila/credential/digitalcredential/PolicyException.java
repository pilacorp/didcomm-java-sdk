package com.pila.credential.digitalcredential;

/**
 * The caller's code or wiring is wrong (Go {@code dc.ErrPolicy}); the token is not judged. The cause, if any,
 * says which alg or key was unsupported or broken.
 */
public class PolicyException extends RuntimeException {
    PolicyException(String message) {
        this(message, null);
    }

    PolicyException(String message, Throwable cause) {
        super("dc: policy: " + message, cause);
    }
}
