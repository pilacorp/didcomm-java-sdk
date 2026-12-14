package com.pila.credential.digitalcredential.statuslist;

/** Reads the status of a credential issued by {@code iss}. */
@FunctionalInterface
public interface StatusChecker {
    /** @return the raw status value (0 valid, 1 invalid, 2 suspended) */
    int status(StatusRef ref, String iss) throws Exception;
}
