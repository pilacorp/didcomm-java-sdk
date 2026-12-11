package com.pila.credential.digitalcredential.issuerkey;

import com.pila.credential.jose.Jws;

import java.security.PublicKey;
import java.util.List;

/**
 * Maps an {@code iss} ("" when absent, always untrusted) to the issuer's keys. Throw
 * {@link IssuerNotSupportedException} for an issuer that is not yours (before any network call),
 * {@link NoUsableKeyException} when the issuer's answer gives no key, a JoseException INVALID_ARGUMENT only for a
 * programming mistake, and anything else when it could not be found out. The list may be empty.
 */
@FunctionalInterface
public interface IssuerKeyResolver {
    List<IssuerKey> keys(String iss) throws Exception;

    /** The one key the header names. Keys are never tried in turn. */
    static PublicKey select(List<IssuerKey> keys, Jws.Header header) throws NoUsableKeyException {
        if (keys == null || keys.isEmpty()) {
            throw new NoUsableKeyException("issuerkey: the resolver returned no key for this issuer");
        }
        PublicKey key = null;
        if (header.members().containsKey("kid")) {
            String kid = header.kid();
            if (kid.isEmpty()) {
                throw new NoUsableKeyException("issuerkey: header kid is not a non-empty string");
            }
            int n = 0;
            for (IssuerKey k : keys) {
                if (kid.equals(k.kid())) {
                    n++;
                    key = k.key();
                }
            }
            if (n != 1) {
                throw new NoUsableKeyException("issuerkey: " + n + " of the keys have the header kid, want 1");
            }
        } else {
            if (keys.size() != 1) {
                throw new NoUsableKeyException("issuerkey: no header kid and " + keys.size() + " keys, want 1");
            }
            key = keys.get(0).key();
        }
        if (key == null) {
            throw new NoUsableKeyException("issuerkey: the selected key is null");
        }
        return key;
    }

    /** Asks in order; only "not supported" moves on, every other answer is final. */
    static IssuerKeyResolver multi(IssuerKeyResolver... resolvers) {
        if (resolvers == null || resolvers.length == 0) {
            throw new IllegalArgumentException("issuerkey: multi needs at least one resolver");
        }
        List<IssuerKeyResolver> all = List.of(resolvers); // refuses null elements
        return iss -> {
            List<String> reasons = new java.util.ArrayList<>(); // why each resolver declined (Go multi.go)
            for (IssuerKeyResolver r : all) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedException();
                }
                try {
                    return r.keys(iss);
                } catch (IssuerNotSupportedException e) {
                    if (e.getMessage() != null && !e.getMessage().isEmpty()) {
                        reasons.add(e.getMessage());
                    }
                }
            }
            throw new IssuerNotSupportedException("issuerkey: no resolver accepts this issuer"
                    + (reasons.isEmpty() ? "" : ": " + String.join("; ", reasons)));
        };
    }
}
