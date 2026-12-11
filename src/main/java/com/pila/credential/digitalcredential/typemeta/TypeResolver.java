package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/** Where Type Metadata documents come from. Throw {@code TypeMetadataException(NOT_FOUND)} when there is none. */
@FunctionalInterface
public interface TypeResolver {
    byte[] metadata(TypeRef ref) throws Exception;

    /** Preloaded documents, found by their vct. */
    static TypeResolver statics(byte[]... documents) {
        if (documents == null || documents.length == 0) {
            throw new IllegalArgumentException("typemeta: statics needs at least one document");
        }
        Map<String, byte[]> byVct = new HashMap<>();
        for (int i = 0; i < documents.length; i++) {
            String vct;
            try {
                vct = Jose.decodeJsonStringMember(documents[i], "vct");
            } catch (JoseException e) {
                vct = null;
            }
            if (vct == null || vct.isEmpty()) {
                throw new IllegalArgumentException("typemeta: document " + i + " has no non-empty string vct");
            }
            if (byVct.put(vct, documents[i].clone()) != null) {
                throw new IllegalArgumentException("typemeta: document " + i + " has the vct of an earlier one");
            }
        }
        return ref -> {
            byte[] d = byVct.get(ref.vct());
            if (d == null) {
                throw new TypeMetadataException(Kind.NOT_FOUND, "no preloaded document for the vct");
            }
            return d.clone();
        };
    }

    /** Asks in order; only NOT_FOUND moves on. */
    static TypeResolver multi(TypeResolver... resolvers) {
        if (resolvers == null || resolvers.length == 0) {
            throw new IllegalArgumentException("typemeta: multi needs at least one resolver");
        }
        List<TypeResolver> all = List.of(resolvers); // refuses null elements
        return ref -> {
            for (TypeResolver r : all) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedException();
                }
                try {
                    return r.metadata(ref);
                } catch (TypeMetadataException e) {
                    if (e.kind() != Kind.NOT_FOUND) {
                        throw e;
                    }
                }
            }
            throw new TypeMetadataException(Kind.NOT_FOUND, "no resolver has a document for the vct");
        };
    }
}
