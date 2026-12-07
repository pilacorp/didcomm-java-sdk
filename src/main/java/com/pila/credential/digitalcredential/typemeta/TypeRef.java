package com.pila.credential.digitalcredential.typemeta;

/** A type and, when the referrer pins it, the integrity metadata of its document ("" or null: none). */
public record TypeRef(String vct, String integrity) {
    public TypeRef {
        integrity = integrity == null ? "" : integrity;
    }
}
