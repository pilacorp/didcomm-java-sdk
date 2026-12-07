package com.pila.credential.didv1;

import java.util.Map;

/** Input of {@link DIDGenerator#generateDID}; every field is optional. */
public record CreateDID(String type, Map<String, Object> metadata, String hash) {
}
