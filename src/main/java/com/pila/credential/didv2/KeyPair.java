package com.pila.credential.didv2;

public final class KeyPair {
    public String privateKeyHex;
    public String publicKeyHex;
    public String address;
    public String p256X;
    public String p256Y;

    // Go KeyPair getters: an empty string (no error) when the value is missing.

    public String getPrivateKeyHex() {
        return privateKeyHex == null ? "" : privateKeyHex;
    }

    public String getPublicKeyHex() {
        return publicKeyHex == null ? "" : publicKeyHex;
    }

    public String getAddress() {
        return address == null ? "" : address;
    }

    public String getDID(String method) {
        return address == null || method == null || method.isEmpty() ? "" : Types.toDID(method, address);
    }
}
