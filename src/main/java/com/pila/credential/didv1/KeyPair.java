package com.pila.credential.didv1;

/** A generated key pair and its DID identifier. */
public record KeyPair(String address, String publicKey, String privateKey, String identifier) {
    @Override
    public String toString() {
        return "KeyPair[address=" + address + ", identifier=" + identifier + "]";
    }
}
