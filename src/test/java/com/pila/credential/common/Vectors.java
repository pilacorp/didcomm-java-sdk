package com.pila.credential.common;

import org.bouncycastle.asn1.sec.SECNamedCurves;

import java.math.BigInteger;

/** The throwaway secp256k1 test key shared by the parity tests, and its compressed public key. */
final class Vectors {
    static final String SECP_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

    private Vectors() {
    }

    static String secpPublic() {
        return hex(SECNamedCurves.getByName("secp256k1").getG()
                .multiply(new BigInteger(SECP_KEY.substring(2), 16)).getEncoded(true));
    }

    static String hex(byte[] b) {
        return org.bouncycastle.util.encoders.Hex.toHexString(b);
    }
}
