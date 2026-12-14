package com.pila.credential.jose;

import com.pila.credential.jose.JoseException.Code;

import java.security.KeyPair;
import java.security.PrivateKey;

/**
 * Computes JWS signatures with a key it keeps to itself (Go {@code jws.Signer}). A signer calling a key store
 * is cancelled the Java way, by interrupting the thread; whatever it throws surfaces as SIGNER_FAILED with the
 * cause kept.
 */
public interface JwsSigner {
    String alg();

    /** The 64-byte r||s signature over {@code base64url(header) "." base64url(payload)}. */
    byte[] sign(byte[] signingInput) throws Exception;

    /** A key store that signs a 32-byte digest, e.g. {@code digest("ES256K", signerProvider::sign)}. */
    @FunctionalInterface
    interface DigestFunction {
        byte[] sign(byte[] digest32) throws Exception;
    }

    static JwsSigner digest(String alg, DigestFunction fn) throws JoseException {
        Jws.checkAlg(alg);
        if (fn == null) {
            throw new JoseException(Code.INVALID_ARGUMENT, "jose: invalid argument: nil sign function");
        }
        return over(alg, fn);
    }

    /** In-memory key. */
    static JwsSigner of(PrivateKey key) throws JoseException {
        EcKeys.Private k = EcKeys.privateKey(key, null);
        return over(k.curve().alg, k::sign);
    }

    /** In-memory key pair; a public half that does not belong to the private key is refused. */
    static JwsSigner of(KeyPair pair) throws JoseException {
        if (pair == null || pair.getPublic() == null) {
            throw new JoseException(Code.BAD_KEY, "jws: bad key: nil key");
        }
        EcKeys.Private k = EcKeys.privateKey(pair.getPrivate(), pair.getPublic());
        return over(k.curve().alg, k::sign);
    }

    private static JwsSigner over(String alg, DigestFunction sign) {
        return new JwsSigner() {
            @Override
            public String alg() {
                return alg;
            }

            @Override
            public byte[] sign(byte[] signingInput) throws Exception {
                return sign.sign(Jose.sha256(signingInput));
            }
        };
    }
}
