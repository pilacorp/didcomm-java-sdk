package com.pila.credential.common.crypto;

import java.util.Map;

import org.bouncycastle.util.encoders.Hex;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.ECPoint;

/**
 * Cryptographic operations for credential signing and verification (Go {@code credential/common/crypto}).
 */
public class Crypto {

    private static final String CURVE_NAME = "secp256k1";

    private static final org.bouncycastle.jce.spec.ECParameterSpec CURVE_SPEC;

    static {
        Security.addProvider(new BouncyCastleProvider());
        CURVE_SPEC = ECNamedCurveTable.getParameterSpec(CURVE_NAME);
    }

    private Crypto() {
    }

    /**
     * Verifies an ECDSA signature.
     * 
     * @param publicKeyHex The public key in hex format
     * @param signatureHex The signature in hex format
     * @param message      The message to verify, hashed with SHA-256
     * @return true if signature is valid
     */
    public static boolean ecdsaVerifySignature(
            String publicKeyHex, // 02/03/04 + hex
            String signatureHex, // DER or R||S
            byte[] message // raw bytes
    ) {
        try {
            // 1. Convert public key hex → ECPoint
            byte[] pubBytes = Hex.decode(publicKeyHex);
            ECPoint point = CURVE_SPEC.getCurve().decodePoint(pubBytes);

            // 2. Validate public key
            if (point.isInfinity()) {
                throw new IllegalArgumentException("Public key is point at infinity");
            }
            if (!point.isValid()) {
                throw new IllegalArgumentException("Public key is not on secp256k1 curve");
            }

            if (message.length != 32) {
                throw new IllegalArgumentException("Message must be 32 bytes");
            }

            // 3. Convert ECPoint to PublicKey (BC)
            KeyFactory kf = KeyFactory.getInstance("EC", "BC");
            PublicKey publicKey = kf.generatePublic(new org.bouncycastle.jce.spec.ECPublicKeySpec(point, CURVE_SPEC));

            // 4. Hex signature, 64 (r||s) or 65 (r||s||v) bytes; no DER (Go ECDSAVerifySignature).
            return verifyEcdsaHex(publicKey, signatureHex, message);

        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Go's {@code ECDSAVerifySignature}: a hex signature of exactly 64 or 65 bytes (the recovery byte
     * is dropped) checked over the digest on the key's own curve.
     *
     * @throws Exception on a null key, bad hex or another length; a mismatch is {@code false}
     */
    public static boolean verifyEcdsaHex(java.security.PublicKey publicKey, String signatureHex, byte[] digest32)
            throws Exception {
        if (publicKey == null) {
            throw new Exception("public key is nil");
        }
        byte[] sig;
        try {
            sig = Hex.decodeStrict(signatureHex);
        } catch (Exception e) {
            throw new Exception("failed to decode signature: " + e.getMessage(), e);
        }
        if (sig.length != 64 && sig.length != 65) {
            throw new Exception("invalid signature length: got " + sig.length + ", want 64 or 65 bytes");
        }
        // Go #236: a 65th byte must be a real recovery id, so a proof has one spelling.
        if (sig.length == 65 && sig[64] != 0 && sig[64] != 1 && sig[64] != 27 && sig[64] != 28) {
            throw new Exception("invalid signature recovery byte: got " + (sig[64] & 0xff) + ", want 0, 1, 27 or 28");
        }
        return verifyEcdsaRaw(publicKey, digest32, extract(sig, 0, 64));
    }

    /**
     * Go {@code VerifyECDSA} (ecdsa-sd-2023 issuer base signature): P-256 keys give 64 bytes R||S; as a documented
     * non-standard extension a secp256k1 issuer whose go-ethereum signature is 65 bytes (R||S||V) is accepted too,
     * the recovery byte being dropped before verifying.
     */
    public static boolean verifyEcdsaSd(java.security.PublicKey publicKey, byte[] digest32, byte[] signature) {
        if (signature != null && signature.length == 65) {
            signature = java.util.Arrays.copyOf(signature, 64);
        }
        return verifyEcdsaRaw(publicKey, digest32, signature);
    }

    public static boolean verifyEcdsaRaw(java.security.PublicKey publicKey, byte[] digest32, byte[] signature64) {
        try {
            if (digest32 == null || digest32.length != 32) {
                return false;
            }
            if (signature64 == null || signature64.length != 64) {
                return false;
            }
            byte[] der = encodeDer(new BigInteger(1, extract(signature64, 0, 32)),
                    new BigInteger(1, extract(signature64, 32, 32)));
            Signature verifier = Signature.getInstance("NONEwithECDSA", "BC");
            verifier.initVerify(publicKey);
            verifier.update(digest32);
            return verifier.verify(der);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Go's {@code VerifyJwtProof}: verifies {@code req.proof.jwt} (a secp256k1 JWT) against {@code pub}, with
     * {@link #verifySignature}'s signature rules. Unlike Go, a validly signed token must also describe the
     * document it is attached to ({@code req} without {@code proof}), see {@link JwtProofBinding}.
     *
     * @return false when the signature does not verify
     * @throws Exception when the token is missing or malformed, or says something other than the document
     */
    public static boolean verifyJwtProof(Map<String, Object> req, java.security.PublicKey pub) throws Exception {
        Object proof = req.get("proof");
        Object jwt = proof instanceof Map<?, ?> m ? m.get("jwt") : null;
        if (!(jwt instanceof String token) || token.isEmpty()) {
            throw new Exception("JWT token is missing");
        }
        if (pub == null) {
            throw new Exception("public key is nil");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new Exception("failed to extract signature and message from JWT: invalid JWT format");
        }
        byte[] signature;
        try {
            signature = com.pila.credential.common.util.Base64Url.decodeStrict(parts[2]); // Go: RawURLEncoding.Strict()
        } catch (IllegalArgumentException e) {
            throw new Exception("failed to extract signature and message from JWT: failed to decode signature", e);
        }
        byte[] message = (parts[0] + "." + parts[1]).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (!(pub instanceof org.bouncycastle.jce.interfaces.ECPublicKey ec) || !isSecp256k1(ec)
                || !verifySignature(ec.getQ().getEncoded(true), message, signature)) {
            return false;
        }
        JwtProofBinding.check(req, parts[1]);
        return true;
    }

    private static boolean isSecp256k1(org.bouncycastle.jce.interfaces.ECPublicKey k) {
        return k.getParameters().getN().equals(CURVE_SPEC.getN())
                && k.getParameters().getCurve().equals(CURVE_SPEC.getCurve());
    }

    /** go-ethereum {@code Ecrecover}: the compressed public key a 65-byte r||s||v signature recovers to, or null. */
    public static byte[] recoverCompressed(byte[] hash, byte[] sig65) {
        try {
            BigInteger n = CURVE_SPEC.getN();
            BigInteger r = new BigInteger(1, extract(sig65, 0, 32));
            BigInteger s = new BigInteger(1, extract(sig65, 32, 32));
            int v = sig65[64] & 0xff;
            if (v > 3 || r.signum() == 0 || s.signum() == 0 || r.compareTo(n) >= 0 || s.compareTo(n) >= 0) {
                return null;
            }
            BigInteger x = r.add(BigInteger.valueOf(v / 2).multiply(n));
            org.bouncycastle.math.ec.ECCurve curve = CURVE_SPEC.getCurve();
            if (x.compareTo(curve.getField().getCharacteristic()) >= 0) {
                return null;
            }
            byte[] xb = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, x);
            byte[] enc = new byte[33];
            enc[0] = (byte) (0x02 | (v & 1));
            System.arraycopy(xb, 0, enc, 1, 32);
            ECPoint rPoint = curve.decodePoint(enc);
            BigInteger e = new BigInteger(1, hash);
            BigInteger rInv = r.modInverse(n);
            BigInteger u1 = n.subtract(e.mod(n)).multiply(rInv).mod(n);
            BigInteger u2 = s.multiply(rInv).mod(n);
            ECPoint q = org.bouncycastle.math.ec.ECAlgorithms
                    .sumOfTwoMultiplies(CURVE_SPEC.getG(), u1, rPoint, u2).normalize();
            return q.isInfinity() ? null : q.getEncoded(true);
        } catch (Exception ex) {
            return null;
        }
    }

    /**
     * Go's {@code VerifyRSAJWS}: RS256/384/512 (PKCS#1 v1.5) and PS256/384/512 (PSS; the salt length is
     * detected, as Go's nil options do). Returns normally on success.
     */
    public static void verifyRsaJws(String alg, java.security.interfaces.RSAPublicKey pub, byte[] signingInput,
            byte[] sig) throws Exception {
        if (pub == null) {
            throw new Exception("nil RSA public key");
        }
        String bits = alg.length() == 5 ? alg.substring(2) : "";
        String hash = switch (bits) {
            case "256" -> "SHA-256";
            case "384" -> "SHA-384";
            case "512" -> "SHA-512";
            default -> null;
        };
        if (hash == null || !(alg.startsWith("RS") || alg.startsWith("PS"))) {
            throw new Exception("unsupported JWS alg: " + alg);
        }
        if (pub.getModulus().bitLength() < 1024) {
            throw new Exception("RSA key is shorter than 1024 bits");
        }
        byte[] digest = java.security.MessageDigest.getInstance(hash).digest(signingInput);
        boolean ok;
        if (alg.startsWith("RS")) {
            Signature v = Signature.getInstance("SHA" + bits + "withRSA");
            v.initVerify(pub);
            v.update(signingInput);
            ok = v.verify(sig);
        } else {
            ok = verifyPssAutoSalt(pub, hash, digest, sig);
        }
        if (!ok) {
            throw new Exception("crypto/rsa: verification error");
        }
    }

    /** RFC 8017 9.1.2 EMSA-PSS-VERIFY with MGF1 over the same hash and the salt length read from the encoding. */
    private static boolean verifyPssAutoSalt(java.security.interfaces.RSAPublicKey pub, String hashName,
            byte[] mHash, byte[] sig) throws Exception {
        BigInteger n = pub.getModulus();
        int k = (n.bitLength() + 7) / 8;
        if (sig.length != k) {
            return false;
        }
        BigInteger sInt = new BigInteger(1, sig);
        if (sInt.compareTo(n) >= 0) {
            return false;
        }
        int emBits = n.bitLength() - 1;
        int emLen = (emBits + 7) / 8;
        byte[] full = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(k, sInt.modPow(pub.getPublicExponent(), n));
        byte[] em = extract(full, k - emLen, emLen);
        int hLen = mHash.length;
        if (emLen < hLen + 2 || (em[emLen - 1] & 0xff) != 0xbc) {
            return false;
        }
        byte[] maskedDb = extract(em, 0, emLen - hLen - 1);
        byte[] h = extract(em, emLen - hLen - 1, hLen);
        int topBits = 8 * emLen - emBits;
        if (topBits > 0 && (maskedDb[0] & ((0xff << (8 - topBits)) & 0xff)) != 0) {
            return false;
        }
        MessageDigest md = MessageDigest.getInstance(hashName);
        byte[] db = new byte[maskedDb.length];
        for (int i = 0, ctr = 0; i < db.length; ctr++) {
            md.update(h);
            md.update(new byte[] {(byte) (ctr >>> 24), (byte) (ctr >>> 16), (byte) (ctr >>> 8), (byte) ctr});
            byte[] block = md.digest();
            for (int j = 0; j < block.length && i < db.length; j++, i++) {
                db[i] = (byte) (maskedDb[i] ^ block[j]);
            }
        }
        if (topBits > 0) {
            db[0] &= (byte) (0xff >>> topBits);
        }
        int i = 0;
        while (i < db.length && db[i] == 0) {
            i++;
        }
        if (i == db.length || db[i] != 0x01) {
            return false;
        }
        byte[] salt = extract(db, i + 1, db.length - i - 1);
        md.update(new byte[8]);
        md.update(mHash);
        md.update(salt);
        return java.util.Arrays.equals(md.digest(), h);
    }

    /** Go {@code KeyToBytes}: hex to bytes, the "0x" prefix required. */
    public static byte[] keyToBytes(String keyHex) throws Exception {
        if (keyHex == null || !keyHex.startsWith("0x")) {
            throw new IllegalArgumentException("key is not in hex format");
        }
        return Hex.decodeStrict(keyHex.substring(2));
    }

    /** Go {@code ParsePrivateKey}: exactly 32 bytes, a secp256k1 scalar in [1, n-1]. */
    public static java.security.PrivateKey parsePrivateKey(byte[] privateKey) throws Exception {
        if (privateKey == null || privateKey.length != 32) {
            throw new IllegalArgumentException("private key must be 32 bytes");
        }
        BigInteger d = new BigInteger(1, privateKey);
        if (d.signum() == 0 || d.compareTo(CURVE_SPEC.getN()) >= 0) {
            throw new IllegalArgumentException("invalid private key");
        }
        return KeyFactory.getInstance("EC", "BC")
                .generatePrivate(new org.bouncycastle.jce.spec.ECPrivateKeySpec(d, CURVE_SPEC));
    }

    /** Go {@code SignMessage}: hex r||s||v over SHA-256(message). */
    public static String signMessage(byte[] privateKey, byte[] message) throws Exception {
        parsePrivateKey(privateKey);
        return Hex.toHexString(new com.pila.credential.common.signer.DefaultSignerProvider(
                Hex.toHexString(privateKey)).sign(sha256(message)));
    }

    /**
     * Go {@code VerifySignature}: secp256k1 over SHA-256(message) with a 33-byte compressed key. A 65-byte
     * signature must recover to that key; a 64-byte one must verify and be low-S.
     */
    public static boolean verifySignature(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey == null || publicKey.length != 33 || message == null || message.length == 0
                || signature == null) {
            return false;
        }
        try {
            byte[] hash = sha256(message);
            if (signature.length == 65) {
                return java.util.Arrays.equals(recoverCompressed(hash, signature), publicKey);
            }
            // libsecp256k1 verify (go-ethereum VerifySignature) rejects a high-S signature.
            if (signature.length != 64
                    || new BigInteger(1, extract(signature, 32, 32)).compareTo(CURVE_SPEC.getN().shiftRight(1)) > 0) {
                return false;
            }
            PublicKey key = KeyFactory.getInstance("EC", "BC").generatePublic(
                    new org.bouncycastle.jce.spec.ECPublicKeySpec(CURVE_SPEC.getCurve().decodePoint(publicKey),
                            CURVE_SPEC));
            return verifyEcdsaRaw(key, hash, signature);
        } catch (Exception e) {
            return false;
        }
    }

    /** Go {@code VerifyJSONSignature}: RFC 8785 transform, then {@link #verifySignature}. */
    public static boolean verifyJSONSignature(byte[] publicKeyBytes, byte[] message, byte[] signatureBytes) {
        try {
            return verifySignature(publicKeyBytes, com.pila.credential.didv2.Rfc8785.transform(message),
                    signatureBytes);
        } catch (Exception e) {
            return false;
        }
    }

    /** Go {@code VerifyP256}: exactly 64 bytes over a digest; high-S accepted. */
    public static boolean verifyP256(java.security.PublicKey publicKey, byte[] digest32, byte[] signature) {
        return verifyEcdsaRaw(publicKey, digest32, signature);
    }

    /** Go {@code VerifyKeyPair}: does the public key belong to the private key. */
    public static boolean verifyKeyPair(java.security.interfaces.ECPrivateKey privateKey,
            java.security.interfaces.ECPublicKey publicKey) {
        java.security.spec.ECPoint w = publicKey.getW();
        ECPoint derived = org.bouncycastle.jcajce.provider.asymmetric.util.EC5Util
                .convertCurve(privateKey.getParams().getCurve())
                .createPoint(privateKey.getParams().getGenerator().getAffineX(),
                        privateKey.getParams().getGenerator().getAffineY())
                .multiply(privateKey.getS()).normalize();
        return derived.getAffineXCoord().toBigInteger().equals(w.getAffineX())
                && derived.getAffineYCoord().toBigInteger().equals(w.getAffineY());
    }

    /** Go {@code VerifyKeyPairFromHex}: secp256k1, private key without "0x", public key compressed or not. */
    public static boolean verifyKeyPairFromHex(String privateKeyHex, String publicKeyHex) throws Exception {
        java.security.PrivateKey priv = parsePrivateKey(Hex.decodeStrict(privateKeyHex));
        ECPoint pub = CURVE_SPEC.getCurve().decodePoint(Hex.decodeStrict(publicKeyHex));
        ECPoint derived = CURVE_SPEC.getG()
                .multiply(((java.security.interfaces.ECPrivateKey) priv).getS()).normalize();
        return derived.equals(pub.normalize());
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    // ----------------- Helper functions -----------------

    private static byte[] extract(byte[] src, int start, int len) {
        byte[] out = new byte[len];
        System.arraycopy(src, start, out, 0, len);
        return out;
    }

    private static byte[] encodeDer(BigInteger r, BigInteger s) {
        byte[] rBytes = trimLeadingZeros(r.toByteArray());
        byte[] sBytes = trimLeadingZeros(s.toByteArray());
        int length = 2 + rBytes.length + 2 + sBytes.length;
        byte[] seq = new byte[2 + length];
        int idx = 0;
        seq[idx++] = 0x30;
        seq[idx++] = (byte) length;
        seq[idx++] = 0x02;
        seq[idx++] = (byte) rBytes.length;
        System.arraycopy(rBytes, 0, seq, idx, rBytes.length);
        idx += rBytes.length;
        seq[idx++] = 0x02;
        seq[idx++] = (byte) sBytes.length;
        System.arraycopy(sBytes, 0, seq, idx, sBytes.length);
        return seq;
    }

    private static byte[] trimLeadingZeros(byte[] v) {
        int i = 0;
        while (i < v.length - 1 && v[i] == 0) {
            i++;
        }
        if ((v[i] & 0x80) != 0) {
            byte[] extended = new byte[v.length - i + 1];
            System.arraycopy(v, i, extended, 1, extended.length - 1);
            return extended;
        }
        byte[] trimmed = new byte[v.length - i];
        System.arraycopy(v, i, trimmed, 0, trimmed.length);
        return trimmed;
    }

}
