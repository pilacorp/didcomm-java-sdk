package com.pila.credential.vc;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.JWK;
import com.pila.credential.common.verificationmethod.Multikey;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** DID documents, signers and small helpers shared by the parity case tests (vc and vp). */
public final class CaseKit {
    public static final ObjectMapper JSON = new ObjectMapper();

    public static final String ISSUER = "did:example:issuer";
    public static final String SECP = "did:example:secp";
    public static final String MIXED = "did:example:mixed";
    public static final String REVOKED = "did:example:revoked";
    public static final String RSA = "did:example:rsa";
    public static final String MULTI = "did:example:multikey";
    public static final String OTHER = "did:example:other";
    public static final String OTHER_P256_PRIV = "2222222222222222222222222222222222222222222222222222222222222223";

    public static final KeyPair RSA_KEY = rsaKey();
    public static final StaticDocumentResolver DIDS = ParityFixtures.resolver(
            ParityFixtures.p256Doc(ISSUER), ParityFixtures.secpDoc(SECP), mixed(), revoked(), rsa(), multikey(),
            other());

    private CaseKit() {
    }

    public static SignerProvider p256() throws Exception {
        return new P256SignerProvider(ParityFixtures.P256_PRIV);
    }

    public static SignerProvider otherP256() throws Exception {
        return new P256SignerProvider(OTHER_P256_PRIV);
    }

    public static SignerProvider secp() throws Exception {
        return new DefaultSignerProvider(ParityFixtures.SECP_PRIV);
    }

    public static CredentialOptions opts() {
        return new CredentialOptions().withResolver(DIDS);
    }

    public static DIDDocument doc(String did, VerificationMethodEntry... vms) {
        DIDDocument d = new DIDDocument();
        d.setId(did);
        d.setVerificationMethod(List.of(vms));
        List<String> ids = Arrays.stream(vms).map(VerificationMethodEntry::getId).toList();
        d.setAssertionMethod(ids);
        d.setAuthentication(ids);
        return d;
    }

    private static VerificationMethodEntry vm(DIDDocument from, String did, int n) {
        VerificationMethodEntry src = from.getVerificationMethod().get(0);
        VerificationMethodEntry v = new VerificationMethodEntry();
        v.setId(did + "#key-" + n);
        v.setType(src.getType());
        v.setController(did);
        v.setPublicKeyHex(src.getPublicKeyHex());
        v.setPublicKeyJwk(src.getPublicKeyJwk());
        return v;
    }

    private static DIDDocument mixed() {
        return doc(MIXED, vm(ParityFixtures.secpDoc(MIXED), MIXED, 1), vm(ParityFixtures.p256Doc(MIXED), MIXED, 2));
    }

    private static DIDDocument revoked() {
        VerificationMethodEntry old = vm(ParityFixtures.secpDoc(REVOKED), REVOKED, 1);
        old.setRevoked("2020-01-01T00:00:00Z");
        return doc(REVOKED, old, vm(ParityFixtures.p256Doc(REVOKED), REVOKED, 2));
    }

    private static KeyPair rsaKey() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static DIDDocument rsa() {
        RSAPublicKey pub = (RSAPublicKey) RSA_KEY.getPublic();
        JWK jwk = new JWK();
        jwk.setKty("RSA");
        jwk.setN(b64(unsigned(pub.getModulus())));
        jwk.setE(b64(unsigned(pub.getPublicExponent())));
        VerificationMethodEntry v = new VerificationMethodEntry();
        v.setId(RSA + "#key-1");
        v.setType("JsonWebKey2020");
        v.setController(RSA);
        v.setPublicKeyJwk(jwk);
        return doc(RSA, v);
    }

    private static DIDDocument multikey() {
        try {
            VerificationMethodEntry v = new VerificationMethodEntry();
            v.setId(MULTI + "#key-1");
            v.setType("Multikey");
            v.setController(MULTI);
            v.setPublicKeyMultibase(Multikey.encodeP256PublicKey(
                    new P256SignerProvider(ParityFixtures.P256_PRIV).getPublic()));
            return doc(MULTI, v);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static DIDDocument other() {
        try {
            VerificationMethodEntry v = new VerificationMethodEntry();
            v.setId(OTHER + "#key-1");
            v.setType("Multikey");
            v.setController(OTHER);
            v.setPublicKeyMultibase(Multikey.encodeP256PublicKey(
                    new P256SignerProvider(OTHER_P256_PRIV).getPublic()));
            return doc(OTHER, v);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A proof signed outside the SDK with the issuer's P-256 key over {@code docHash}. */
    public static Proof externalProof(String did, String purpose) {
        Proof p = new Proof();
        p.setType("DataIntegrityProof");
        p.setCryptosuite("ecdsa-rdfc-2019");
        p.setCreated("2026-01-01T00:00:00Z");
        p.setVerificationMethod(did + "#key-1");
        p.setProofPurpose(purpose);
        return p;
    }

    public static Proof raw(byte[] signature) {
        Proof p = new Proof();
        p.setSignature(signature);
        return p;
    }

    public static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String hex(byte[] in) {
        return HexFormat.of().formatHex(in);
    }

    public static String b64(byte[] in) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(in);
    }

    public static String b64(String in) {
        return b64(in.getBytes(StandardCharsets.UTF_8));
    }

    public static String segment(String token, int i) {
        return new String(Base64.getUrlDecoder().decode(token.split("~")[0].split("\\.")[i]), StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> map(String json) throws Exception {
        return JSON.readValue(json, Map.class);
    }

    public static byte[] bytes(Object o) throws Exception {
        return o instanceof String s ? s.getBytes(StandardCharsets.UTF_8) : JSON.writeValueAsBytes(o);
    }

    /** A token signed with the issuer's P-256 key over any header and payload (for hostile tokens). */
    public static String forge(String headerJson, String payloadJson) throws Exception {
        String input = b64(headerJson) + "." + b64(payloadJson);
        return input + "." + b64(p256().sign(sha256(input.getBytes(StandardCharsets.UTF_8))));
    }

    /** A status list response with the given bits set (least significant bit first). */
    public static byte[] statusList(String purpose, int... setBits) throws Exception {
        byte[] bits = new byte[16];
        for (int i : setBits) {
            bits[i / 8] |= (byte) (1 << (i % 8));
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(bits);
        }
        return bytes(Map.of("data", Map.of("credentialSubject",
                Map.of("statusPurpose", purpose, "encodedList", b64(out.toByteArray())))));
    }

    /** Asserts the call is refused and that the message chain mentions {@code expected}. */
    public static void refused(String expected, Executable call) {
        Exception e = assertThrows(Exception.class, call);
        StringBuilder all = new StringBuilder();
        for (Throwable t = e; t != null; t = t.getCause()) {
            all.append(t.getMessage()).append(" | ");
        }
        assertTrue(all.toString().contains(expected), "expected \"" + expected + "\" in: " + all);
    }

    private static byte[] unsigned(BigInteger v) {
        byte[] b = v.toByteArray();
        return b[0] == 0 ? Arrays.copyOfRange(b, 1, b.length) : b;
    }
}
