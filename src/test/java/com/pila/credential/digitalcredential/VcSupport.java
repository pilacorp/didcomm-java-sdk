package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.JwsSigner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.function.Executable;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Shared fixtures of the SD-JWT VC tests. */
final class VcSupport {
    static final Instant NOW = Instant.ofEpochSecond(1_700_000_000);
    static final String ISS = "https://issuer.example";
    static final String VCT = "urn:example:pid";
    static final StatusRef REF = new StatusRef("https://status.example/lists/1", 7);

    static final KeyPair ISSUER = generate("secp256r1");
    static final KeyPair HOLDER = generate("secp256r1");
    static final IssuerKeyResolver ISSUERS = iss -> List.of(new IssuerKey("k1", ISSUER.getPublic()));

    static KeyPair generate(String curve) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
            g.initialize(new ECGenParameterSpec(curve));
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static SigningKey key() {
        try {
            return SigningKey.of(ISSUER, "k1");
        } catch (JoseException e) {
            throw new IllegalStateException(e);
        }
    }

    static JwsSigner signer(KeyPair kp) {
        try {
            return JwsSigner.of(kp);
        } catch (JoseException e) {
            throw new IllegalStateException(e);
        }
    }

    static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    static List<Object> path(Object... el) {
        return Arrays.asList(el);
    }

    static IssueRequest request() {
        return new IssueRequest().issuer(ISS).vct(VCT);
    }

    static Map<String, Object> claims() {
        return map("sub", "user-42", "given_name", "An", "address", map("locality", "Hanoi", "street", "1"),
                "nationalities", List.of("VN", "FR", "US"));
    }

    static IssueRequest full() {
        return request().holderKey(HOLDER.getPublic()).claims(claims())
                .disclose(List.of(path("given_name"), path("address"), path("address", "locality"),
                        path("nationalities", 0)));
    }

    static SdJwtVc issue(IssueRequest r) throws Exception {
        return SdJwtVc.issue(r, key());
    }

    static SdJwtVc.KeyBinding binding() {
        return new SdJwtVc.KeyBinding(signer(HOLDER), "aud", "n", NOW, null);
    }

    static SdJwtVc present(SdJwtVc c, SdJwtVc.KeyBinding kb, List<Object>... reveal) throws Exception {
        return c.present(new SdJwtVc.PresentRequest(Arrays.asList(reveal), kb));
    }

    static VerifyOptions options() {
        return VerifyOptions.create().now(NOW).audience("aud").nonce("n");
    }

    static VerifyOptions at(Instant now) {
        return VerifyOptions.create().now(now).audience("aud").nonce("n");
    }

    static VerificationResult verify(SdJwtVc c, VerifyOptions o) throws Exception {
        return c.verify(ISSUERS, o);
    }

    /** An Issuer-signed JWT over an arbitrary payload, with disclosures and no checks at all. */
    static SdJwtVc token(String typ, String payload, String... disclosures) throws Exception {
        String jwt = Jws.sign(signer(ISSUER), ISSUER.getPublic(), Map.of("typ", typ, "kid", "k1"),
                payload.getBytes(StandardCharsets.UTF_8));
        StringBuilder b = new StringBuilder(jwt).append('~');
        for (String d : disclosures) {
            b.append(d).append('~');
        }
        return SdJwtVc.parse(b.toString());
    }

    static SdJwtVc raw(Object... claims) throws Exception {
        Map<String, Object> m = map("iss", ISS, "vct", VCT);
        m.putAll(map(claims));
        m.values().removeIf(v -> v == null);
        return token("dc+sd-jwt", json(m));
    }

    static String json(Object o) throws JoseException {
        return new String(Jose.encodeJson(o), StandardCharsets.UTF_8);
    }

    static String disclosure(String json) {
        return Jose.encodeSegment(json.getBytes(StandardCharsets.UTF_8));
    }

    static List<String> names(SdJwtVc c) throws Exception {
        List<String> out = new ArrayList<>();
        for (String d : com.pila.credential.jose.SdJwt.split(c.serialize()).disclosures()) {
            out.add(com.pila.credential.jose.SdJwt.parseDisclosure(d).name());
        }
        return out;
    }

    static DcException rejects(DcException.Code code, Executable e) {
        DcException x = assertThrows(DcException.class, e);
        assertEquals(code, x.code(), x.getMessage());
        return x;
    }

    static JoseException fails(JoseException.Code code, Executable e) {
        JoseException x = assertThrows(JoseException.class, e);
        assertTrue(x.is(code), x.getMessage());
        return x;
    }

    static String resource(String name) throws Exception {
        try (var in = VcSupport.class.getResourceAsStream("/digitalcredential/" + name)) {
            org.junit.jupiter.api.Assumptions.assumeTrue(in != null, "local fixture not in the repository");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).strip();
        }
    }
}
