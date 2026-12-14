package com.pila.credential.common;

import com.pila.credential.common.jsonmap.JSONMap;
import com.pila.credential.common.jwt.JWTSigner;
import com.pila.credential.common.jwt.JWTVerifier;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.StrictPurposeCheck;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodMaterial;
import com.pila.credential.common.verificationmethod.VerificationMethods;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Purpose, revocation and suite cases shared by docs/parity/03 and 04. */
class ParitySuitesTest {

    private static final String DID = "did:example:suite";
    private static final String VM = DID + "#key-1";

    private static JSONMap document() {
        JSONMap m = new JSONMap();
        m.put("@context", new ArrayList<>(List.of("https://www.w3.org/ns/credentials/v2",
                Map.of("@vocab", "https://example.org/vocab#"))));
        m.put("id", "urn:uuid:suite");
        m.put("type", new ArrayList<>(List.of("VerifiableCredential")));
        m.put("issuer", DID);
        m.put("credentialSubject", new LinkedHashMap<>(Map.of("id", "did:example:s", "n", 30)));
        return m;
    }

    private static DIDDocument secpDoc() throws Exception {
        return VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newSecp256k1VM(DID, "key-1", Vectors.secpPublic()));
    }

    private static DIDDocument p256Doc(P256SignerProvider signer) throws Exception {
        return VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newP256VM(DID, "key-1", (ECPublicKey) signer.getPublic()));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> proof(JSONMap m) {
        return (Map<String, Object>) m.get("proof");
    }

    private static void refused(JSONMap signed, StaticDocumentResolver r, String key, Object value) {
        JSONMap copy = new JSONMap(signed);
        Map<String, Object> p = new LinkedHashMap<>(proof(signed));
        p.put(key, value);
        copy.put("proof", p);
        boolean ok;
        try {
            ok = copy.verifyProof(r);
        } catch (Exception e) {
            ok = false;
        }
        assertFalse(ok, key + "=" + value);
    }

    /** DI-001, DI-021 to DI-027, DI-044 to DI-046 */
    @Test
    void rdfcProofOptionsAreSigned() throws Exception {
        P256SignerProvider signer = new P256SignerProvider("11".repeat(32));
        StaticDocumentResolver r = new StaticDocumentResolver(p256Doc(signer));
        JSONMap m = document();
        m.addECDSAProofByProvider(signer, VM, "assertionMethod");
        assertTrue(((String) proof(m).get("proofValue")).startsWith("z"));
        assertTrue(m.hasMultibaseProof());
        assertTrue(m.verifyProof(r));
        refused(m, r, "created", "2020-01-01T00:00:00Z");
        refused(m, r, "proofPurpose", "authentication");
        refused(m, r, "nonce", "n");
        refused(m, r, "undefinedByContext:x y", "v");
        refused(m, r, "cryptosuite", "other");
        refused(m, r, "proofValue", "z0OIl");
        refused(m, r, "proofValue", "z2g");
        assertThrows(Exception.class, () -> new JSONMap(m).verifyProof(new StaticDocumentResolver(secpDoc())));

        JSONMap bare = document();
        JSONMap signed = document();
        signed.addECDSAProofByProvider(signer, VM, "assertionMethod");
        assertDoesNotThrow(() -> bare.verifyDetachedProof(r, JSONMap.parseRawToProof(proof(signed))));
        assertFalse(bare.containsKey("proof"));
    }



    private static String jwt(String payload) throws Exception {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String header = "{\"alg\":\"ES256K\",\"kid\":\"" + VM + "\",\"typ\":\"vc+jwt\"}";
        String input = b64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        return input + "." + new JWTSigner(Vectors.SECP_KEY).signString(input);
    }

}
