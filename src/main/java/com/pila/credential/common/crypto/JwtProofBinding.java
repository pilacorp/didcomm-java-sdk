package com.pila.credential.common.crypto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.util.Base64Url;
import com.pila.credential.common.util.Rfc3339;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Binds a JwtProof2020 token to the document carrying it. Go v1.14.1 checks only the token's signature, so a
 * valid token attached to other content passes there; that is a bug this SDK does not copy.
 *
 * <p>The token's {@code vc} / {@code vp} claim (or, without one, the payload itself) must equal the document
 * without {@code proof}. A member the VC-JWT mapping moves into a registered claim may be absent from the claim:
 * {@code iss} is issuer/holder, {@code sub} credentialSubject.id, {@code jti} id, {@code nbf}
 * issuanceDate/validFrom, {@code exp} expirationDate/validUntil. A registered claim that disagrees is refused.
 */
// ponytail: exact JSON equality (no string/array or date-spelling normalization beyond the claims above); relax
// only for a named issuer whose genuine tokens need it.
final class JwtProofBinding {
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    private static final List<String> REGISTERED = List.of("iss", "sub", "jti", "nbf", "exp", "iat", "aud");

    private JwtProofBinding() {
    }

    static void check(Map<String, Object> document, String encodedPayload) throws Exception {
        Map<String, Object> payload;
        try {
            payload = MAPPER.readValue(Base64Url.decode(encodedPayload), new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            throw new Exception("JwtProof2020: the token payload is not a JSON object", e);
        }
        if (payload == null) {
            throw new Exception("JwtProof2020: the token payload is not a JSON object");
        }
        // the same JSON round trip on both sides, so numbers compare as JSON numbers
        Map<String, Object> doc = copy(document);
        doc.remove("proof");

        boolean presentation = payload.containsKey("vp");
        Object nested = payload.get(presentation ? "vp" : "vc");
        Map<String, Object> claim;
        if (nested instanceof Map<?, ?> && !(payload.containsKey("vc") && presentation)) {
            claim = copy(nested);
        } else if (!payload.containsKey("vc") && !presentation) {
            claim = copy(payload);
            for (String name : REGISTERED) {
                if (!doc.containsKey(name)) {
                    claim.remove(name);
                }
            }
            presentation = String.valueOf(doc.get("type")).contains("VerifiablePresentation");
        } else {
            throw mismatch("vc/vp claim");
        }

        if (payload.containsKey("iss")) {
            moved(doc, claim, presentation ? "holder" : "issuer", payload.get("iss"));
        }
        if (payload.containsKey("jti")) {
            field(doc, claim, "id", payload.get("jti"), "jti");
        }
        if (payload.containsKey("sub")) {
            moved(doc, claim, "credentialSubject", payload.get("sub"));
        }
        date(doc, claim, payload, "nbf", "issuanceDate", "validFrom", !presentation);
        date(doc, claim, payload, "exp", "expirationDate", "validUntil", true);

        if (!same(doc, claim)) {
            throw mismatch("content");
        }
    }

    /** A DID that is the member itself or its {@code id}, which the claim may leave to the registered claim. */
    @SuppressWarnings("unchecked")
    private static void moved(Map<String, Object> doc, Map<String, Object> claim, String key, Object value)
            throws Exception {
        Object inDoc = doc.get(key);
        if (inDoc instanceof Map<?, ?> m) {
            Map<String, Object> docMember = (Map<String, Object>) m;
            if (!Objects.equals(docMember.get("id"), value)) {
                throw mismatch(key);
            }
            Object inClaim = claim.get(key);
            if (inClaim == null || (inClaim instanceof Map<?, ?> c && !c.containsKey("id"))) {
                docMember.remove("id");
                if (inClaim == null && docMember.isEmpty()) {
                    doc.remove(key);
                }
            }
            return;
        }
        field(doc, claim, key, value, key);
    }

    private static void field(Map<String, Object> doc, Map<String, Object> claim, String key, Object value,
            String name) throws Exception {
        if (!(value instanceof String) || !value.equals(doc.get(key))) {
            throw mismatch(name);
        }
        if (!claim.containsKey(key)) {
            doc.remove(key);
        }
    }

    private static void date(Map<String, Object> doc, Map<String, Object> claim, Map<String, Object> payload,
            String name, String v11, String v20, boolean required) throws Exception {
        if (!payload.containsKey(name)) {
            return;
        }
        String key = doc.containsKey(v11) ? v11 : v20;
        if (!doc.containsKey(key)) {
            if (required) {
                throw mismatch(name); // the document dropped the bound the token carries
            }
            return;
        }
        if (!(payload.get(name) instanceof Number n) || !(doc.get(key) instanceof String s)
                || Rfc3339.parse(s).getEpochSecond() != n.longValue()) {
            throw mismatch(name);
        }
        if (!claim.containsKey(key)) {
            doc.remove(key);
        }
    }

    private static boolean same(Object a, Object b) {
        if (a instanceof Number x && b instanceof Number y) {
            return new BigDecimal(x.toString()).compareTo(new BigDecimal(y.toString())) == 0;
        }
        if (a instanceof Map<?, ?> x && b instanceof Map<?, ?> y) {
            return x.keySet().equals(y.keySet()) && x.keySet().stream().allMatch(k -> same(x.get(k), y.get(k)));
        }
        if (a instanceof List<?> x && b instanceof List<?> y) {
            if (x.size() != y.size()) {
                return false;
            }
            for (int i = 0; i < x.size(); i++) {
                if (!same(x.get(i), y.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return Objects.equals(a, b);
    }

    private static Map<String, Object> copy(Object v) throws Exception {
        return MAPPER.readValue(MAPPER.writeValueAsBytes(v), new TypeReference<LinkedHashMap<String, Object>>() {
        });
    }

    private static Exception mismatch(String what) {
        return new Exception("JwtProof2020: the token does not match the document (" + what + ")");
    }
}
