package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.internal.JsonInt;
import com.pila.credential.digitalcredential.internal.Sri;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JoseException.Code;
import com.pila.credential.jose.Jwk;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Rules of the SD-JWT VC claims that issuer, holder and verifier share. */
final class Claims {
    static final String TYP = "dc+sd-jwt";
    /** Sorted, so the same token is refused for the same claim. */
    static final List<String> NEVER_DISCLOSABLE =
            List.of("aka_vcts", "cnf", "exp", "iss", "nbf", "status", "vct", "vct#integrity");

    private Claims() {
    }

    /** @return why aka_vcts is wrong, or null */
    static String akaVctsFault(Object v, String vct) {
        if (!(v instanceof List<?> a) || a.isEmpty()) {
            return "is not a non-empty array";
        }
        for (Object e : a) {
            if (!(e instanceof String s) || s.isEmpty() || s.equals(vct)) {
                return "holds an element that is not a non-empty string, or is the vct";
            }
        }
        return null;
    }

    /** @return aka_vcts, after checking vct, aka_vcts and vct#integrity */
    static List<String> types(Map<String, Object> claims) throws DcException {
        if (!(claims.get("vct") instanceof String vct) || vct.isEmpty()) {
            throw new DcException(DcException.Code.MALFORMED, "vct is absent or not a non-empty string");
        }
        List<String> aka = new ArrayList<>();
        if (claims.containsKey("aka_vcts")) {
            String why = akaVctsFault(claims.get("aka_vcts"), vct);
            if (why != null) {
                throw new DcException(DcException.Code.MALFORMED, "aka_vcts " + why);
            }
            ((List<?>) claims.get("aka_vcts")).forEach(e -> aka.add((String) e));
        }
        if (claims.containsKey("vct#integrity")
                && !(claims.get("vct#integrity") instanceof String s && Sri.wellFormed(s))) {
            throw new DcException(DcException.Code.MALFORMED, "vct#integrity is not integrity metadata");
        }
        return aka;
    }

    /** @param list whether there is a status_list; @param pastInt an idx too large for a long */
    record Status(boolean present, boolean list, StatusRef ref, boolean pastInt) {
    }

    static Status status(Map<String, Object> claims) throws JoseException {
        if (!claims.containsKey("status")) {
            return new Status(false, false, null, false);
        }
        if (!(claims.get("status") instanceof Map<?, ?> obj) || obj.isEmpty()) {
            throw malformed("status is not a JSON object holding a status mechanism");
        }
        if (!obj.containsKey("status_list")) {
            return new Status(true, false, null, false);
        }
        if (!(obj.get("status_list") instanceof Map<?, ?> list) || !(list.get("uri") instanceof String uri)) {
            throw malformed("status.status_list is not a JSON object with a string uri");
        }
        long idx = JsonInt.nonNegative(list.get("idx"));
        if (idx == JsonInt.NOT_INTEGER) {
            throw malformed("status.status_list.idx is absent or not a non-negative integer");
        }
        boolean pastInt = idx == JsonInt.TOO_LARGE;
        StatusRef ref = new StatusRef(uri, pastInt ? 0 : idx);
        try {
            ref.validate();
        } catch (JoseException e) {
            throw malformed("status.status_list: " + e.getMessage());
        }
        return new Status(true, true, ref, pastInt);
    }

    /** The holder key of a cnf: MALFORMED, or KEY_BINDING_UNSUPPORTED for a form this SDK cannot bind. */
    @SuppressWarnings("unchecked")
    static PublicKey cnfKey(Object cnf) throws JoseException {
        Map<?, ?> obj = cnf instanceof Map<?, ?> m ? m : null;
        if (obj != null) {
            if (List.of("jwk", "jwe", "jku").stream().filter(obj::containsKey).count() > 1) {
                throw malformed("cnf has more than one of jwk, jwe and jku");
            }
            if (!obj.containsKey("jwk")) {
                throw new JoseException(Code.KEY_BINDING_UNSUPPORTED,
                        "dc: key binding unsupported: cnf has no jwk member");
            }
        }
        if (obj == null || !(obj.get("jwk") instanceof Map<?, ?> jwk)) {
            throw new JoseException(Code.MALFORMED, "dc: cnf or cnf.jwk is not a JSON object",
                    new JoseException(Code.BAD_JWK, "jwk: bad key"));
        }
        if ("oct".equals(jwk.get("kty"))) {
            throw new JoseException(Code.MALFORMED, "dc: cnf.jwk is a symmetric key in an unencrypted JWT",
                    new JoseException(Code.BAD_JWK, "jwk: bad key"));
        }
        try {
            return Jwk.toPublicKey((Map<String, Object>) jwk);
        } catch (JoseException e) {
            if (e.is(Code.UNSUPPORTED_KEY)) {
                throw new JoseException(Code.KEY_BINDING_UNSUPPORTED,
                        "dc: key binding unsupported: " + e.getMessage(), e);
            }
            throw new JoseException(Code.MALFORMED, "dc: cnf.jwk is not a usable key: " + e.getMessage(), e);
        }
    }

    static JoseException malformed(String m) {
        return new JoseException(Code.MALFORMED, "dc: " + m);
    }
}
