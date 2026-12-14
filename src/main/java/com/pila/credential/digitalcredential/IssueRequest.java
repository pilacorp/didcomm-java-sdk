package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.internal.Sri;
import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.digitalcredential.statuslist.StatusRef;
import com.pila.credential.digitalcredential.typemeta.TypeMetadata;
import com.pila.credential.digitalcredential.typemeta.TypeMetadataException;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JoseException.Code;
import com.pila.credential.jose.Jwk;
import com.pila.credential.jose.Jwt;
import com.pila.credential.jose.SdJwt;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What to issue. {@code vct} is required. {@code claims} holds every claim without its own setter;
 * {@code disclose} lists the claim paths to make selectively disclosable. The registered claims
 * iss, nbf, exp, cnf, vct, vct#integrity, aka_vcts and status are never disclosable.
 */
public final class IssueRequest {
    private String issuer = "";
    private String vct = "";
    private Instant issuedAt;
    private Instant notBefore;
    private Instant expiry;
    private PublicKey holderKey;
    private StatusRef status;
    private Map<String, ?> claims;
    private List<? extends List<?>> disclose = List.of();
    private int minDigests;
    private TypeMetadata typeMetadata;

    public IssueRequest issuer(String v) {
        issuer = v == null ? "" : v;
        return this;
    }

    public IssueRequest vct(String v) {
        vct = v == null ? "" : v;
        return this;
    }

    public IssueRequest issuedAt(Instant v) {
        issuedAt = v;
        return this;
    }

    public IssueRequest notBefore(Instant v) {
        notBefore = v;
        return this;
    }

    public IssueRequest expiry(Instant v) {
        expiry = v;
        return this;
    }

    public IssueRequest holderKey(PublicKey v) {
        holderKey = v;
        return this;
    }

    public IssueRequest status(StatusRef v) {
        status = v;
        return this;
    }

    public IssueRequest claims(Map<String, ?> v) {
        claims = v;
        return this;
    }

    public IssueRequest disclose(List<? extends List<?>> v) {
        disclose = v == null ? List.of() : v;
        return this;
    }

    public IssueRequest minDigests(int v) {
        minDigests = v;
        return this;
    }

    public IssueRequest typeMetadata(TypeMetadata v) {
        typeMetadata = v;
        return this;
    }

    /** Every check of {@link SdJwtVc#issue}, without signing. */
    public void validate() throws JoseException {
        prepare();
    }

    SdJwt.Concealed prepare() throws JoseException {
        Map<String, Object> out = SdJwt.copyClaims(claims);
        check(out);
        if (holderKey != null) {
            out.put("cnf", Map.of("jwk", Jwk.fromPublicKey(holderKey)));
        }
        if (status != null) {
            out.put("status", Map.of("status_list", Map.of("idx", status.index(), "uri", status.uri())));
        }
        putTime(out, "iat", issuedAt);
        if (!issuer.isEmpty()) {
            out.put("iss", issuer);
        }
        out.put("vct", vct);
        putTime(out, "nbf", notBefore);
        putTime(out, "exp", expiry);
        if (typeMetadata != null) {
            try {
                typeMetadata.validateIssuance(out, disclose);
            } catch (TypeMetadataException e) {
                throw new JoseException(Code.INVALID_ARGUMENT, "dc: typeMetadata: " + e.getMessage(), e);
            }
        }
        Map<String, Object> plain = new LinkedHashMap<>();
        for (String name : Claims.NEVER_DISCLOSABLE) {
            if (out.containsKey(name)) {
                plain.put(name, out.remove(name));
            }
        }
        // array decoys would shift the indexes Type Metadata counts
        SdJwt.Concealed c = SdJwt.conceal(out, disclose,
                new SdJwt.ConcealOptions(minDigests, typeMetadata != null));
        // the plain claims go through conceal only to refuse reserved names
        c.payload().putAll(SdJwt.conceal(plain, List.of(), SdJwt.ConcealOptions.NONE).payload());
        return c;
    }

    private void check(Map<String, Object> c) throws JoseException {
        if (vct.isEmpty()) {
            throw invalid("vct is required");
        }
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(vct)
                || !StandardCharsets.UTF_8.newEncoder().canEncode(issuer)) {
            throw invalid("vct or issuer is not valid UTF-8");
        }
        if (!Uris.stringOrUri(issuer)) {
            throw invalid("issuer holds \":\" and is not a URI");
        }
        if (c.containsKey("iss") || c.containsKey("vct")) {
            throw invalid("claims holds iss or vct, which only their setters may set");
        }
        Object[][] fields = {{"iat", issuedAt}, {"nbf", notBefore}, {"exp", expiry}, {"cnf", holderKey},
                {"status", status}};
        for (Object[] f : fields) {
            if (f[1] != null && c.containsKey((String) f[0])) {
                throw invalid("claims holds " + f[0] + " and its setter is used too; give it in one place");
            }
        }
        for (String name : List.of("iat", "nbf", "exp")) {
            if (c.containsKey(name)) {
                try {
                    Jwt.numericDate(c.get(name));
                } catch (JoseException e) {
                    throw invalid("claim " + name + " is not a NumericDate");
                }
            }
        }
        if (c.containsKey("aka_vcts")) {
            String why = Claims.akaVctsFault(c.get("aka_vcts"), vct);
            if (why != null) {
                throw invalid("claim aka_vcts " + why);
            }
        }
        if (c.containsKey("vct#integrity") && !(c.get("vct#integrity") instanceof String s && Sri.wellFormed(s))) {
            throw invalid("claim vct#integrity is not integrity metadata");
        }
        if (c.containsKey("status")) {
            Claims.Status st;
            try {
                st = Claims.status(c);
            } catch (JoseException e) {
                throw invalid("claim status: " + e.getMessage());
            }
            if (st.pastInt()) {
                throw invalid("claim status.status_list.idx is past every status list");
            }
        }
        try {
            Jwt.checkAud(c, "");
        } catch (JoseException e) {
            if (e.is(Code.MALFORMED)) {
                throw invalid("claim aud is not a string or an array of strings");
            }
        }
        if (c.containsKey("cnf")) {
            try {
                Claims.cnfKey(c.get("cnf"));
            } catch (JoseException e) {
                if (e.is(Code.MALFORMED)) {
                    throw invalid("claim cnf is one a verifier reads as malformed: " + e.getMessage());
                }
            }
        }
        if (status != null) {
            status.validate();
        }
        for (List<?> p : disclose) {
            if (p != null && !p.isEmpty() && p.get(0) instanceof String name && Claims.NEVER_DISCLOSABLE.contains(name)) {
                throw invalid("disclose: " + name + " may not be concealed");
            }
        }
        if (disclose.isEmpty() && minDigests > 0) {
            throw invalid("minDigests with no disclose path");
        }
        if (typeMetadata != null) {
            if (!typeMetadata.vct().equals(vct)) {
                throw invalid("typeMetadata is not the Type Metadata of vct");
            }
            if (c.get("vct#integrity") instanceof String s) {
                try {
                    TypeMetadata.checkIntegrity(typeMetadata.documents().get(0), s);
                } catch (TypeMetadataException e) {
                    throw invalid("claim vct#integrity does not match the typeMetadata document: " + e.getMessage());
                }
            }
        }
        if ((c.containsKey("cnf") || holderKey != null) && !c.containsKey("sub") && issuer.isEmpty()) {
            throw invalid("a credential with cnf needs iss or sub");
        }
    }

    private static void putTime(Map<String, Object> m, String name, Instant t) {
        if (t != null) {
            m.put(name, t.getEpochSecond());
        }
    }

    private static JoseException invalid(String m) {
        return new JoseException(Code.INVALID_ARGUMENT, "dc: " + m);
    }
}
