package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.digitalcredential.issuerkey.IssuerKey;
import com.pila.credential.digitalcredential.issuerkey.IssuerKeyResolver;
import com.pila.credential.digitalcredential.issuerkey.IssuerNotSupportedException;
import com.pila.credential.digitalcredential.issuerkey.NoUsableKeyException;
import com.pila.credential.digitalcredential.issuerkey.SigningKey;
import com.pila.credential.digitalcredential.statuslist.StatusListException;
import com.pila.credential.digitalcredential.typemeta.TypeMetadata;
import com.pila.credential.digitalcredential.typemeta.TypeMetadataException;
import com.pila.credential.digitalcredential.typemeta.TypeRef;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.JwsSigner;
import com.pila.credential.jose.Jwt;
import com.pila.credential.jose.Recreated;
import com.pila.credential.jose.SdJwt;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.pila.credential.digitalcredential.DcException.Code;

/**
 * An IETF SD-JWT VC ({@code dc+sd-jwt}, draft-ietf-oauth-sd-jwt-vc-19) in compact form, with or without a Key
 * Binding JWT. Immutable. Not the W3C {@code vc+sd-jwt} format of {@code credential.vc}.
 */
public final class SdJwtVc {
    private final String compact;

    private SdJwtVc(String compact) {
        this.compact = compact;
    }

    /** Checks the SD-JWT structure only; proves nothing. */
    public static SdJwtVc parse(String compact) throws DcException {
        try {
            SdJwt.split(compact);
        } catch (JoseException e) {
            throw new DcException(Code.MALFORMED, e);
        }
        return new SdJwtVc(compact);
    }

    /** The string exactly as parsed, issued or presented. */
    public String serialize() {
        return compact;
    }

    /** Hex SHA-256 of the Issuer-signed JWT: the same for every presentation (so it links them). */
    public String hash() {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(compact.substring(0, compact.indexOf('~')).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** All request checks run before the signer is called. */
    public static SdJwtVc issue(IssueRequest request, SigningKey key) throws JoseException {
        if (request == null || key == null) {
            throw invalid("issue needs a request and a key");
        }
        SdJwt.Concealed c = request.prepare();
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", Claims.TYP);
        if (key.kid() != null && !key.kid().isEmpty()) {
            header.put("kid", key.kid());
        }
        String token = Jws.sign(key.signer(), key.publicKey(), header, Jose.encodeJson(c.payload()));
        return new SdJwtVc(compact(token, c.disclosures().stream().map(SdJwt.Disclosure::encoded).toList()));
    }

    /** The Key Binding the holder adds: {@code claims} are extra KB-JWT claims, may be null. */
    public record KeyBinding(JwsSigner signer, String audience, String nonce, Instant issuedAt,
            Map<String, ?> claims) {
    }

    /**
     * @param reveal     claims path pointers: String keys, Integer indexes, null for every element; empty reveals
     *                   nothing
     * @param keyBinding null adds no KB-JWT
     */
    public record PresentRequest(List<? extends List<?>> reveal, KeyBinding keyBinding) {
    }

    /** Selects disclosures for the holder. The issuer signature is not checked. */
    public SdJwtVc present(PresentRequest request) throws JoseException {
        if (request == null) {
            throw invalid("present needs a request");
        }
        SdJwt.Parts parts = SdJwt.split(compact);
        if (!parts.kbJwt().isEmpty()) {
            throw Claims.malformed("present takes an SD-JWT, not an SD-JWT+KB");
        }
        Map<String, Object> payload = Jose.decodeJsonObject(Jws.unverifiedPayload(parts.issuerJwt()));
        Recreated r = Recreated.of(payload, parts.disclosures());
        Set<String> keep = new HashSet<>();
        for (List<?> path : request.reveal() == null ? List.<List<?>>of() : request.reveal()) {
            for (List<Object> claim : select(r.claims(), path)) {
                r.disclosures(claim).forEach(d -> keep.add(d.encoded()));
            }
        }
        String sdJwt = compact(parts.issuerJwt(), parts.disclosures().stream().filter(keep::contains).toList());
        KeyBinding kb = request.keyBinding();
        if (kb == null) {
            return new SdJwtVc(sdJwt);
        }
        PublicKey holder = holderKey(payload, r);
        if (holder == null) {
            throw invalid("keyBinding given, but the credential has no cnf claim");
        }
        return new SdJwtVc(sdJwt + SdJwt.newKbJwt(kb.signer(), holder, new SdJwt.KbClaims(kb.audience(), kb.nonce(),
                kb.issuedAt(), SdJwt.sdHash(sdJwt), kb.claims())));
    }

    private record Selected(Object value, List<Object> path) {
        Selected child(Object value, Object el) {
            List<Object> p = new ArrayList<>(path);
            p.add(el);
            return new Selected(value, p);
        }
    }

    private static List<List<Object>> select(Map<String, Object> claims, List<?> path) throws JoseException {
        if (path == null || path.isEmpty()) {
            throw invalid("an empty reveal path");
        }
        List<Selected> selected = List.of(new Selected(claims, List.of()));
        for (Object component : path) {
            List<Selected> next = new ArrayList<>();
            for (Selected s : selected) {
                if (component instanceof String k) {
                    if (!(s.value() instanceof Map<?, ?> m)) {
                        throw invalid("a reveal component is a key, and the value is not an object");
                    }
                    if (m.containsKey(k)) {
                        next.add(s.child(m.get(k), k));
                    }
                } else if (component == null || component instanceof Integer i && i >= 0) {
                    if (!(s.value() instanceof List<?> a)) {
                        throw invalid("a reveal component selects array elements, and the value is not an array");
                    }
                    for (int i = 0; i < a.size(); i++) {
                        if (component == null || component.equals(i)) {
                            next.add(s.child(a.get(i), i));
                        }
                    }
                } else {
                    throw invalid("a reveal component is a string, a non-negative int or null");
                }
            }
            selected = next;
        }
        if (selected.isEmpty()) {
            throw invalid("a reveal path selects no claim of the credential");
        }
        return selected.stream().map(Selected::path).toList();
    }

    /** The key cnf binds, or null when there is no cnf. */
    private static PublicKey holderKey(Map<String, Object> payload, Recreated r) throws JoseException {
        if (r.disclosed(List.of("cnf"))) {
            throw Claims.malformed("cnf, or a claim inside it, is in a disclosure");
        }
        return payload.containsKey("cnf") ? Claims.cnfKey(payload.get("cnf")) : null;
    }

    private static String compact(String jwt, List<String> disclosures) {
        StringBuilder b = new StringBuilder(jwt).append('~');
        disclosures.forEach(d -> b.append(d).append('~'));
        return b.toString();
    }

    /**
     * Verifies, stopping at the first failure.
     *
     * @throws DcException          the token is rejected
     * @throws PolicyException      the caller's options or wiring are wrong
     * @throws InterruptedException the thread was interrupted while a dependency ran
     */
    public VerificationResult verify(IssuerKeyResolver issuers, VerifyOptions options)
            throws DcException, InterruptedException {
        if (issuers == null || options == null) {
            throw new PolicyException("verify needs an issuer key resolver and options");
        }
        options.check();
        Instant now = options.now != null ? options.now : Instant.now();

        SdJwt.Parts parts;
        Jws.Header header;
        String iss;
        boolean hasIss;
        try {
            parts = SdJwt.split(compact);
            header = Jws.unverifiedHeader(parts.issuerJwt());
            if (!header.typIs(Claims.TYP)) {
                throw new DcException(Code.TYP_INVALID, "typ is not dc+sd-jwt");
            }
            iss = Jose.decodeJsonStringMember(Jws.unverifiedPayload(parts.issuerJwt()), "iss");
        } catch (JoseException e) {
            throw new DcException(Code.MALFORMED, e);
        }
        hasIss = iss != null;
        iss = hasIss ? iss : "";
        if (!Uris.stringOrUri(iss)) {
            throw new DcException(Code.MALFORMED, "iss is not a URI (RFC 3986)");
        }
        if (options.acceptedIssuers != null && !options.acceptedIssuers.contains(iss)) {
            throw new DcException(Code.ISSUER_NOT_ACCEPTED, "iss is not an accepted issuer");
        }
        PublicKey key = issuerKey(issuers, iss, header);

        Map<String, Object> payload;
        try {
            byte[] signed = Jws.verify(parts.issuerJwt(), key, options.algs).payload();
            payload = Jose.decodeJsonObject(signed);
        } catch (JoseException e) {
            if (e.is(JoseException.Code.UNSUPPORTED_KEY) || e.is(JoseException.Code.BAD_KEY)) {
                throw new PolicyException("the issuer key resolver returned a key that cannot verify", e);
            }
            if (e.is(JoseException.Code.ALG_NOT_ALLOWED)) {
                throw new DcException(Code.ALG_NOT_ALLOWED, e);
            }
            if (e.is(JoseException.Code.ALG_KEY_MISMATCH) || e.is(JoseException.Code.BAD_SIGNATURE)) {
                throw new DcException(Code.SIGNATURE_INVALID, e);
            }
            throw new DcException(Code.MALFORMED, e);
        }
        if (payload.containsKey("iss") != hasIss || hasIss && !iss.equals(payload.get("iss"))) {
            throw new DcException(Code.MALFORMED, "iss differs from the one the key was resolved for");
        }

        Recreated r;
        try {
            r = Recreated.of(payload, parts.disclosures());
        } catch (JoseException e) {
            throw new DcException(Code.DISCLOSURE_INVALID, e);
        }
        for (String name : Claims.NEVER_DISCLOSABLE) {
            if (r.disclosed(List.of(name))) {
                throw new DcException(Code.DISCLOSURE_INVALID, name + " came in a disclosure");
            }
        }
        Map<String, Object> claims = r.claims();

        try {
            Jwt.checkExpNbf(claims, now, options.skew);
            Jwt.dateClaim(claims, "iat"); // RFC 7519 4.1.6: a NumericDate when shown (Go checks no more than that, by default)
            Jwt.checkAud(claims, options.credentialAudience);
        } catch (JoseException e) {
            Code code = e.is(JoseException.Code.EXPIRED) ? Code.EXPIRED
                    : e.is(JoseException.Code.NOT_YET_VALID) ? Code.NOT_YET_VALID
                    : e.is(JoseException.Code.AUDIENCE) ? Code.AUDIENCE_MISMATCH : Code.MALFORMED;
            throw new DcException(code, e);
        }
        List<String> aka = Claims.types(claims);
        String vct = (String) claims.get("vct");
        Claims.Status status;
        try {
            status = Claims.status(claims);
        } catch (JoseException e) {
            throw new DcException(Code.MALFORMED, e);
        }
        if (options.acceptedVcts != null && !options.extendedVct && !typeAccepted(options, vct, aka, null)) {
            throw new DcException(Code.VCT_NOT_ACCEPTED, "neither vct nor aka_vcts is an accepted type");
        }

        Map<String, Object> kbClaims = checkKeyBinding(options, now, parts.kbJwt(), payload, r);

        TypeMetadata types = null;
        Exception typesSkipped = null;
        if (options.types != null) {
            if (options.allDisclosures && !parts.kbJwt().isEmpty()) {
                throw new PolicyException("allDisclosures with a presentation that has a Key Binding JWT");
            }
            try {
                types = loadTypes(options, claims, vct);
                types.validateClaims(r.issued(), options.allDisclosures);
            } catch (TypeMetadataException e) {
                if (types != null) { // from validateClaims
                    throw new DcException(e.kind() == TypeMetadataException.Kind.CLAIMS
                            ? Code.TYPE_METADATA_INVALID : Code.TYPE_METADATA_VIOLATED, e);
                }
                typesSkipped = typeFailure(options, e);
            } catch (Exception e) {
                typesSkipped = typeFailure(options, e);
            }
        }
        if (options.extendedVct && !typeAccepted(options, vct, aka, types)) {
            throw new DcException(Code.VCT_NOT_ACCEPTED, "no type of the credential or of its extends chain is accepted");
        }

        Integer value = null;
        boolean skipped = false;
        if (status.present()) {
            if (options.skipStatus) {
                skipped = true;
            } else {
                value = checkStatus(options, status, iss);
                if (!options.acceptedStatus.contains(value)) {
                    Code code = value == 1 ? Code.REVOKED : value == 2 ? Code.SUSPENDED : Code.STATUS_NOT_ACCEPTED;
                    throw new DcException(code, "status " + value + " is not accepted");
                }
            }
        }
        return new VerificationResult(claims, iss, vct, List.copyOf(aka), kbClaims != null, kbClaims, value, skipped,
                types, typesSkipped);
    }

    /** An interrupt while a dependency failed is not a verdict on the token. */
    private static void rethrowIfInterrupted(Exception e) throws InterruptedException {
        if (Thread.interrupted() || e instanceof InterruptedException) {
            InterruptedException x = new InterruptedException("dc: interrupted: " + e.getMessage());
            x.initCause(e);
            throw x;
        }
    }

    private static boolean callerMistake(Exception e) {
        return e instanceof JoseException j && j.is(JoseException.Code.INVALID_ARGUMENT);
    }

    private static PublicKey issuerKey(IssuerKeyResolver issuers, String iss, Jws.Header header)
            throws DcException, InterruptedException {
        List<IssuerKey> keys;
        try {
            keys = issuers.keys(iss);
        } catch (IssuerNotSupportedException e) {
            throw new DcException(Code.ISSUER_NOT_SUPPORTED, e);
        } catch (NoUsableKeyException e) {
            throw new DcException(Code.ISSUER_KEY_NOT_FOUND, e);
        } catch (Exception e) {
            rethrowIfInterrupted(e);
            if (callerMistake(e)) {
                throw new PolicyException("the issuer key resolver: " + e.getMessage(), e);
            }
            throw new DcException(Code.ISSUER_KEY_UNAVAILABLE, e);
        }
        try {
            return IssuerKeyResolver.select(keys, header);
        } catch (NoUsableKeyException e) {
            throw new DcException(Code.ISSUER_KEY_NOT_FOUND, e);
        }
    }

    private Map<String, Object> checkKeyBinding(VerifyOptions o, Instant now, String kbJwt,
            Map<String, Object> payload, Recreated r) throws DcException {
        boolean hasCnf = payload.containsKey("cnf");
        boolean required = o.keyBinding == VerifyOptions.KeyBindingMode.REQUIRED
                || o.keyBinding == VerifyOptions.KeyBindingMode.IF_CNF && hasCnf;
        if (!required) {
            if (kbJwt.isEmpty() || o.ignoreUncheckedKb) {
                return null;
            }
            throw new DcException(Code.KB_UNEXPECTED, "a Key Binding JWT came that is not checked");
        }
        if (!hasCnf) {
            throw new DcException(Code.KB_UNSUPPORTED, "Key Binding is required and the credential has no cnf");
        }
        PublicKey holder;
        try {
            holder = holderKey(payload, r);
        } catch (JoseException e) {
            throw new DcException(e.is(JoseException.Code.KEY_BINDING_UNSUPPORTED) ? Code.KB_UNSUPPORTED
                    : Code.MALFORMED, e);
        }
        if (kbJwt.isEmpty()) {
            throw new DcException(Code.KB_MISSING, "no Key Binding JWT came");
        }
        if (VerifyOptions.empty(o.audience) || VerifyOptions.empty(o.nonce)) {
            throw new PolicyException("this presentation has a Key Binding JWT: set audience and nonce");
        }
        try {
            return SdJwt.verifyKbJwt(kbJwt, holder, new SdJwt.KbVerifyParams(o.audience, o.nonce,
                    SdJwt.sdHash(compact.substring(0, compact.length() - kbJwt.length())), now, o.maxKbAge, o.skew,
                    o.algs));
        } catch (JoseException e) {
            if (e.is(JoseException.Code.INVALID_ARGUMENT)) {
                throw new PolicyException("checking the Key Binding JWT: " + e.getMessage(), e);
            }
            throw new DcException(e.is(JoseException.Code.KB_AUDIENCE) ? Code.KB_AUDIENCE_MISMATCH
                    : e.is(JoseException.Code.KB_NONCE) ? Code.KB_NONCE_MISMATCH
                    : e.is(JoseException.Code.KB_SD_HASH) ? Code.KB_SD_HASH_MISMATCH : Code.KB_INVALID, e);
        }
    }

    private static TypeMetadata loadTypes(VerifyOptions o, Map<String, Object> claims, String vct) throws Exception {
        String integrity = (String) claims.get("vct#integrity"); // Claims.types checked it is a string
        if (integrity != null && integrity.isEmpty()) {
            throw new TypeMetadataException(TypeMetadataException.Kind.INVALID,
                    "vct#integrity is present and empty, so no hash can check the document");
        }
        return TypeMetadata.load(o.types, new TypeRef(vct, integrity));
    }

    /** A failed load: thrown as a verdict, or returned as the reason it was skipped. */
    private static Exception typeFailure(VerifyOptions o, Exception e) throws DcException, InterruptedException {
        rethrowIfInterrupted(e);
        if (callerMistake(e)) {
            throw new PolicyException("the type resolver: " + e.getMessage(), e);
        }
        TypeMetadataException.Kind kind = e instanceof TypeMetadataException t ? t.kind() : null;
        if (kind == TypeMetadataException.Kind.CLAIMS || kind == TypeMetadataException.Kind.CYCLE) {
            throw new DcException(Code.TYPE_METADATA_INVALID, e);
        }
        if (o.typesOptional) {
            return e;
        }
        throw new DcException(kind == TypeMetadataException.Kind.NOT_FOUND ? Code.TYPE_METADATA_NOT_FOUND
                : kind == TypeMetadataException.Kind.INVALID ? Code.TYPE_METADATA_INVALID
                : Code.TYPE_METADATA_UNAVAILABLE, e);
    }

    private static boolean typeAccepted(VerifyOptions o, String vct, List<String> aka, TypeMetadata types) {
        return o.acceptedVcts.contains(vct) || aka.stream().anyMatch(o.acceptedVcts::contains)
                || types != null && types.chain().stream().anyMatch(o.acceptedVcts::contains);
    }

    private static int checkStatus(VerifyOptions o, Claims.Status status, String iss)
            throws DcException, InterruptedException {
        if (!status.list()) {
            throw new DcException(Code.STATUS_UNAVAILABLE, "status has no status_list, the one mechanism checked");
        }
        if (status.pastInt()) {
            throw new DcException(Code.MALFORMED, new StatusListException(
                    StatusListException.Kind.INDEX_OUT_OF_BOUNDS, "status_list idx is past every status list"));
        }
        if (o.status == null) {
            throw new PolicyException("the credential has a status_list: set status or withoutStatusCheck");
        }
        try {
            return o.status.status(status.ref(), iss);
        } catch (StatusListException e) {
            if (e.kind() == StatusListException.Kind.INDEX_OUT_OF_BOUNDS) {
                throw new DcException(Code.MALFORMED, e);
            }
            rethrowIfInterrupted(e);
            throw new DcException(Code.STATUS_UNAVAILABLE, e);
        } catch (Exception e) {
            rethrowIfInterrupted(e);
            if (callerMistake(e)) {
                throw new PolicyException("the status checker: " + e.getMessage(), e);
            }
            throw new DcException(Code.STATUS_UNAVAILABLE, e);
        }
    }

    private static JoseException invalid(String m) {
        return new JoseException(JoseException.Code.INVALID_ARGUMENT, "dc: " + m);
    }
}
