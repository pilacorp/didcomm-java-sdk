package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.digitalcredential.internal.Sri;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Recreated;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/** A loaded type: its {@code extends} chain merged, and the claim metadata checks. */
public final class TypeMetadata {
    private static final int MAX_CHAIN = 8;
    private static final int MAX_UNITS = 1 << 20;

    private final String vct;
    private final List<String> chain;
    private final String name;
    private final String description;
    private final List<Document.Display> display;
    private final List<Document.Claim> claims;
    private final List<byte[]> documents;

    private TypeMetadata(String vct, List<String> chain, String name, String description,
            List<Document.Display> display, List<Document.Claim> claims, List<byte[]> documents) {
        this.vct = vct;
        this.chain = chain;
        this.name = name;
        this.description = description;
        this.display = display;
        this.claims = claims;
        this.documents = documents;
    }

    public String vct() {
        return vct;
    }

    /** The type and every type it extends, nearest first. */
    public List<String> chain() {
        return chain;
    }

    public String name() {
        return name;
    }

    public String description() {
        return description;
    }

    public List<Document.Display> display() {
        return display;
    }

    public List<Document.Claim> claims() {
        return claims;
    }

    /** The documents as served, the type's own first. */
    public List<byte[]> documents() {
        return documents.stream().map(byte[]::clone).toList();
    }

    /** {@code sha256-} and the standard padded base64 of the hash. */
    public static String integrity(byte[] document) {
        try {
            return "sha256-" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(document));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static void checkIntegrity(byte[] data, String integrity) throws TypeMetadataException {
        String why = Sri.check(data, integrity);
        if (why != null) {
            throw new TypeMetadataException(Kind.INVALID, why);
        }
    }

    /**
     * Fetches the whole chain first, then reads and merges the claims. Resolver failures come out as the resolver
     * threw them, except a missing parent, which is INVALID.
     */
    public static TypeMetadata load(TypeResolver resolver, TypeRef ref) throws Exception {
        if (resolver == null || ref == null || ref.vct() == null || ref.vct().isEmpty()) {
            throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "typemeta: load needs a resolver and a vct");
        }
        List<DocumentReader> docs = new ArrayList<>();
        List<byte[]> raws = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        TypeRef next = ref;
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            byte[] raw;
            try {
                raw = resolver.metadata(next);
            } catch (TypeMetadataException e) {
                if (e.kind() == Kind.NOT_FOUND && !docs.isEmpty()) {
                    throw new TypeMetadataException(Kind.INVALID,
                            "document " + docs.size() + " of the extends chain is not found");
                }
                throw e;
            }
            if (raw.length > DocumentReader.MAX_BYTES) {
                throw new TypeMetadataException(Kind.INVALID, "a document is over " + DocumentReader.MAX_BYTES + " bytes");
            }
            if (!next.integrity().isEmpty()) {
                checkIntegrity(raw, next.integrity());
            }
            DocumentReader d = DocumentReader.read(raw);
            if (!d.vct.equals(next.vct())) {
                throw new TypeMetadataException(Kind.INVALID, "a document has a vct other than the type that led to it");
            }
            docs.add(d);
            raws.add(raw.clone());
            seen.add(d.vct);
            if (d.extendsType == null) {
                break;
            }
            if (seen.contains(d.extendsType)) {
                throw new TypeMetadataException(Kind.CYCLE, "a document extends a type already in the chain");
            }
            if (docs.size() == MAX_CHAIN) {
                throw new TypeMetadataException(Kind.INVALID, "the extends chain is over " + MAX_CHAIN + " documents");
            }
            next = new TypeRef(d.extendsType, d.extendsIntegrity);
        }

        List<String> chain = new ArrayList<>();
        List<Document.Display> display = List.of();
        List<DocumentReader.ClaimMeta> merged = new ArrayList<>();
        for (int i = docs.size() - 1; i >= 0; i--) {
            DocumentReader d = docs.get(i);
            chain.add(0, d.vct);
            if (d.display != null) {
                display = d.display;
            }
            List<DocumentReader.ClaimMeta> claims = d.claims();
            DocumentReader.checkSvgIds(claims);
            merge(merged, claims);
            DocumentReader.checkSvgIds(merged);
        }
        List<Document.Claim> out = new ArrayList<>();
        for (DocumentReader.ClaimMeta m : merged) {
            Document.Claim c = m.claim();
            out.add(m.hasSd() ? c : new Document.Claim(c.path(), c.display(), c.mandatory(), "allowed", c.svgId()));
        }
        return new TypeMetadata(ref.vct(), List.copyOf(chain), docs.get(0).name, docs.get(0).description, display,
                Collections.unmodifiableList(out), raws);
    }

    /** A child claim with an identical path overrides only what it writes; others are appended. */
    private static void merge(List<DocumentReader.ClaimMeta> out, List<DocumentReader.ClaimMeta> child)
            throws TypeMetadataException {
        Map<List<Object>, List<Integer>> byPath = new HashMap<>();
        for (int i = 0; i < out.size(); i++) {
            byPath.computeIfAbsent(out.get(i).claim().path(), k -> new ArrayList<>()).add(i);
        }
        for (DocumentReader.ClaimMeta c : child) {
            List<Integer> matches = byPath.get(c.claim().path());
            if (matches == null) {
                out.add(c);
                continue;
            }
            for (int j : matches) {
                DocumentReader.ClaimMeta p = out.get(j);
                Document.Claim base = p.claim();
                if (c.hasSd() && p.hasSd() && !base.sd().equals("allowed") && !c.claim().sd().equals(base.sd())) {
                    throw new TypeMetadataException(Kind.CLAIMS, "a claim changes an inherited sd of " + base.sd());
                }
                if (c.hasMandatory() && base.mandatory() && !c.claim().mandatory()) {
                    throw new TypeMetadataException(Kind.CLAIMS, "a claim changes an inherited mandatory true to false");
                }
                out.set(j, new DocumentReader.ClaimMeta(new Document.Claim(base.path(),
                        c.hasDisplay() ? c.claim().display() : base.display(),
                        c.hasMandatory() ? c.claim().mandatory() : base.mandatory(),
                        c.hasSd() ? c.claim().sd() : base.sd(),
                        c.hasSvgId() ? c.claim().svgId() : base.svgId()),
                        p.hasDisplay() || c.hasDisplay(), p.hasMandatory() || c.hasMandatory(),
                        p.hasSd() || c.hasSd(), p.hasSvgId() || c.hasSvgId()));
            }
        }
    }

    // ---- claim metadata validation

    /**
     * Checks the payload as issued (array indexes count hidden elements).
     *
     * @param allDisclosures holder mode: every disclosure is at hand, so unopened digests are decoys
     */
    public void validateClaims(Recreated.Node issued, boolean allDisclosures)
            throws TypeMetadataException, JoseException {
        if (issued == null) {
            throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "typemeta: no payload");
        }
        int[] budget = {MAX_UNITS};
        for (int i = 0; i < claims.size(); i++) {
            String why = check(claims.get(i), issued, allDisclosures, budget);
            if (why != null) {
                throw new TypeMetadataException(Kind.VIOLATED, "claims[" + i + "]: " + why);
            }
        }
    }

    /** The same check on a payload not yet concealed, with the paths that will be disclosable. */
    public void validateIssuance(Map<String, ?> payload, List<? extends List<?>> disclose)
            throws TypeMetadataException, JoseException {
        if (payload == null) {
            throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "typemeta: no payload");
        }
        List<? extends List<?>> paths = disclose == null ? List.of() : disclose;
        for (List<?> p : paths) {
            if (!exists(payload, p)) {
                throw new JoseException(JoseException.Code.INVALID_ARGUMENT,
                        "typemeta: a disclose path names no claim of the payload");
            }
        }
        validateClaims(Recreated.Node.plain(payload, paths), true);
    }

    private static boolean exists(Object v, List<?> path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        for (Object el : path) {
            if (el instanceof String k && v instanceof Map<?, ?> m && m.containsKey(k)) {
                v = m.get(k);
            } else if (el instanceof Integer i && v instanceof List<?> l && i >= 0 && i < l.size()) {
                v = l.get(i);
            } else {
                return false;
            }
        }
        return true;
    }

    private static String check(Document.Claim claim, Recreated.Node root, boolean all, int[] budget)
            throws TypeMetadataException {
        List<Recreated.Node> selected = List.of(root);
        for (Object el : claim.path()) {
            List<Recreated.Node> next = new ArrayList<>();
            for (Recreated.Node n : selected) {
                if (n.hidden()) {
                    continue;
                }
                int cost = el instanceof String k ? 1 + k.getBytes(StandardCharsets.UTF_8).length / 64
                        : el == null || all ? (n.elements() == null ? 0 : n.elements().size()) : 1;
                budget[0] -= cost;
                if (budget[0] < 0) {
                    throw new TypeMetadataException(Kind.CLAIMS,
                            "checking the claim metadata needs over " + MAX_UNITS + " units");
                }
                if (el instanceof String k) {
                    if (n.fields() == null) {
                        return "a key is selected in a value that is not an object";
                    }
                    Recreated.Node f = n.fields().get(k);
                    if (f == null) {
                        if (claim.mandatory() && (all || n.hiddenFields() == 0)) {
                            return "a mandatory claim is not in the credential";
                        }
                        continue;
                    }
                    next.add(f);
                    continue;
                }
                if (n.elements() == null) {
                    return "an array element is selected in a value that is not an array";
                }
                List<Recreated.Node> elements = all ? n.elements().stream().filter(e -> !e.hidden()).toList()
                        : n.elements();
                if (el == null) {
                    next.addAll(elements);
                } else if (((Number) el).longValue() < elements.size()) {
                    next.add(elements.get(((Number) el).intValue()));
                } else if (claim.mandatory()) {
                    return "a mandatory claim is not in the credential";
                }
            }
            selected = next;
        }
        for (Recreated.Node n : selected) {
            boolean sd = n.disclosed() || n.hidden();
            if (claim.sd().equals("always") && !sd) {
                return "a selected claim is not selectively disclosable, and sd is always";
            }
            if (claim.sd().equals("never") && sd) {
                return "a selected claim is selectively disclosable, and sd is never";
            }
        }
        return null;
    }
}
