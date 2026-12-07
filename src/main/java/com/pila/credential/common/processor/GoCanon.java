package com.pila.credential.common.processor;

import com.pila.credential.common.processor.JsonLdLimitException.Kind;
import com.pila.credential.common.processor.JsonLdLimits.Quad;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * URDNA2015 as json-gold v0.7.0 does it ({@code ld/api_normalize.go}, {@code serialize_nquads.go}), because the
 * proofs are hashed over its bytes. Where it differs from Titanium's {@code RdfCanon}: strings (the quad lines
 * and everything sorted) compare by code point, as Go's byte-wise {@code sort.Strings}, not by UTF-16 unit; and
 * {@code toNQuad} escapes {@code \ " LF CR TAB} in IRIs and datatypes as well as in literals (so a quote inside
 * an IRI is written {@code \"}), both in the output and in the first-degree hashes.
 */
final class GoCanon {
    private static final String XSD_STRING = "http://www.w3.org/2001/XMLSchema#string";
    private static final String RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    private static final String RDF_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
    /** Same wall-clock bound as the Titanium canonicalizer it replaces (on top of the blank-node work cap). */
    private static final long MAX_NANOS = 5_000_000_000L;

    private enum Type { IRI, BLANK, LITERAL }

    private static final class Term {
        final Type type;
        final String value;
        final String datatype;
        final String lang;

        Term(Type type, String value, String datatype, String lang) {
            this.type = type;
            this.value = value;
            this.datatype = datatype;
            this.lang = lang;
        }

        boolean blank() {
            return type == Type.BLANK;
        }
    }

    private static final class Q {
        final Term s;
        final String p;
        final Term o;
        final Term g; // null: default graph

        Q(Term s, String p, Term o, Term g) {
            this.s = s;
            this.p = p;
            this.o = o;
            this.g = g;
        }
    }

    private static final class Issuer {
        final String prefix;
        int counter;
        final Map<String, String> existing = new HashMap<>();
        final List<String> order = new ArrayList<>();

        Issuer(String prefix) {
            this.prefix = prefix;
        }

        Issuer copy() {
            Issuer c = new Issuer(prefix);
            c.counter = counter;
            c.existing.putAll(existing);
            c.order.addAll(order);
            return c;
        }

        String id(String old) {
            String ex = existing.get(old);
            if (ex != null) return ex;
            String id = prefix + counter++;
            existing.put(old, id);
            order.add(old);
            return id;
        }

        boolean has(String old) {
            return existing.containsKey(old);
        }
    }

    private final List<Q> quads = new ArrayList<>();
    private final Map<String, List<Q>> blankQuads = new LinkedHashMap<>();
    private final Map<String, String> firstDegree = new HashMap<>();
    private final Issuer canonical = new Issuer("_:c14n");
    private final long deadline = System.nanoTime() + MAX_NANOS;
    private List<String> lines = List.of();

    private GoCanon() {
    }

    /** Canonical N-Quad lines (each ends with a line feed), sorted by code point. */
    List<String> lines() {
        return lines;
    }

    String nquads() {
        return String.join("", lines);
    }

    /** Original blank node label -> canonical label (both with "_:"). */
    Map<String, String> mapping() {
        Map<String, String> m = new LinkedHashMap<>();
        for (String old : canonical.order) m.put(old, canonical.existing.get(old));
        return m;
    }

    static GoCanon of(Collection<Quad> input) throws Exception {
        GoCanon c = new GoCanon();
        for (Quad q : input) c.add(q);
        c.run();
        return c;
    }

    /** json-gold's ToRDF text: the quads as given (blank labels kept), written as the canonical lines are. */
    static List<String> serialize(Collection<Quad> input) {
        GoCanon c = new GoCanon();
        input.forEach(c::add);
        return c.quads.stream().map(q -> toNQuad(q, q.s, q.p, q.o, q.g)).toList();
    }

    // ------------------------------------------------------------------ input

    private void add(Quad in) {
        // json-gold's toRDF leaves out a statement whose subject, predicate or graph IRI is relative, and one whose
        // object is a relative IRI, except an rdf:type object: a type is a plain string there, which is not
        // checked (a credential with an undefined type such as "IdentifyCredential" keeps its statement).
        boolean iriObject = in.o() != null && in.dt() == null && in.lang() == null && in.dir() == null;
        if (!absolute(in.s()) || !absolute(in.p()) || (in.g() != null && !absolute(in.g()))
                || (iriObject && !RDF_TYPE.equals(in.p()) && !absolute(in.o()))) {
            return;
        }
        Term s = node(in.s());
        Term o;
        if (in.o() == null) {
            o = null;
        } else if (in.dt() == null && in.lang() == null && in.dir() == null) {
            o = node(in.o());
        } else if (in.lang() != null) {
            o = new Term(Type.LITERAL, in.o(), RDF_LANG_STRING, in.lang());
        } else {
            o = new Term(Type.LITERAL, in.o(), in.dt() == null ? XSD_STRING : in.dt(), null);
        }
        Term g = in.g() == null ? null : node(in.g());
        Q q = new Q(s, in.p(), o, g);
        quads.add(q);
        for (Term t : new Term[] {s, o, g}) {
            if (t != null && t.blank()) blankQuads.computeIfAbsent(t.value, k -> new ArrayList<>()).add(q);
        }
    }

    private static boolean absolute(String iri) {
        return com.pila.credential.common.schema.GoUrl.isAbsoluteIri(iri);
    }

    private static Term node(String v) {
        return new Term(v.startsWith("_:") ? Type.BLANK : Type.IRI, v, null, null);
    }

    // -------------------------------------------------------------- algorithm

    private void tick() throws JsonLdLimitException {
        if (System.nanoTime() > deadline) {
            throw new JsonLdLimitException(Kind.BLANK_NODE_WORK, "normalize: canonicalization took too long");
        }
    }

    private void run() throws Exception {
        Set<String> nonNormalized = new java.util.LinkedHashSet<>(blankQuads.keySet());
        boolean simple = true;
        Map<String, List<String>> hashToBlankNodes = new HashMap<>();
        while (simple) {
            simple = false;
            hashToBlankNodes = new HashMap<>();
            for (String id : nonNormalized) {
                hashToBlankNodes.computeIfAbsent(hashFirstDegree(id), k -> new ArrayList<>()).add(id);
            }
            for (String hash : sortedKeys(hashToBlankNodes.keySet())) {
                List<String> ids = hashToBlankNodes.get(hash);
                if (ids.size() > 1) continue;
                String id = ids.get(0);
                canonical.id(id);
                nonNormalized.remove(id);
                hashToBlankNodes.remove(hash);
                simple = true;
            }
        }
        for (String hash : sortedKeys(hashToBlankNodes.keySet())) {
            Map<String, List<Issuer>> hashPaths = new HashMap<>();
            for (String id : hashToBlankNodes.get(hash)) {
                if (canonical.has(id)) continue;
                Issuer issuer = new Issuer("_:b");
                issuer.id(id);
                Object[] r = hashNDegree(id, issuer);
                hashPaths.computeIfAbsent((String) r[0], k -> new ArrayList<>()).add((Issuer) r[1]);
            }
            for (String h : sortedKeys(hashPaths.keySet())) {
                for (Issuer result : hashPaths.get(h)) {
                    for (String existing : result.order) canonical.id(existing);
                }
            }
        }
        List<String> out = new ArrayList<>(quads.size());
        for (Q q : quads) {
            out.add(toNQuad(q, relabel(q.s), q.p, relabel(q.o), q.g == null ? null : relabel(q.g)));
        }
        out.sort(GoCanon::compare);
        lines = out;
    }

    private Term relabel(Term t) {
        if (t == null || !t.blank() || t.value.startsWith("_:c14n")) return t;
        return new Term(Type.BLANK, canonical.id(t.value), null, null);
    }

    private String hashFirstDegree(String id) throws Exception {
        String cached = firstDegree.get(id);
        if (cached != null) return cached;
        List<String> nquads = new ArrayList<>();
        for (Q q : blankQuads.get(id)) {
            nquads.add(toNQuad(q, mask(id, q.s), q.p, mask(id, q.o), q.g == null ? null : mask(id, q.g)));
        }
        nquads.sort(GoCanon::compare);
        String h = hashStrings(nquads);
        firstDegree.put(id, h);
        return h;
    }

    private static Term mask(String id, Term t) {
        if (t == null || !t.blank()) return t;
        return new Term(Type.BLANK, t.value.equals(id) ? "_:a" : "_:z", null, null);
    }

    private String hashRelated(String related, Q q, Issuer issuer, String position) throws Exception {
        String id;
        if (canonical.has(related)) id = canonical.id(related);
        else if (issuer.has(related)) id = issuer.id(related);
        else id = hashFirstDegree(related);
        MessageDigest md = sha256();
        md.update(position.getBytes(StandardCharsets.UTF_8));
        if (!position.equals("g")) md.update(("<" + q.p + ">").getBytes(StandardCharsets.UTF_8));
        md.update(id.getBytes(StandardCharsets.UTF_8));
        return hex(md.digest());
    }

    private Object[] hashNDegree(String id, Issuer issuer) throws Exception {
        tick();
        Map<String, List<String>> hashToRelated = new HashMap<>();
        for (Q q : blankQuads.get(id)) {
            Term[] nodes = {q.s, q.o, q.g};
            String[] positions = {"s", "o", "g"};
            for (int i = 0; i < 3; i++) {
                Term t = nodes[i];
                if (t != null && t.blank() && !t.value.equals(id)) {
                    hashToRelated.computeIfAbsent(hashRelated(t.value, q, issuer, positions[i]), k -> new ArrayList<>())
                            .add(t.value);
                }
            }
        }
        MessageDigest md = sha256();
        for (String hash : sortedKeys(hashToRelated.keySet())) {
            md.update(hash.getBytes(StandardCharsets.UTF_8));
            String chosenPath = "";
            Issuer chosenIssuer = null;
            Permutator perm = new Permutator(hashToRelated.get(hash));
            while (perm.hasNext()) {
                tick();
                List<String> permutation = perm.next();
                Issuer copy = issuer.copy();
                StringBuilder path = new StringBuilder();
                List<String> recursion = new ArrayList<>();
                boolean skip = false;
                for (String related : permutation) {
                    if (canonical.has(related)) {
                        path.append(canonical.id(related));
                    } else {
                        if (!copy.has(related)) recursion.add(related);
                        path.append(copy.id(related));
                    }
                    if (!chosenPath.isEmpty() && path.length() >= chosenPath.length() && compare(path.toString(), chosenPath) > 0) {
                        skip = true;
                        break;
                    }
                }
                if (skip) continue;
                for (String related : recursion) {
                    Object[] r = hashNDegree(related, copy);
                    path.append(copy.id(related)).append('<').append((String) r[0]).append('>');
                    copy = (Issuer) r[1];
                    if (!chosenPath.isEmpty() && path.length() >= chosenPath.length() && compare(path.toString(), chosenPath) > 0) {
                        skip = true;
                        break;
                    }
                }
                if (skip) continue;
                if (chosenPath.isEmpty() || compare(path.toString(), chosenPath) < 0) {
                    chosenPath = path.toString();
                    chosenIssuer = copy;
                }
            }
            md.update(chosenPath.getBytes(StandardCharsets.UTF_8));
            issuer = chosenIssuer;
        }
        return new Object[] {hex(md.digest()), issuer};
    }

    /** Go's Permutator: Steinhaus-Johnson-Trotter over the sorted list (the order only matters for ties). */
    private static final class Permutator {
        private final String[] list;
        private final Map<String, Boolean> left = new HashMap<>();
        private boolean done;

        Permutator(List<String> in) {
            list = in.toArray(new String[0]);
            Arrays.sort(list, GoCanon::compare);
            for (String s : list) left.put(s, true);
        }

        boolean hasNext() {
            return !done;
        }

        List<String> next() {
            List<String> rval = new ArrayList<>(Arrays.asList(list));
            String k = null;
            int pos = 0;
            int length = list.length;
            for (int i = 0; i < length; i++) {
                String element = list[i];
                boolean l = left.get(element);
                if ((k == null || compare(element, k) > 0)
                        && ((l && i > 0 && compare(element, list[i - 1]) > 0)
                        || (!l && i < length - 1 && compare(element, list[i + 1]) > 0))) {
                    k = element;
                    pos = i;
                }
            }
            if (k == null) {
                done = true;
            } else {
                int swap = left.get(k) ? pos - 1 : pos + 1;
                list[pos] = list[swap];
                list[swap] = k;
                for (int i = 0; i < length; i++) {
                    if (compare(list[i], k) > 0) left.put(list[i], !left.get(list[i]));
                }
            }
            return rval;
        }
    }

    // ----------------------------------------------------------- serialization

    /** json-gold toNQuad. */
    private static String toNQuad(Q src, Term s, String p, Term o, Term g) {
        StringBuilder b = new StringBuilder();
        b.append(s.blank() ? s.value : "<" + escape(s.value) + ">");
        b.append(" <").append(escape(p)).append("> ");
        if (o.type == Type.IRI) {
            b.append('<').append(escape(o.value)).append('>');
        } else if (o.type == Type.BLANK) {
            b.append(o.value);
        } else {
            b.append('"').append(escape(o.value)).append('"');
            if (RDF_LANG_STRING.equals(o.datatype)) b.append('@').append(o.lang);
            else if (!XSD_STRING.equals(o.datatype)) b.append("^^<").append(escape(o.datatype)).append('>');
        }
        if (g != null) {
            b.append(g.blank() ? " " + g.value : " <" + escape(g.value) + ">");
        }
        return b.append(" .\n").toString();
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    // ------------------------------------------------------------------ helpers

    /** Go string order: UTF-8 bytes, i.e. code point order (not Java's UTF-16 unit order). */
    static int compare(String a, String b) {
        int i = 0;
        int j = 0;
        while (i < a.length() && j < b.length()) {
            int x = a.codePointAt(i);
            int y = b.codePointAt(j);
            if (x != y) return Integer.compare(x, y);
            i += Character.charCount(x);
            j += Character.charCount(y);
        }
        return Boolean.compare(i < a.length(), j < b.length());
    }

    private static List<String> sortedKeys(Collection<String> keys) {
        List<String> l = new ArrayList<>(keys);
        l.sort(GoCanon::compare);
        return l;
    }

    private static String hashStrings(List<String> parts) throws Exception {
        MessageDigest md = sha256();
        for (String s : parts) md.update(s.getBytes(StandardCharsets.UTF_8));
        return hex(md.digest());
    }

    private static MessageDigest sha256() throws Exception {
        return MessageDigest.getInstance("SHA-256");
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
        return sb.toString();
    }
}
