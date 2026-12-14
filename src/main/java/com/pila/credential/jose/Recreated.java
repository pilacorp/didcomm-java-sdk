package com.pila.credential.jose;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The processed SD-JWT payload (RFC 9901 §7.1) with the index of what was disclosed. The trees returned are
 * shared with this object and must not be modified.
 */
public final class Recreated {
    /** One value of the payload as issued: hidden array elements keep their place. */
    public static final class Node {
        private final Object value;
        private final Map<String, Node> fields;
        private final List<Node> elements;
        private final boolean hidden;
        private boolean disclosed;
        private int hiddenFields;

        private Node(Object value, Map<String, Node> fields, List<Node> elements, boolean hidden) {
            this.value = value;
            this.fields = fields;
            this.elements = elements;
            this.hidden = hidden;
        }

        /** The tree of a payload nothing is concealed in; {@code concealed} marks the values to count as disclosed. */
        public static Node plain(Object value, List<? extends List<?>> concealed) {
            Node root = plain(value);
            for (List<?> path : concealed) {
                Node n = root;
                for (Object el : path) {
                    if (el instanceof String k && n.fields != null) {
                        n = n.fields.get(k);
                    } else if (el instanceof Integer i && n.elements != null && i >= 0 && i < n.elements.size()) {
                        n = n.elements.get(i);
                    } else {
                        n = null;
                    }
                    if (n == null) {
                        break;
                    }
                }
                if (n != null) {
                    n.disclosed = true;
                }
            }
            return root;
        }

        private static Node plain(Object v) {
            if (v instanceof Map<?, ?> m) {
                Map<String, Node> fields = new LinkedHashMap<>();
                m.forEach((k, child) -> fields.put((String) k, plain(child)));
                return new Node(v, fields, null, false);
            }
            if (v instanceof List<?> l) {
                List<Node> elements = new ArrayList<>(l.size());
                l.forEach(child -> elements.add(plain(child)));
                return new Node(v, null, elements, false);
            }
            return new Node(v, null, null, false);
        }

        public Object value() {
            return value;
        }

        /** This value was itself opened from a disclosure. */
        public boolean disclosed() {
            return disclosed;
        }

        /** An array element with no disclosure: a decoy or not disclosed. */
        public boolean hidden() {
            return hidden;
        }

        /** Null when the value is not an object. */
        public Map<String, Node> fields() {
            return fields;
        }

        /** Digests of an object's _sd with no disclosure, decoys included. */
        public int hiddenFields() {
            return hiddenFields;
        }

        /** Null when the value is not an array. */
        public List<Node> elements() {
            return elements;
        }
    }

    private record Step(int parent, Object el) {
    }

    private final Map<String, Object> claims;
    private final Node issued;
    private final Map<Step, Integer> steps;
    private final Map<Integer, SdJwt.Disclosure> opened;

    private Recreated(Map<String, Object> claims, Node issued, Map<Step, Integer> steps,
            Map<Integer, SdJwt.Disclosure> opened) {
        this.claims = claims;
        this.issued = issued;
        this.steps = steps;
        this.opened = opened;
    }

    public Map<String, Object> claims() {
        return claims;
    }

    public Node issued() {
        return issued;
    }

    /**
     * What a holder must send to show the claim at {@code path}: each concealed ancestor outermost first, then its
     * own. Empty for a claim that is not concealed; null when the path is invalid or not in the claims.
     */
    public List<SdJwt.Disclosure> disclosures(List<?> path) {
        if (!exists(path)) {
            return null;
        }
        List<SdJwt.Disclosure> out = new ArrayList<>();
        int node = 0;
        for (Object el : path) {
            Integer next = steps.get(new Step(node, el));
            if (next == null) {
                break;
            }
            node = next;
            SdJwt.Disclosure d = opened.get(node);
            if (d != null) {
                out.add(d);
            }
        }
        return out;
    }

    /** The claim, an ancestor or a descendant of it arrived through a disclosure. */
    public boolean disclosed(List<?> path) {
        if (!exists(path)) {
            return false;
        }
        int node = 0;
        for (Object el : path) {
            Integer next = steps.get(new Step(node, el));
            if (next == null) {
                return false;
            }
            node = next;
            if (opened.containsKey(node)) {
                return true;
            }
        }
        return true; // only opened nodes and their ancestors are indexed
    }

    private boolean exists(List<?> path) {
        try {
            SdJwt.validatePath(path);
        } catch (JoseException e) {
            return false;
        }
        return SdJwt.lookup(claims, path).isPresent();
    }

    /** Applies the encoded disclosures to the signed payload, which is not modified. Every refusal is MALFORMED. */
    @SuppressWarnings("unchecked")
    public static Recreated of(Map<String, Object> payload, List<String> disclosures) throws JoseException {
        if (disclosures.size() > SdJwt.MAX_DISCLOSURES) {
            throw Jose.malformed("sdjwt: " + disclosures.size() + " disclosures, at most " + SdJwt.MAX_DISCLOSURES);
        }
        if (payload.containsKey(SdJwt.SD_ALG) && !SdJwt.SHA_256.equals(payload.get(SdJwt.SD_ALG))) {
            throw Jose.malformed("sdjwt: _sd_alg is not supported, only \"sha-256\"");
        }
        Walk w = new Walk();
        for (String d : disclosures) {
            String digest = SdJwt.digest(d);
            if (w.byDigest.put(digest, d) != null) {
                throw Jose.malformed("sdjwt: disclosure " + digest + " given twice");
            }
        }
        Node root = w.object(payload, new At(null, null, 0));
        for (String digest : w.byDigest.keySet()) {
            if (!w.seen.contains(digest)) {
                throw Jose.malformed("sdjwt: no digest references disclosure " + digest);
            }
        }
        return new Recreated((Map<String, Object>) root.value, root, w.steps, w.opened);
    }

    private static final class At {
        final At up;
        final Object el;
        final int depth;
        int node;

        At(At up, Object el, int depth) {
            this.up = up;
            this.el = el;
            this.depth = depth;
            this.node = up == null ? 0 : -1;
        }

        At child(Object e) {
            return new At(this, e, depth + 1);
        }
    }

    private static final class Walk {
        final Map<String, String> byDigest = new LinkedHashMap<>();
        final Set<String> seen = new HashSet<>();
        final Map<Step, Integer> steps = new HashMap<>();
        final Map<Integer, SdJwt.Disclosure> opened = new HashMap<>();

        int index(At a) {
            if (a.node < 0) {
                int parent = index(a.up);
                a.node = steps.size() + 1;
                steps.put(new Step(parent, a.el), a.node);
            }
            return a.node;
        }

        @SuppressWarnings("unchecked")
        Node value(Object v, At a) throws JoseException {
            if (a.depth + 1 > SdJwt.MAX_DEPTH && (v instanceof Map || v instanceof List)) {
                throw Jose.malformed("sdjwt: nesting deeper than " + SdJwt.MAX_DEPTH);
            }
            if (v instanceof Map<?, ?> m) {
                return object((Map<String, Object>) m, a);
            }
            if (v instanceof List<?> l) {
                return array((List<Object>) l, a);
            }
            return new Node(v, null, null, false);
        }

        Node object(Map<String, Object> obj, At a) throws JoseException {
            if (obj.containsKey(SdJwt.ELLIPSIS)) {
                throw Jose.malformed("sdjwt: \"...\" is not an array element placeholder");
            }
            if (obj.containsKey(SdJwt.SD_ALG) && a.depth > 0) {
                throw Jose.malformed("sdjwt: _sd_alg below the top level");
            }
            Map<String, Object> out = new LinkedHashMap<>();
            Node node = new Node(out, new LinkedHashMap<>(), null, false);
            TreeSet<String> keys = new TreeSet<>(obj.keySet()); // the same input fails with the same error
            keys.remove(SdJwt.SD);
            keys.remove(SdJwt.SD_ALG);
            for (String k : keys) {
                Node n = value(obj.get(k), a.child(k));
                out.put(k, n.value);
                node.fields.put(k, n);
            }
            if (!obj.containsKey(SdJwt.SD)) {
                return node;
            }
            if (!(obj.get(SdJwt.SD) instanceof List<?> digests)) {
                throw Jose.malformed("sdjwt: _sd is not an array");
            }
            for (Object item : digests) {
                if (!(item instanceof String digest)) {
                    throw Jose.malformed("sdjwt: _sd holds a value that is not a string");
                }
                SdJwt.Disclosure d = match(digest);
                if (d == null) {
                    node.hiddenFields++;
                    continue;
                }
                if (d.arrayElement()) {
                    throw Jose.malformed("sdjwt: _sd references an array element disclosure");
                }
                if (out.containsKey(d.name())) {
                    throw Jose.malformed("sdjwt: disclosure repeats the claim " + Jose.quote(d.name()));
                }
                At at = a.child(d.name());
                opened.put(index(at), d);
                Node n = value(d.value(), at);
                n.disclosed = true;
                out.put(d.name(), n.value);
                node.fields.put(d.name(), n);
            }
            return node;
        }

        Node array(List<Object> arr, At a) throws JoseException {
            List<Object> out = new ArrayList<>();
            Node node = new Node(out, null, new ArrayList<>(), false);
            for (Object el : arr) {
                // A placeholder is an object with exactly one key "..." holding a string.
                if (!(el instanceof Map<?, ?> m && m.size() == 1 && m.get(SdJwt.ELLIPSIS) instanceof String digest)) {
                    Node n = value(el, a.child(out.size()));
                    out.add(n.value);
                    node.elements.add(n);
                    continue;
                }
                SdJwt.Disclosure d = match(digest);
                if (d == null) {
                    node.elements.add(new Node(null, null, null, true));
                    continue;
                }
                if (!d.arrayElement()) {
                    throw Jose.malformed("sdjwt: array element references an object property disclosure");
                }
                At at = a.child(out.size());
                opened.put(index(at), d);
                Node n = value(d.value(), at);
                n.disclosed = true;
                out.add(n.value);
                node.elements.add(n);
            }
            return node;
        }

        /** Parses a disclosure only once a digest references it. */
        SdJwt.Disclosure match(String digest) throws JoseException {
            if (!seen.add(digest)) {
                throw Jose.malformed("sdjwt: digest " + Jose.quote(digest) + " appears more than once");
            }
            String encoded = byDigest.get(digest);
            return encoded == null ? null : SdJwt.parseDisclosure(encoded);
        }
    }
}
