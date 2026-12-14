package com.pila.credential.common.ecdsasd;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Pointer {

    private Pointer() {
    }

    /** An array index the selection has not filled; a null copied from the document is data, not a hole (Go #190). */
    private static final class Hole {
        static final Hole INSTANCE = new Hole();
    }

    /**
     * Refuses a pointer the caller supplies that is not "" and does not start with "/" (RFC 6901 §3), or that
     * matches nothing in the document (VC-DI-ECDSA §3.4.12). For CreateBaseProof and DeriveProof only:
     * {@link #selectJsonLd} also reads the mandatory pointers stored in an issued base proof, which released
     * versions signed without these checks (Go {@code checkPointers}).
     */
    public static void checkPointers(Map<String, Object> document, List<String> pointers) throws Exception {
        if (pointers == null) {
            return;
        }
        for (String pointer : pointers) {
            if (!pointer.isEmpty() && !pointer.startsWith("/")) {
                throw new Exception("pointer " + abbreviate(pointer) + " must start with /");
            }
        }
        for (String pointer : pointers) {
            Object node = document;
            for (Object token : parsePointer(pointer)) {
                if (!hasChild(node, token)) {
                    throw new Exception("pointer " + abbreviate(pointer) + ": JSON pointer does not match document");
                }
                node = getChild(node, token);
            }
        }
    }

    private static String abbreviate(String pointer) {
        return "\"" + (pointer.length() > 64 ? pointer.substring(0, 64) : pointer) + "\"";
    }

    /**
     * Go {@code parsePointer}: split on "/", drop the first token whatever it is, keep every other token,
     * empty ones included ("/" is the member named "", "/a//b" is a, "", b); numeric tokens become indexes.
     */
    public static List<Object> parsePointer(String pointer) {
        String[] parts = pointer.split("/", -1);
        List<Object> parsed = new ArrayList<>(parts.length);
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i];
            if (!part.contains("~")) {
                parsed.add(part.matches("[+-]?[0-9]+") ? asIndex(part) : part);
                continue;
            }
            parsed.add(part.replace("~1", "/").replace("~0", "~"));
        }
        return parsed;
    }

    /** Go strconv.Atoi: ASCII digits up to int64 are an index (never a key); beyond that it stays a string. */
    private static Object asIndex(String part) {
        try {
            long v = Long.parseLong(part);
            return (int) Math.max(Integer.MIN_VALUE, Math.min(Integer.MAX_VALUE, v));
        } catch (NumberFormatException overflow) {
            return part;
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> selectJsonLd(Map<String, Object> document, List<String> pointers)
            throws Exception {
        if (pointers == null || pointers.isEmpty()) {
            return null;
        }
        Map<String, Object> sel = new HashMap<>();
        if (document.containsKey("@context")) {
            sel.put("@context", Helpers.deepCopy(document.get("@context")));
        }
        initSelection(sel, document);

        for (String pointer : pointers) {
            List<Object> paths = parsePointer(pointer);
            if (paths.isEmpty()) {
                return (Map<String, Object>) Helpers.deepCopy(document);
            }
            Object updated = selectInto(document, paths, sel);
            if (updated instanceof Map<?, ?> m) {
                sel = (Map<String, Object>) m;
            }
        }
        densifyArrays(sel);
        return sel;
    }

    @SuppressWarnings("unchecked")
    private static Object selectInto(Object source, List<Object> paths, Object sel) throws Exception {
        if (paths.isEmpty()) {
            if (source instanceof Map<?, ?> v) {
                Map<String, Object> merged = new HashMap<>();
                if (sel instanceof Map<?, ?> sm) {
                    for (Map.Entry<?, ?> e : sm.entrySet()) {
                        merged.put(String.valueOf(e.getKey()), e.getValue());
                    }
                }
                for (Map.Entry<?, ?> e : v.entrySet()) {
                    merged.put(String.valueOf(e.getKey()), Helpers.deepCopy(e.getValue()));
                }
                return merged;
            }
            if (source instanceof List<?> v) {
                return Helpers.deepCopy(v);
            }
            return source;
        }

        Object path = paths.get(0);
        List<Object> rest = paths.subList(1, paths.size());
        if (!hasChild(source, path)) {
            throw new Exception("JSON pointer does not match document");
        }
        Object childSource = getChild(source, path); // may be a JSON null: that is data, and it is selectable

        Object childSel = getChild(sel, path);
        // a hole an earlier pointer left is not selected yet: a later pointer below it starts afresh there
        if (childSel == null || childSel == Hole.INSTANCE) {
            if (childSource instanceof List<?>) {
                childSel = new ArrayList<>();
            } else {
                childSel = initSelection(new HashMap<>(), childSource);
            }
        }

        Object newChild = selectInto(childSource, rest, childSel);
        return setChild(sel, path, newChild);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> initSelection(Map<String, Object> sel, Object source) {
        if (!(source instanceof Map<?, ?> m)) {
            return sel;
        }
        Object id = m.get("id");
        if (id instanceof String s && !s.startsWith("_:")) {
            sel.put("id", id);
        }
        if (m.containsKey("type")) {
            sel.put("type", Helpers.deepCopy(m.get("type"))); // never the source's own list: it is written below
        }
        return sel;
    }

    /** Whether the path exists, a present JSON null included (Go's getChild reports ok for it). */
    private static boolean hasChild(Object parent, Object path) {
        if (parent instanceof Map<?, ?> map) {
            return path instanceof String key && map.containsKey(key);
        }
        if (parent instanceof List<?> list) {
            return path instanceof Integer idx && idx >= 0 && idx < list.size();
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static Object getChild(Object parent, Object path) {
        if (parent instanceof Map<?, ?> map) {
            if (!(path instanceof String key)) {
                return null;
            }
            return map.get(key);
        }
        if (parent instanceof List<?> list) {
            if (!(path instanceof Integer idx) || idx < 0 || idx >= list.size()) {
                return null;
            }
            return list.get(idx);
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Object setChild(Object parent, Object path, Object val) {
        if (parent instanceof Map<?, ?> map && path instanceof String key) {
            ((Map<String, Object>) map).put(key, val);
            return parent;
        }
        if (parent instanceof List<?> list && path instanceof Integer idx) {
            List<Object> mut = (List<Object>) list;
            while (mut.size() <= idx) {
                mut.add(Hole.INSTANCE);
            }
            mut.set(idx, val);
            return parent;
        }
        return parent;
    }

    @SuppressWarnings("unchecked")
    private static void densifyArrays(Object v) {
        if (v instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                densifyArrays(e.getValue());
            }
            return;
        }
        if (v instanceof List<?> list) {
            List<Object> out = new ArrayList<>();
            for (Object e : list) {
                if (e == Hole.INSTANCE) {
                    continue; // items copied from the document, null included, stay
                }
                densifyArrays(e);
                out.add(e);
            }
            ((List<Object>) list).clear();
            ((List<Object>) list).addAll(out);
        }
    }
}
