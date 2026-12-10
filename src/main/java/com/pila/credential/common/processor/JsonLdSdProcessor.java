package com.pila.credential.common.processor;

import com.apicatalog.jsonld.JsonLd;
import com.apicatalog.jsonld.JsonLdOptions;
import com.apicatalog.jsonld.document.JsonDocument;
import com.apicatalog.rdf.nquads.NQuadsReader;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonStructure;
import jakarta.json.JsonValue;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON-LD canonicalization for ecdsa-sd-2023 (preserves native JSON types, SafeMode).
 */
public final class JsonLdSdProcessor {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private JsonLdSdProcessor() {
    }

    public record CanonicalizeResult(List<String> nquads, Map<String, String> idMap) {
    }

    public static byte[] canonicalize(Map<String, Object> doc) throws Exception {
        List<String> nquads = canonicalizeNQuads(doc);
        String joined = String.join("", nquads);
        if (joined.isEmpty()) {
            throw new Exception(
                    "canonicalization produced no N-Quads; the document has no @context or no JSON-LD terms");
        }
        return joined.getBytes(StandardCharsets.UTF_8);
    }

    public static List<String> canonicalizeNQuads(Map<String, Object> doc) throws Exception {
        return canonicalizeWithIdMap(doc).nquads();
    }

    public static CanonicalizeResult canonicalizeWithIdMap(Map<String, Object> doc) throws Exception {
        if (doc == null) {
            throw new IllegalArgumentException("canonicalize: document is nil");
        }
        return JsonLdLimits.guard("canonicalize", () -> canonicalizeDocumentWithIdMap(toDocument(goDoubleLexicals(expandJsonLd(doc)))));
    }

    public static CanonicalizeResult canonicalizeNQuadsWithIdMap(List<String> nquads) throws Exception {
        String input = String.join("", nquads);
        return JsonLdLimits.guard("canonicalize", () ->
                writeCanonResult(JsonLdLimits.canon(c -> new NQuadsReader(new StringReader(input)).provide(c))));
    }

    @SuppressWarnings("unchecked")
    public static List<Object> expandJsonLd(Map<String, Object> doc) throws Exception {
        return JsonLdLimits.guard("expand", () -> {
            Map<String, Object> std = preserveNativeTypes(doc);
            JsonDocument document = toDocument(std);
            JsonLdOptions opts = sdOptions();
            ContextBudget.limitInlineContexts(opts, std);
            ContextBudget.rejectDuplicateRemoteContexts(std);
            JsonArray expanded = JsonLd.expand(document).options(opts).get();
            List<Object> out = MAPPER.readValue(expanded.toString(), new TypeReference<>() {
            });
            checkExpandedTypes(out);
            rejectRelativeIds(out);
            return out;
        });
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> compactJsonLd(List<Object> expanded, Object context) throws Exception {
        return JsonLdLimits.guard("compact", () -> {
            JsonDocument expandedDoc = toDocument(expanded);
            JsonDocument ctxDoc = contextDocument(context);
            JsonObject compact = JsonLd.compact(expandedDoc, ctxDoc).options(sdOptions()).get();
            return MAPPER.readValue(compact.toString(), new TypeReference<>() {
            });
        });
    }

    @SuppressWarnings("unchecked")
    /** Go {@code ToNQuads}: sorted, not relabelled, so canonical only without blank nodes. */
    public static List<String> toNQuads(Object input) throws Exception {
        return sortNQuads(toRdfNQuads(input));
    }

    /** Go {@code SortNQuads}: a sorted copy, in Go's byte order (code points, not UTF-16 units). */
    public static List<String> sortNQuads(List<String> nquads) {
        List<String> out = new java.util.ArrayList<>(nquads);
        out.sort(GoCanon::compare);
        return out;
    }

    public static List<String> toRdfNQuads(Object input) throws Exception {
        // ecdsa-sd base sign/verify/disclose come through here: numbers must read as Go's do (see
        // goDoubleLexicals). A compacted selection is expanded first, an already expanded list is used as is.
        Object doc = input instanceof Map<?, ?> m
                ? goDoubleLexicals(expandJsonLd((Map<String, Object>) m))
                : goDoubleLexicals(input);
        return JsonLdLimits.guard("to rdf", () -> {
            JsonDocument document = toDocument(doc);
            JsonLdOptions opts = sdOptions();
            ContextBudget.limitInlineContexts(opts, doc);
            // Not Titanium's NQuadsWriter: it escapes DEL and other controls, which the canonical lines
            // these are matched against (GoCanon, as json-gold) write raw.
            return GoCanon.serialize(JsonLdLimits.collect(c -> JsonLd.toRdf(document).options(opts).provide(c)));
        });
    }

    private static CanonicalizeResult canonicalizeDocumentWithIdMap(JsonDocument document) throws Exception {
        JsonLdOptions opts = sdOptions();
        // The input is already expanded (expandJsonLd limited its inline contexts); remote ones go through opts' budget.
        return writeCanonResult(JsonLdLimits.canon(c -> JsonLd.toRdf(document).options(opts).provide(c)));
    }

    private static CanonicalizeResult writeCanonResult(GoCanon canon) throws Exception {
        return new CanonicalizeResult(canon.lines(), canon.mapping());
    }

    static JsonLdOptions sdOptions() {
        JsonLdOptions opts = ContextBudget.newOptions();
        opts.setUndefinedTermsPolicy(JsonLdOptions.ProcessingPolicy.Fail);
        // Titanium refuses IRIs such as urn:x:a"b and drops their statements; json-gold keeps them (relative
        // ones are refused separately, see rejectRelativeIds, and left out of the dataset by GoCanon).
        opts.setUriValidation(com.apicatalog.jsonld.uri.UriValidationPolicy.None);
        return opts;
    }

    static JsonDocument toDocument(Object value) throws Exception {
        String json = MAPPER.writeValueAsString(value);
        try (JsonReader reader = Json.createReader(new StringReader(json))) {
            JsonStructure structure = reader.read();
            return JsonDocument.of(structure);
        }
    }

    private static JsonDocument contextDocument(Object context) throws Exception {
        if (context instanceof String s) {
            try (JsonReader reader = Json.createReader(new StringReader(s))) {
                return JsonDocument.of(reader.read());
            }
        }
        return toDocument(context);
    }

    /**
     * Stands for -0.0 on its way through Titanium (its JSON-P reader reads "-0.0" as 0.0): a number no float64
     * holds, which preserveNativeTypes refuses everywhere else, so no input can be mistaken for it. It comes back
     * from the expansion as an infinite Double, see {@link #goDoubleLexicals}.
     */
    private static final java.math.BigDecimal NEGATIVE_ZERO = new java.math.BigDecimal("1E+999");
    private static final String XSD_DOUBLE = "http://www.w3.org/2001/XMLSchema#double";

    @SuppressWarnings("unchecked")
    static Map<String, Object> preserveNativeTypes(Map<String, Object> input) {
        Map<String, Object> out = new HashMap<>(input.size());
        for (Map.Entry<String, Object> e : input.entrySet()) {
            out.put(e.getKey(), preserveNativeTypesValue(e.getValue()));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Object preserveNativeTypesValue(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new HashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.put(String.valueOf(e.getKey()), preserveNativeTypesValue(e.getValue()));
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) {
                out.add(preserveNativeTypesValue(item));
            }
            return out;
        }
        if (value instanceof Number n) {
            // Go decodes every JSON number into float64 (so 2^53+1 loses its low bit) and json-gold
            // types it xsd:integer iff float64(int64(v)) == v, i.e. integral and within int64.
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new IllegalArgumentException("json: cannot use number " + n + " as float64");
            }
            if (d == 0 && 1 / d < 0) {
                return NEGATIVE_ZERO; // the JSON-P reader Titanium uses cannot hold a negative zero
            }
            if (d == Math.rint(d) && d >= -0x1p63 && d < 0x1p63) {
                return new java.math.BigDecimal(d).toBigInteger();
            }
            return d;
        }
        return value;
    }

    /**
     * Titanium prints a native double with 14 decimals; json-gold prints {@code %1.15E} (trailing zeros
     * trimmed). In the expanded form, a double value becomes that lexical string, typed {@code xsd:double}
     * unless a term's coercion already gave it a type (then Go's literal keeps that type too).
     */
    static Object goDoubleLexicals(Object node) {
        return goDoubleLexicals(node, true);
    }

    @SuppressWarnings("unchecked")
    static Object goDoubleLexicals(Object node, boolean refuseIllFormedLanguage) {
        if (node instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) out.add(goDoubleLexicals(item, refuseIllFormedLanguage));
            return out;
        }
        if (node instanceof Map<?, ?> m) {
            if ("@json".equals(m.get("@type")) && m.containsKey("@value")) {
                // Titanium would re-serialise the numbers of a JSON literal (7 decimals at most, so a signed
                // value could be edited and still verify); write the literal text json-gold writes instead.
                Map<String, Object> lit = new java.util.LinkedHashMap<>();
                lit.put("@value", goJsonLiteral(m.get("@value")));
                lit.put("@type", "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON");
                return lit;
            }
            Map<String, Object> out = new java.util.LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) out.put((String) e.getKey(), goDoubleLexicals(e.getValue(), refuseIllFormedLanguage));
            if (out.get("@language") instanceof String tag) {
                // json-gold writes every tag, lowercased (also a context's default language). Titanium drops the
                // statement of a tag it finds ill-formed, which would leave the claim unsigned on proof paths.
                String lower = tag.toLowerCase(java.util.Locale.ROOT);
                if (refuseIllFormedLanguage && !com.apicatalog.jsonld.lang.LanguageTag.isWellFormed(lower)) {
                    throw new IllegalArgumentException("json-ld: language tag \"" + tag
                            + "\" is not well formed and would be dropped, leaving the value unsigned");
                }
                out.put("@language", lower);
            }
            if (out.get("@value") instanceof Double d && Double.isInfinite(d)) {
                // -0.0: json-gold writes "-0.0E0" under an xsd:double term and an integer 0 otherwise
                boolean dbl = XSD_DOUBLE.equals(out.get("@type"));
                out.put("@value", dbl ? "-0.0E0" : "0");
                out.putIfAbsent("@type", "http://www.w3.org/2001/XMLSchema#integer");
            } else if (out.get("@value") instanceof Double d) {
                out.put("@value", goDoubleLexical(d));
                out.putIfAbsent("@type", XSD_DOUBLE);
            }
            return out;
        }
        return node;
    }

    static boolean hasIllFormedLanguage(Object node) {
        if (node instanceof List<?> list) {
            return list.stream().anyMatch(JsonLdSdProcessor::hasIllFormedLanguage);
        }
        if (node instanceof Map<?, ?> m) {
            if (m.get("@language") instanceof String tag
                    && !com.apicatalog.jsonld.lang.LanguageTag.isWellFormed(tag)) {
                return true;
            }
            return m.values().stream().anyMatch(JsonLdSdProcessor::hasIllFormedLanguage);
        }
        return false;
    }

    /** Replaces ill-formed @language tags with unique well-formed private-use placeholders so Titanium emits the quad. */
    @SuppressWarnings("unchecked")
    static Object maskIllFormedLanguages(Object node, Map<String, String> placeholders) {
        if (node instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) out.add(maskIllFormedLanguages(item, placeholders));
            return out;
        }
        if (node instanceof Map<?, ?> m) {
            Map<String, Object> out = new java.util.LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                out.put((String) e.getKey(), maskIllFormedLanguages(e.getValue(), placeholders));
            }
            if (out.get("@language") instanceof String tag
                    && !com.apicatalog.jsonld.lang.LanguageTag.isWellFormed(tag)) {
                String ph = "x-pila" + placeholders.size();
                placeholders.put(ph, tag);
                out.put("@language", ph);
            }
            return out;
        }
        return node;
    }

    static boolean hasJsonLiteral(JsonValue node) {
        if (node instanceof JsonObject o) {
            if (o.containsKey("@value") && o.get("@type") instanceof jakarta.json.JsonString t
                    && "@json".equals(t.getString())) {
                return true;
            }
            return o.values().stream().anyMatch(JsonLdSdProcessor::hasJsonLiteral);
        }
        return node instanceof JsonArray a && a.stream().anyMatch(JsonLdSdProcessor::hasJsonLiteral);
    }

    /** Whether an expanded document has a value with a language tag (see {@link #goDoubleLexicals}). */
    static boolean hasLanguage(JsonValue node) {
        if (node instanceof JsonObject o) {
            return o.containsKey("@language") || o.values().stream().anyMatch(JsonLdSdProcessor::hasLanguage);
        }
        return node instanceof JsonArray a && a.stream().anyMatch(JsonLdSdProcessor::hasLanguage);
    }

    private static final ObjectMapper JSON_LITERAL_MAPPER = new ObjectMapper();

    /**
     * The lexical form json-gold v0.7.0 gives an {@code @json} value (node.go:268-320), quirks included:
     * a boolean is {@code true}/{@code false}; a number is an integer text when {@code float64(int64(v)) == v},
     * else the {@code %1.15E} double text; an object is {@code json.Marshal} then RFC 8785 (numbers as float64);
     * a string is handed to the canonicalizer as raw text, and an array or null is not handled at all, so
     * their "literal" is the canonicalizer's error message.
     */
    static String goJsonLiteral(Object v) {
        try {
            if (v instanceof Boolean b) return b.toString();
            if (v instanceof Number n) {
                double d = n.doubleValue();
                if (Double.isInfinite(d)) return "0"; // -0.0, see NEGATIVE_ZERO
                return d == Math.rint(d) && d >= -0x1p63 && d < 0x1p63 ? Long.toString((long) d) : goDoubleLexical(d);
            }
            if (v instanceof Map<?, ?> m) {
                return new String(com.pila.credential.didv2.Rfc8785.transform(
                        JSON_LITERAL_MAPPER.writeValueAsBytes(asFloat64s(m))), java.nio.charset.StandardCharsets.UTF_8);
            }
            if (v instanceof String str) {
                String t = str.stripLeading();
                if (t.isEmpty()) return "JSON Canonicalization error Unexpected EOF reached";
                if (t.charAt(0) != '{' && t.charAt(0) != '[') {
                    return "JSON Canonicalization error Expected '{' but got '" + t.charAt(0) + "'";
                }
                return new String(com.pila.credential.didv2.Rfc8785.transform(str.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                        java.nio.charset.StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            return "JSON Canonicalization error " + e.getMessage();
        }
        return "JSON Canonicalization error Unexpected EOF reached"; // array, null
    }

    /** Go decodes every JSON number into float64 before json.Marshal. */
    private static Object asFloat64s(Object node) {
        if (node instanceof Map<?, ?> m) {
            Map<String, Object> out = new java.util.LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) out.put((String) e.getKey(), asFloat64s(e.getValue()));
            return out;
        }
        if (node instanceof List<?> l) {
            List<Object> out = new ArrayList<>(l.size());
            for (Object x : l) out.add(asFloat64s(x));
            return out;
        }
        if (node instanceof Number n) {
            double d = n.doubleValue();
            return Double.isInfinite(d) ? -0.0 : d; // an infinite one is NEGATIVE_ZERO
        }
        return node;
    }

    /** json-gold's {@code %1.15E}: 16 significant digits, exact rounding, mantissa trimmed to >= 1 decimal. */
    static String goDoubleLexical(double d) {
        java.math.BigDecimal bd = new java.math.BigDecimal(d)
                .round(new java.math.MathContext(16, java.math.RoundingMode.HALF_EVEN));
        String digits = bd.unscaledValue().abs().toString();
        int exp = digits.length() - bd.scale() - 1;
        String m = digits.replaceAll("0+$", "");
        if (m.isEmpty()) m = "0";
        return (d < 0 ? "-" : "") + m.charAt(0) + "." + (m.length() > 1 ? m.substring(1) : "0") + "E" + exp;
    }

    private static void checkExpandedTypes(List<Object> expanded) throws Exception {
        List<String> dropped = relativeKeywordValues(expanded, "@type");
        if (!dropped.isEmpty()) {
            throw new Exception("json-ld: type \"" + dropped.get(0)
                    + "\" is not defined by @context and would be dropped, leaving it unsigned");
        }
    }

    private static void rejectRelativeIds(List<Object> expanded) throws Exception {
        List<String> dropped = relativeKeywordValues(expanded, "@id");
        if (!dropped.isEmpty()) {
            throw new Exception("json-ld: id \"" + dropped.get(0)
                    + "\" is not an absolute IRI and would be dropped, leaving the node unsigned");
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> relativeKeywordValues(Object value, String keyword) {
        List<String> out = new ArrayList<>();
        collectRelativeKeywordValues(value, keyword, out);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void collectRelativeKeywordValues(Object value, String keyword, List<String> out) {
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String key = String.valueOf(e.getKey());
                if (!keyword.equals(key)) {
                    collectRelativeKeywordValues(e.getValue(), keyword, out);
                    continue;
                }
                for (Object kv : arrayify(e.getValue())) {
                    if (kv instanceof String s && isRelativeIri(s)) {
                        out.add(s);
                    }
                }
            }
        } else if (value instanceof List<?> list) {
            for (Object item : list) {
                collectRelativeKeywordValues(item, keyword, out);
            }
        }
    }

    private static List<Object> arrayify(Object value) {
        if (value instanceof List<?> list) {
            return new ArrayList<>(list);
        }
        List<Object> single = new ArrayList<>(1);
        single.add(value);
        return single;
    }

    private static final java.util.Set<String> KEYWORDS = java.util.Set.of("@base", "@container", "@context",
            "@default", "@direction", "@embed", "@explicit", "@json", "@id", "@included", "@index", "@first",
            "@graph", "@import", "@language", "@list", "@nest", "@none", "@omitDefault", "@prefix", "@preserve",
            "@propagate", "@protected", "@requireAll", "@reverse", "@set", "@type", "@value", "@version", "@vocab");
    private static final java.util.regex.Pattern SCHEME = java.util.regex.Pattern.compile("^[A-Za-z][A-Za-z0-9+.\\-]*:");

    /**
     * json-gold's {@code IsRelativeIri}: neither a keyword nor absolute, where absolute means a blank
     * node label or something Go's {@code url.Parse} accepts with a scheme (so {@code ""} is relative
     * and a colon alone does not make an IRI absolute).
     */
    static boolean isRelativeIri(String s) {
        if (s == null || KEYWORDS.contains(s)) {
            return false;
        }
        if (s.startsWith("_:")) {
            return false;
        }
        return !(SCHEME.matcher(s).find() && parsesAsUrl(s));
    }

    /** The cases where url.Parse errors: control characters, malformed percent escapes, bad host characters. */
    private static boolean parsesAsUrl(String s) {
        int slashes = s.indexOf("//");
        if (slashes >= 0 && SCHEME.matcher(s.substring(0, slashes)).matches()) {
            int end = s.length();
            for (int k = slashes + 2; k < s.length(); k++) {
                if ("/?#".indexOf(s.charAt(k)) >= 0) {
                    end = k;
                    break;
                }
            }
            String authority = s.substring(slashes + 2, end);
            for (int k = 0; k < authority.length(); k++) {
                if (" <>\"\\^`{|}".indexOf(authority.charAt(k)) >= 0) {
                    return false;
                }
            }
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                return false;
            }
            if (c == '%' && (i + 2 >= s.length() || Character.digit(s.charAt(i + 1), 16) < 0
                    || Character.digit(s.charAt(i + 2), 16) < 0)) {
                return false;
            }
        }
        return true;
    }
}
