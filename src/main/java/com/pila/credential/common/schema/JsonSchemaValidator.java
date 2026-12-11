package com.pila.credential.common.schema;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import com.google.re2j.Pattern;

/**
 * JSON Schema validator (no JSON-schema library is available offline, and Go uses
 * gojsonschema). Supports type, enum, const, properties, required, additionalProperties, patternProperties,
 * items, additionalItems, min/maxItems, uniqueItems, contains, min/maxLength, pattern, minimum/maximum (+exclusive),
 * multipleOf, min/maxProperties, propertyNames, dependencies, allOf/anyOf/oneOf/not, if/then/else and local {@code $ref}
 * ({@code #}, {@code #/definitions/...}). Not supported and refused rather than ignored: remote {@code $ref}.
 * {@code format} follows gojsonschema's 17 checkers ({@link FormatChecks}), on strings and numbers. Regexes
 * use RE2/J, the same linear-time RE2 syntax Go uses; its Unicode tables are older than Go's, so a {@code \p{..}}
 * class can differ on recent characters. Reads {@code $schema} like gojsonschema (draft-04, draft-06, draft-07,
 * else hybrid). Every keyword value is type-checked at load like gojsonschema's {@code parseSchema}, and every {@code $ref}
 * reachable from the selected schema is compiled at load. Known differences from gojsonschema: {@code $id} anchors are
 * not resolved (nor is its URL syntax checked) and remote {@code $ref}s are refused.
 */
public final class JsonSchemaValidator {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int DRAFT_4 = 4;
    private static final int DRAFT_6 = 6;
    private static final int DRAFT_7 = 7;
    private static final int HYBRID = Integer.MAX_VALUE;

    private final JsonNode root;
    private int draft;
    /** The draft the document declares for the schemas a {@code $ref} reaches (null: inherit the referring schema's). */
    private final Integer refDraft;
    private final Set<String> refPool = new HashSet<>();
    private final List<String> errors = new ArrayList<>();

    private JsonSchemaValidator(JsonNode root, int draft) {
        this.root = root;
        this.draft = draft;
        this.refDraft = draftOf(root);
    }

    /** Returns the list of violations (empty when the instance is valid). */
    public static List<String> validate(byte[] schemaJson, Object instance) throws Exception {
        return validate(schemaJson, "", instance);
    }

    /**
     * Validates against the schema at {@code fragment} of the document (the part of a {@code credentialSchema.id}
     * after {@code #}); {@code $ref}s still resolve against the whole document. Like gojsonschema, a fragment that
     * is not a JSON pointer (no leading "/") selects the whole document, and a pointer that finds nothing is an error.
     */
    public static List<String> validate(byte[] schemaJson, String fragment, Object instance) throws Exception {
        JsonNode schema = parseSchemaTree(schemaJson);
        JsonNode inst = toTree(instance);
        JsonNode start = schema;
        if (fragment.startsWith("/")) {
            start = schema.at(pointer(fragment));
            if (start.isMissingNode()) {
                throw new Exception("schema: fragment " + fragment + " does not resolve");
            }
        }
        // gojsonschema compiles the selected fragment as its own root: only its own $schema picks the draft
        JsonSchemaValidator v = new JsonSchemaValidator(schema, detectDraft(start));
        v.compile(start, v.draft); // the selected sub-document and every $ref reachable from it, instance or not
        v.check(start, inst, "(root)", 0);
        return v.errors;
    }

    private static JsonNode parseSchemaTree(byte[] schemaJson) throws Exception {
        try (var p = com.pila.credential.common.util.GoJson.createParser(schemaJson)) {
            if (p.nextToken() == null) {
                throw new Exception("invalid schema JSON");
            }
            JsonNode schema = readSchemaNode(p);
            if (p.nextToken() != null) {
                throw new Exception("invalid schema JSON");
            }
            return schema;
        }
    }

    private static JsonNode readSchemaNode(com.fasterxml.jackson.core.JsonParser p) throws java.io.IOException {
        return switch (p.currentToken()) {
            case START_OBJECT -> {
                var obj = MAPPER.getNodeFactory().objectNode();
                while (p.nextToken() == com.fasterxml.jackson.core.JsonToken.FIELD_NAME) {
                    String k = p.currentName();
                    p.nextToken();
                    obj.set(k, readSchemaNode(p));
                }
                yield obj;
            }
            case START_ARRAY -> {
                var arr = MAPPER.getNodeFactory().arrayNode();
                while (p.nextToken() != com.fasterxml.jackson.core.JsonToken.END_ARRAY) {
                    arr.add(readSchemaNode(p));
                }
                yield arr;
            }
            case VALUE_NUMBER_INT -> "-0".equals(p.getText())
                    ? MAPPER.getNodeFactory().numberNode(-0.0d) : MAPPER.readTree(p);
            case VALUE_NUMBER_FLOAT -> p.getText().startsWith("-") && p.getDoubleValue() == 0.0
                    ? MAPPER.getNodeFactory().numberNode(-0.0d) : MAPPER.readTree(p);
            default -> MAPPER.readTree(p);
        };
    }

    private static JsonNode toTree(Object instance) {
        if (instance instanceof Double d && d == 0.0 && Double.doubleToRawLongBits(d) < 0) {
            return MAPPER.getNodeFactory().numberNode(d);
        }
        if (instance instanceof java.util.Map<?, ?> m) {
            var obj = MAPPER.getNodeFactory().objectNode();
            for (var e : m.entrySet()) {
                obj.set(String.valueOf(e.getKey()), toTree(e.getValue()));
            }
            return obj;
        }
        if (instance instanceof java.util.List<?> l) {
            var arr = MAPPER.getNodeFactory().arrayNode();
            for (Object item : l) {
                arr.add(toTree(item));
            }
            return arr;
        }
        return MAPPER.valueToTree(instance);
    }

    /** gojsonschema's parseSchemaURL: a non-string {@code $schema} is an error, an unknown or missing one is hybrid. */
    private static int detectDraft(JsonNode node) throws Exception {
        if (node.isObject() && node.has("$schema") && !node.get("$schema").isTextual()) {
            throw new Exception("schema: $schema must be a string");
        }
        Integer d = draftOf(node);
        return d == null ? HYBRID : d;
    }

    /** drafts.GetDraftVersion: draft-04/06/07 (with or without trailing '#'), else null. */
    private static Integer draftOf(JsonNode node) {
        if (!node.isObject() || !node.has("$schema") || !node.get("$schema").isTextual()) {
            return null;
        }
        String url = node.get("$schema").asText();
        if (url.endsWith("#")) {
            url = url.substring(0, url.length() - 1);
        }
        return switch (url) {
            case "http://json-schema.org/draft-04/schema" -> DRAFT_4;
            case "http://json-schema.org/draft-06/schema" -> DRAFT_6;
            case "http://json-schema.org/draft-07/schema" -> DRAFT_7;
            default -> null;
        };
    }

    /** A URI fragment as a JSON pointer: percent-escapes decoded (UTF-8), then Jackson reads ~0 and ~1. */
    private static String pointer(String fragment) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] in = fragment.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        for (int i = 0; i < in.length; i++) {
            if (in[i] == '%' && i + 2 < in.length && Character.digit(in[i + 1], 16) >= 0 && Character.digit(in[i + 2], 16) >= 0) {
                out.write(Character.digit(in[i + 1], 16) << 4 | Character.digit(in[i + 2], 16));
                i += 2;
            } else {
                out.write(in[i]);
            }
        }
        return out.toString(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * gojsonschema's equality for enum, const and uniqueItems: both sides go through JSON marshalling and
     * unmarshalling without json.Number ({@code marshalWithoutNumber}), so numbers compare by their Go
     * {@code json.Marshal(float64)} text ({@code 1} and {@code 1.0} both become {@code "1"}, while {@code -0.0}
     * stays {@code "-0"} and is distinct from {@code "0"}) and object member order is irrelevant.
     */
    private static boolean same(JsonNode a, JsonNode b) {
        if (a.isNumber() && b.isNumber()) {
            double da = a.doubleValue();
            double db = b.doubleValue();
            return Double.doubleToRawLongBits(da) == Double.doubleToRawLongBits(db);
        }
        if (a.isArray() && b.isArray()) {
            if (a.size() != b.size()) return false;
            for (int i = 0; i < a.size(); i++) {
                if (!same(a.get(i), b.get(i))) return false;
            }
            return true;
        }
        if (a.isObject() && b.isObject()) {
            if (a.size() != b.size()) return false;
            for (var it = a.fields(); it.hasNext(); ) {
                var e = it.next();
                if (!b.has(e.getKey()) || !same(e.getValue(), b.get(e.getKey()))) return false;
            }
            return true;
        }
        return a.equals(b);
    }

    /**
     * gojsonschema's {@code parseSchema}: checks the type of every keyword value it reads (and the draft rules for
     * boolean schemas and {@code exclusiveMinimum}/{@code exclusiveMaximum}), recursing into every subschema and into
     * the target of every {@code $ref} at load time. A schema with a {@code $ref} ignores its other keywords, except
     * on the second reference to the same target (gojsonschema's reference pool), where they are parsed too.
     */
    private void compile(JsonNode node, int draft) throws Exception {
        if (node.isBoolean()) {
            if (draft < DRAFT_6) {
                throw new Exception("invalid schema: boolean schema is not supported in draft-04");
            }
            return;
        }
        if (!node.isObject()) {
            throw new Exception("invalid schema: a schema must be an object");
        }
        String idKey = draft == DRAFT_4 || (draft == HYBRID && node.has("id")) ? "id" : "$id";
        mustBe(node, idKey, JsonNode::isTextual, "a string");
        if (node.has("definitions")) {
            mustBe(node, "definitions", JsonNode::isObject, "an object");
            for (JsonNode sub : node.get("definitions")) compile(sub, draft);
        }
        mustBe(node, "title", JsonNode::isTextual, "a string");
        mustBe(node, "description", JsonNode::isTextual, "a string");
        if (node.has("$ref")) {
            mustBe(node, "$ref", JsonNode::isTextual, "a string");
            if (refPool.add(node.get("$ref").asText())) {
                compile(resolveRef(node.get("$ref").asText()), refDraft != null ? refDraft : draft);
                return;
            }
        }
        if (node.has("type")) {
            JsonNode t = node.get("type");
            Set<String> seen = new HashSet<>();
            for (JsonNode n : t.isArray() ? t : List.of(t)) {
                if (!n.isTextual() || !TYPES.contains(n.asText())) {
                    throw new Exception("invalid schema: type must be one of " + TYPES + " or an array of them");
                }
                if (!seen.add(n.asText())) throw new Exception("invalid schema: duplicated type " + n.asText());
            }
        }
        if (node.has("properties")) {
            mustBe(node, "properties", JsonNode::isObject, "an object");
            for (JsonNode sub : node.get("properties")) compile(sub, draft);
        }
        for (String kw : new String[] {"additionalProperties", "additionalItems"}) {
            if (node.has(kw) && !node.get(kw).isBoolean()) { // a boolean at every draft, even where booleans are no schema
                if (!node.get(kw).isObject()) throw new Exception("invalid schema: " + kw + " must be a boolean or a schema");
                compile(node.get(kw), draft);
            }
        }
        if (node.has("patternProperties")) {
            mustBe(node, "patternProperties", JsonNode::isObject, "an object");
            for (Iterator<java.util.Map.Entry<String, JsonNode>> it = node.get("patternProperties").fields(); it.hasNext(); ) {
                var e = it.next();
                compile(e.getKey());
                compile(e.getValue(), draft);
            }
        }
        if (draft >= DRAFT_6 && node.has("propertyNames")) compile(node.get("propertyNames"), draft);
        if (node.has("dependencies")) {
            mustBe(node, "dependencies", JsonNode::isObject, "an object");
            for (JsonNode dep : node.get("dependencies")) {
                if (!dep.isArray()) {
                    compile(dep, draft);
                } else {
                    for (JsonNode d : dep) {
                        if (!d.isTextual()) throw new Exception("invalid schema: a dependency must be a schema or an array of strings");
                    }
                }
            }
        }
        if (node.has("items")) {
            JsonNode items = node.get("items");
            for (JsonNode sub : items.isArray() ? items : List.of(items)) compile(sub, draft);
        }
        if (node.has("multipleOf")) {
            mustBe(node, "multipleOf", JsonNode::isNumber, "a number");
            if (!positive(node.get("multipleOf"))) throw new Exception("invalid schema: multipleOf must be greater than 0");
        }
        mustBe(node, "minimum", JsonNode::isNumber, "a number");
        checkExclusiveKeyword(node, "exclusiveMinimum", "minimum", draft);
        mustBe(node, "maximum", JsonNode::isNumber, "a number");
        checkExclusiveKeyword(node, "exclusiveMaximum", "maximum", draft);
        if (count(node, "minLength", -1) > count(node, "maxLength", Long.MAX_VALUE)) {
            throw new Exception("invalid schema: minLength cannot be greater than maxLength");
        }
        if (node.has("pattern")) {
            mustBe(node, "pattern", JsonNode::isTextual, "a string");
            compile(node.get("pattern").asText());
        }
        mustBe(node, "format", JsonNode::isTextual, "a string");
        if (count(node, "minProperties", -1) > count(node, "maxProperties", Long.MAX_VALUE)) {
            throw new Exception("invalid schema: minProperties cannot be greater than maxProperties");
        }
        if (node.has("required")) {
            mustBe(node, "required", JsonNode::isArray, "an array");
            Set<String> seen = new HashSet<>();
            for (JsonNode r : node.get("required")) {
                if (!r.isTextual()) throw new Exception("invalid schema: required items must be strings");
                if (!seen.add(r.asText())) throw new Exception("invalid schema: required items must be unique");
            }
        }
        count(node, "minItems", -1);
        count(node, "maxItems", -1);
        mustBe(node, "uniqueItems", JsonNode::isBoolean, "a boolean");
        if (draft >= DRAFT_6 && node.has("contains")) compile(node.get("contains"), draft);
        if (node.has("enum")) {
            mustBe(node, "enum", JsonNode::isArray, "an array");
            JsonNode en = node.get("enum");
            for (int i = 0; i < en.size(); i++) {
                for (int j = 0; j < i; j++) {
                    if (same(en.get(i), en.get(j))) throw new Exception("invalid schema: enum items must be unique");
                }
            }
        }
        for (String kw : new String[] {"oneOf", "anyOf", "allOf"}) {
            if (node.has(kw)) {
                mustBe(node, kw, JsonNode::isArray, "an array");
                for (JsonNode sub : node.get(kw)) compile(sub, draft);
            }
        }
        if (node.has("not")) compile(node.get("not"), draft);
        if (draft >= DRAFT_7) {
            for (String kw : new String[] {"if", "then", "else"}) {
                if (node.has(kw)) compile(node.get(kw), draft);
            }
        }
    }

    private static final Set<String> TYPES = new java.util.TreeSet<>(
            List.of("array", "boolean", "integer", "number", "null", "object", "string"));

    private static void mustBe(JsonNode node, String kw, java.util.function.Predicate<JsonNode> ok, String what) throws Exception {
        if (node.has(kw) && !ok.test(node.get(kw))) {
            throw new Exception("invalid schema: " + kw + " must be " + what);
        }
    }

    /**
     * gojsonschema's mustBeInteger plus the {@code >= 0} rule: an integer literal that fits int64 ({@code 1.0},
     * {@code 1e2} and {@code 2^63} are refused; a {@code -0} literal is read as -0.0 by this validator and is accepted).
     * Returns the value, or {@code absent} when the keyword is not there.
     */
    private static long count(JsonNode node, String kw, long absent) throws Exception {
        if (!node.has(kw)) return absent;
        JsonNode v = node.get(kw);
        boolean negZero = v.isDouble() && v.doubleValue() == 0.0;
        if (!negZero && !(v.isIntegralNumber() && v.canConvertToLong())) {
            throw new Exception("invalid schema: " + kw + " must be an integer");
        }
        if (v.asLong() < 0) throw new Exception("invalid schema: " + kw + " must be greater than or equal to 0");
        return v.asLong();
    }

    private static boolean positive(JsonNode n) {
        double d = n.doubleValue();
        return Double.isInfinite(d) ? d > 0 : n.decimalValue().signum() > 0;
    }

    /** The node a local {@code $ref} points at; a fragment that is not a JSON pointer selects the whole document. */
    private JsonNode resolveRef(String ref) throws Exception {
        if (!ref.startsWith("#")) {
            throw new Exception("unsupported remote $ref " + ref);
        }
        JsonNode target = ref.startsWith("#/") ? root.at(pointer(ref.substring(1))) : root;
        if (target.isMissingNode()) {
            throw new Exception("unresolvable $ref " + ref);
        }
        return target;
    }

    private static void checkExclusiveKeyword(JsonNode schema, String excl, String bound, int draft) throws Exception {
        if (!schema.has(excl)) return;
        JsonNode ev = schema.get(excl);
        if (draft == DRAFT_4) {
            if (!ev.isBoolean()) throw new Exception("schema: " + excl + " must be a boolean");
            if (!schema.has(bound)) throw new Exception("schema: " + excl + " cannot be used without " + bound);
        } else if (draft == HYBRID) {
            if (ev.isBoolean()) {
                if (!schema.has(bound)) throw new Exception("schema: " + excl + " cannot be used without " + bound);
            } else if (!ev.isNumber()) {
                throw new Exception("schema: " + excl + " must be a boolean or number");
            }
        } else {
            if (!ev.isNumber()) throw new Exception("schema: " + excl + " must be a number");
        }
    }

    private static void compile(String regex) throws Exception {
        if (!isValidRegex(regex)) {
            throw new Exception("schema: pattern must be a valid regex: " + regex);
        }
    }

    /**
     * Go's {@code regexp.Compile}: RE2 syntax, and a repeat count above 1000 (nested counts multiplied) is
     * refused. One check for {@code pattern}, {@code patternProperties} and {@code format: regex}.
     */
    static boolean isValidRegex(String regex) {
        try {
            Pattern.compile(regex);
        } catch (com.google.re2j.PatternSyntaxException e) {
            return false;
        }
        return repeatProduct(regex, new int[] {0}, false) <= 1000;
    }

    /**
     * The largest product of nested {@code {n}} / {@code {n,m}} counts in {@code re} (RE2's repeat limit). A group
     * contributes its own count times the largest product inside it.
     */
    private static long repeatProduct(String re, int[] pos, boolean inGroup) {
        long best = 1;
        long lastAtom = 1; // largest product inside the atom just read (1 for a plain char)
        while (pos[0] < re.length()) {
            char c = re.charAt(pos[0]);
            if (c == '\\') {
                int i = pos[0] + 1;
                if (i < re.length() && re.charAt(i) == 'Q') { // a literal run, up to the closing E escape
                    int end = re.indexOf("\\E", i);
                    pos[0] = end < 0 ? re.length() : end + 2;
                } else if (i + 1 < re.length() && "xpP".indexOf(re.charAt(i)) >= 0 && re.charAt(i + 1) == '{') {
                    int end = re.indexOf('}', i); // x{41}, p{Greek}: braces that are not a repeat count
                    pos[0] = end < 0 ? re.length() : end + 1;
                } else {
                    pos[0] += 2;
                }
                lastAtom = 1;
            } else if (c == '[') {
                int i = pos[0] + 1;
                if (i < re.length() && re.charAt(i) == '^') i++;
                if (i < re.length() && re.charAt(i) == ']') i++;
                while (i < re.length() && re.charAt(i) != ']') i += re.charAt(i) == '\\' ? 2 : 1;
                pos[0] = i + 1;
                lastAtom = 1;
            } else if (c == '(') {
                pos[0]++;
                lastAtom = repeatProduct(re, pos, true);
                best = Math.max(best, lastAtom);
            } else if (c == ')') {
                if (inGroup) {
                    pos[0]++;
                    return best;
                }
                pos[0]++;
            } else if (c == '{') {
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\{(\\d+)(?:,(\\d*))?}").matcher(re).region(pos[0], re.length());
                if (m.lookingAt()) {
                    long n = Long.parseLong(m.group(1));
                    long max = m.group(2) == null || m.group(2).isEmpty() ? n : Long.parseLong(m.group(2));
                    long count = Math.max(n, max);
                    best = Math.max(best, Math.min(count * lastAtom, 1_000_000L));
                    lastAtom = Math.min(count * lastAtom, 1_000_000L);
                    pos[0] = m.end();
                } else {
                    pos[0]++;
                    lastAtom = 1;
                }
            } else {
                pos[0]++;
                lastAtom = 1;
            }
        }
        return best;
    }

    /**
     * Unanchored match with RE2 syntax and linear-time matching, like Go's regexp: neither a hostile pattern
     * nor a long value can stall the validation or overflow the stack.
     */
    private static boolean find(String regex, String s) {
        return Pattern.compile(regex).matcher(s).find(); // compiled (and so checked) at schema load
    }

    private boolean check(JsonNode schema, JsonNode inst, String path, int depth) throws Exception {
        int before = errors.size();
        if (depth > 64) { // schema levels that read the same instance node; instance depth is not capped, like gojsonschema
            throw new Exception("schema nesting too deep");
        }
        if (schema.isBoolean()) { // draft-04 booleans were refused at load
            if (!schema.booleanValue()) {
                errors.add(path + ": schema is false");
            }
            return errors.size() == before;
        }
        if (!schema.isObject()) {
            throw new Exception("invalid schema at " + path);
        }
        if (schema.has("$ref")) {
            int saved = draft;
            if (refDraft != null) draft = refDraft;
            try {
                return check(resolveRef(schema.get("$ref").asText()), inst, path, depth + 1);
            } finally {
                draft = saved;
            }
        }
        if (schema.has("type") && !typeMatches(schema.get("type"), inst)) {
            errors.add(path + ": invalid type, expected " + schema.get("type"));
            return false;
        }
        if (schema.has("enum")) {
            boolean ok = false;
            for (JsonNode e : schema.get("enum")) {
                ok |= same(e, inst);
            }
            if (!ok) {
                errors.add(path + ": must be one of " + schema.get("enum"));
            }
        }
        if (draft >= DRAFT_6 && schema.has("const") && !same(schema.get("const"), inst)) {
            errors.add(path + ": must equal " + schema.get("const"));
        }
        if (inst.isObject()) {
            checkObject(schema, inst, path, depth);
        }
        if (inst.isArray()) {
            checkArray(schema, inst, path, depth);
        }
        if (inst.isTextual()) {
            String s = inst.asText();
            int len = s.codePointCount(0, s.length());
            if (schema.has("minLength") && len < schema.get("minLength").asLong()) {
                errors.add(path + ": string length must be >= " + schema.get("minLength"));
            }
            if (schema.has("maxLength") && len > schema.get("maxLength").asLong()) {
                errors.add(path + ": string length must be <= " + schema.get("maxLength"));
            }
            if (schema.has("pattern") && !find(schema.get("pattern").asText(), s)) {
                errors.add(path + ": does not match pattern " + schema.get("pattern").asText());
            }
            if (schema.has("format") && !FormatChecks.isFormat(schema.get("format").asText(), s)) {
                errors.add(path + ": does not match format " + schema.get("format").asText());
            }
        }
        if (inst.isNumber()) {
            if (schema.has("format") && !FormatChecks.isFormat(schema.get("format").asText(), null)) {
                errors.add(path + ": does not match format " + schema.get("format").asText());
            }
            BigDecimal n = inst.decimalValue();
            boolean exclMinBool = (draft == DRAFT_4 || draft == HYBRID)
                    && schema.has("exclusiveMinimum") && schema.get("exclusiveMinimum").isBoolean()
                    && schema.get("exclusiveMinimum").booleanValue();
            boolean exclMaxBool = (draft == DRAFT_4 || draft == HYBRID)
                    && schema.has("exclusiveMaximum") && schema.get("exclusiveMaximum").isBoolean()
                    && schema.get("exclusiveMaximum").booleanValue();
            if (exclMinBool) {
                cmp(schema, "minimum", n, path, c -> c <= 0, ">");
            } else {
                cmp(schema, "minimum", n, path, c -> c < 0, ">=");
                if (draft >= DRAFT_6) {
                    cmp(schema, "exclusiveMinimum", n, path, c -> c <= 0, ">");
                }
            }
            if (exclMaxBool) {
                cmp(schema, "maximum", n, path, c -> c >= 0, "<");
            } else {
                cmp(schema, "maximum", n, path, c -> c > 0, "<=");
                if (draft >= DRAFT_6) {
                    cmp(schema, "exclusiveMaximum", n, path, c -> c >= 0, "<");
                }
            }
            if (schema.has("multipleOf")) {
                BigDecimal m = schema.get("multipleOf").decimalValue();
                if (m.signum() > 0 && n.remainder(m).signum() != 0) {
                    errors.add(path + ": must be a multiple of " + m);
                }
            }
        }
        if (schema.has("allOf")) {
            for (JsonNode s : schema.get("allOf")) {
                check(s, inst, path, depth + 1);
            }
        }
        if (schema.has("anyOf")) {
            boolean any = false;
            for (JsonNode s : schema.get("anyOf")) {
                any |= sub(s, inst, path, depth);
            }
            if (!any) {
                errors.add(path + ": must match at least one schema in anyOf");
            }
        }
        if (schema.has("oneOf")) {
            int n = 0;
            for (JsonNode s : schema.get("oneOf")) {
                if (sub(s, inst, path, depth)) {
                    n++;
                }
            }
            if (n != 1) {
                errors.add(path + ": must match exactly one schema in oneOf, matched " + n);
            }
        }
        if (schema.has("not") && sub(schema.get("not"), inst, path, depth)) {
            errors.add(path + ": must not match the schema in not");
        }
        if (draft >= DRAFT_7 && schema.has("if")) {
            if (sub(schema.get("if"), inst, path, depth)) {
                if (schema.has("then")) {
                    check(schema.get("then"), inst, path, depth + 1);
                }
            } else if (schema.has("else")) {
                check(schema.get("else"), inst, path, depth + 1);
            }
        }
        return errors.size() == before;
    }

    private boolean sub(JsonNode s, JsonNode inst, String path, int depth) throws Exception {
        int mark = errors.size();
        boolean ok = check(s, inst, path, depth + 1);
        while (errors.size() > mark) {
            errors.remove(errors.size() - 1);
        }
        return ok;
    }

    private interface Cmp {
        boolean bad(int c);
    }

    private void cmp(JsonNode schema, String kw, BigDecimal n, String path, Cmp bad, String op) {
        if (schema.has(kw) && schema.get(kw).isNumber() && bad.bad(n.compareTo(schema.get(kw).decimalValue()))) {
            errors.add(path + ": must be " + op + " " + schema.get(kw));
        }
    }

    private void checkObject(JsonNode schema, JsonNode inst, String path, int depth) throws Exception {
        if (schema.has("required")) {
            for (JsonNode r : schema.get("required")) {
                if (!inst.has(r.asText())) {
                    errors.add(path + ": " + r.asText() + " is required");
                }
            }
        }
        if (schema.has("minProperties") && inst.size() < schema.get("minProperties").asLong()) {
            errors.add(path + ": must have at least " + schema.get("minProperties") + " properties");
        }
        if (schema.has("maxProperties") && inst.size() > schema.get("maxProperties").asLong()) {
            errors.add(path + ": must have at most " + schema.get("maxProperties") + " properties");
        }
        JsonNode props = schema.get("properties");
        JsonNode patterns = schema.get("patternProperties");
        Iterator<String> names = inst.fieldNames();
        while (names.hasNext()) {
            String name = names.next();
            boolean matched = false;
            if (props != null && props.has(name)) {
                matched = true;
                check(props.get(name), inst.get(name), path + "." + name, 0);
            }
            if (patterns != null) {
                Iterator<String> pn = patterns.fieldNames();
                while (pn.hasNext()) {
                    String p = pn.next();
                    if (find(p, name)) {
                        matched = true;
                        check(patterns.get(p), inst.get(name), path + "." + name, 0);
                    }
                }
            }
            if (!matched && schema.has("additionalProperties")) {
                JsonNode ap = schema.get("additionalProperties");
                if (ap.isBoolean() && !ap.booleanValue()) {
                    errors.add(path + ": additional property " + name + " is not allowed");
                } else if (ap.isObject()) {
                    check(ap, inst.get(name), path + "." + name, 0);
                }
            }
        }
        if (draft >= DRAFT_6 && schema.has("propertyNames")) {
            Iterator<String> all = inst.fieldNames();
            while (all.hasNext()) {
                check(schema.get("propertyNames"), MAPPER.getNodeFactory().textNode(all.next()), path, depth + 1);
            }
        }
        if (schema.has("dependencies")) {
            Iterator<String> dn = schema.get("dependencies").fieldNames();
            while (dn.hasNext()) {
                String k = dn.next();
                if (!inst.has(k)) {
                    continue;
                }
                JsonNode dep = schema.get("dependencies").get(k);
                if (dep.isArray()) {
                    for (JsonNode d : dep) {
                        if (!inst.has(d.asText())) {
                            errors.add(path + ": " + d.asText() + " is required when " + k + " is present");
                        }
                    }
                } else {
                    check(dep, inst, path, depth + 1);
                }
            }
        }
    }

    private void checkArray(JsonNode schema, JsonNode inst, String path, int depth) throws Exception {
        if (schema.has("minItems") && inst.size() < schema.get("minItems").asLong()) {
            errors.add(path + ": must have at least " + schema.get("minItems") + " items");
        }
        if (schema.has("maxItems") && inst.size() > schema.get("maxItems").asLong()) {
            errors.add(path + ": must have at most " + schema.get("maxItems") + " items");
        }
        if (schema.has("uniqueItems") && schema.get("uniqueItems").asBoolean()) {
            for (int i = 0; i < inst.size(); i++) {
                for (int j = i + 1; j < inst.size(); j++) {
                    if (same(inst.get(i), inst.get(j))) {
                        errors.add(path + ": items " + i + " and " + j + " are equal");
                    }
                }
            }
        }
        JsonNode items = schema.get("items");
        for (int i = 0; i < inst.size(); i++) {
            JsonNode s = null;
            if (items != null && items.isArray()) {
                if (i < items.size()) {
                    s = items.get(i);
                } else if (items.size() > 0 && schema.has("additionalItems")) { // gojsonschema: only after a non-empty items array
                    s = schema.get("additionalItems");
                    if (s.isBoolean()) { // a boolean at any draft: true allows, false refuses (once, like Go)
                        if (!s.booleanValue() && i == items.size()) errors.add(path + ": additional items are not allowed");
                        s = null;
                    }
                }
            } else if (items != null) {
                s = items;
            }
            if (s != null) {
                check(s, inst.get(i), path + "." + i, 0);
            }
        }
        if (draft >= DRAFT_6 && schema.has("contains")) {
            boolean any = false;
            for (JsonNode e : inst) {
                any |= sub(schema.get("contains"), e, path, -1);
            }
            if (!any) {
                errors.add(path + ": must contain at least one item matching the schema");
            }
        }
    }

    private static boolean typeMatches(JsonNode type, JsonNode inst) {
        if (type.isArray()) {
            for (JsonNode t : type) {
                if (typeMatches(t, inst)) {
                    return true;
                }
            }
            return false;
        }
        return switch (type.asText()) {
            case "object" -> inst.isObject();
            case "array" -> inst.isArray();
            case "string" -> inst.isTextual();
            case "boolean" -> inst.isBoolean();
            case "null" -> inst.isNull();
            case "number" -> inst.isNumber();
            case "integer" -> inst.isIntegralNumber()
                    || (inst.isNumber() && inst.decimalValue().stripTrailingZeros().scale() <= 0);
            default -> false;
        };
    }
}
