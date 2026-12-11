package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.digitalcredential.internal.JsonInt;
import com.pila.credential.digitalcredential.internal.Sri;
import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.JsonNumber;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/** One received document, structure checked; the claims are read in a second phase. */
final class DocumentReader {
    static final int MAX_BYTES = 256 << 10;
    private static final int MAX_CLAIMS = 1000;
    private static final int MAX_PATH = 64;
    private static final int MAX_DISPLAY = 100;
    private static final Set<String> IRREGULAR = Set.of("en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian",
            "i-hak", "i-klingon", "i-lux", "i-mingo", "i-navajo", "i-pwn", "i-tao", "i-tay", "i-tsu", "sgn-be-fr",
            "sgn-be-nl", "sgn-ch-de");

    String vct;
    String name = "";
    String description = "";
    String extendsType; // null: none
    String extendsIntegrity = "";
    boolean hasExtendsIntegrity;
    List<Document.Display> display; // null: absent
    private Map<String, Object> object;

    /** A claim entry with which of its properties were written. */
    record ClaimMeta(Document.Claim claim, boolean hasDisplay, boolean hasMandatory, boolean hasSd, boolean hasSvgId) {
    }

    static DocumentReader read(byte[] raw) throws TypeMetadataException {
        if (raw.length > MAX_BYTES) {
            throw invalid("the document is over " + MAX_BYTES + " bytes");
        }
        DocumentReader d = new DocumentReader();
        try {
            d.object = Jose.decodeJsonObject(raw);
        } catch (JoseException e) {
            throw invalid("the document is not a JSON object: " + e.getMessage());
        }
        Map<String, Object> o = d.object;
        if (!(o.get("vct") instanceof String vct)) {
            throw invalid("vct is absent or not a string");
        }
        d.vct = vct;
        d.name = string(o, "name", Kind.INVALID, "name");
        d.description = string(o, "description", Kind.INVALID, "description");
        if (o.containsKey("extends")) {
            if (!(o.get("extends") instanceof String s) || s.isEmpty()) {
                throw invalid("extends is not a non-empty string");
            }
            d.extendsType = s;
        }
        d.hasExtendsIntegrity = o.containsKey("extends#integrity");
        d.extendsIntegrity = string(o, "extends#integrity", Kind.INVALID, "extends#integrity");
        if (d.hasExtendsIntegrity && (!Sri.wellFormed(d.extendsIntegrity) || d.extendsIntegrity.isBlank())) {
            throw invalid("extends#integrity is not integrity metadata");
        }
        if (o.containsKey("display")) {
            d.display = displays(o.get("display"));
        }
        return d;
    }

    private static List<Document.Display> displays(Object v) throws TypeMetadataException {
        List<?> a = array(v, Kind.INVALID, "display");
        if (a.size() > MAX_DISPLAY) {
            throw invalid("display has over " + MAX_DISPLAY + " elements");
        }
        List<Document.Display> out = new ArrayList<>();
        for (Object e : a) {
            Map<?, ?> m = obj(e, Kind.INVALID, "display element");
            if (!(m.get("locale") instanceof String locale) || !wellFormedLangTag(locale)) {
                throw invalid("display locale is absent or not a well-formed language tag");
            }
            if (!(m.get("name") instanceof String name)) {
                throw invalid("display name is absent or not a string");
            }
            String description = string(m, "description", Kind.INVALID, "display description");
            Document.Rendering rendering = m.containsKey("rendering") ? rendering(m.get("rendering")) : null;
            out.add(new Document.Display(locale, name, description, rendering));
        }
        return List.copyOf(out);
    }

    private static Document.Rendering rendering(Object v) throws TypeMetadataException {
        Map<?, ?> m = obj(v, Kind.INVALID, "rendering");
        Document.SimpleRendering simple = null;
        if (m.containsKey("simple")) {
            Map<?, ?> s = obj(m.get("simple"), Kind.INVALID, "rendering.simple");
            simple = new Document.SimpleRendering(image(s, "logo"), image(s, "background_image"),
                    color(s, "background_color"), color(s, "text_color"));
        }
        List<Document.SvgTemplate> templates = null;
        if (m.containsKey("svg_templates")) {
            List<?> a = array(m.get("svg_templates"), Kind.INVALID, "svg_templates");
            templates = new ArrayList<>();
            for (Object e : a) {
                templates.add(svgTemplate(e, a.size() > 1));
            }
        }
        return new Document.Rendering(simple, templates);
    }

    private static String color(Map<?, ?> m, String name) throws TypeMetadataException {
        String s = string(m, name, Kind.INVALID, name);
        if (m.containsKey(name) && !rgbColor(s)) {
            throw invalid(name + " is not an RGB color value");
        }
        return s;
    }

    private static Document.Image image(Map<?, ?> parent, String name) throws TypeMetadataException {
        if (!parent.containsKey(name)) {
            return null;
        }
        Map<?, ?> m = obj(parent.get(name), Kind.INVALID, name);
        String uri = resourceUri(m);
        String alt = name.equals("logo") ? string(m, "alt_text", Kind.INVALID, "alt_text") : "";
        return new Document.Image(uri, integrityOf(m), alt);
    }

    private static String integrityOf(Map<?, ?> m) throws TypeMetadataException {
        if (!m.containsKey("uri#integrity")) {
            return null;
        }
        if (!(m.get("uri#integrity") instanceof String s) || !Sri.wellFormed(s)) {
            throw invalid("uri#integrity is not integrity metadata");
        }
        return s;
    }

    private static Document.SvgTemplate svgTemplate(Object v, boolean several) throws TypeMetadataException {
        Map<?, ?> m = obj(v, Kind.INVALID, "svg template");
        String uri = resourceUri(m);
        String integrity = integrityOf(m);
        if (!m.containsKey("properties")) {
            if (several) {
                throw invalid("a template has no properties, which are required with more than one template");
            }
            return new Document.SvgTemplate(uri, integrity, null);
        }
        Map<?, ?> p = obj(m.get("properties"), Kind.INVALID, "svg template properties");
        String orientation = oneOf(p, "orientation", "portrait", "landscape");
        String scheme = oneOf(p, "color_scheme", "light", "dark");
        String contrast = oneOf(p, "contrast", "normal", "high");
        if (orientation.isEmpty() && scheme.isEmpty() && contrast.isEmpty()) {
            throw invalid("properties has none of orientation, color_scheme and contrast");
        }
        return new Document.SvgTemplate(uri, integrity, new Document.SvgProperties(orientation, scheme, contrast));
    }

    private static String oneOf(Map<?, ?> m, String name, String a, String b) throws TypeMetadataException {
        if (!m.containsKey(name)) {
            return "";
        }
        if (!(m.get(name) instanceof String s) || !s.equals(a) && !s.equals(b)) {
            throw invalid(name + " is neither " + a + " nor " + b);
        }
        return s;
    }

    private static String resourceUri(Map<?, ?> m) throws TypeMetadataException {
        if (!(m.get("uri") instanceof String s)) {
            throw invalid("uri is absent or not a string");
        }
        if (Uris.valid(s)) {
            if (Uris.parts(s).fetchable(false)) {
                return s;
            }
            if (s.regionMatches(true, 0, "data:", 0, 5) && !s.startsWith("/", 5)
                    && s.substring(5).split("[?#]", 2)[0].indexOf(',') >= 0) {
                return s;
            }
        }
        throw invalid("uri is neither an https URL with a host nor a data: URI");
    }

    // ---- phase two

    List<ClaimMeta> claims() throws TypeMetadataException {
        if (!object.containsKey("claims")) {
            return List.of();
        }
        List<?> a = array(object.get("claims"), Kind.CLAIMS, "claims");
        if (a.size() > MAX_CLAIMS) {
            throw claimsError("claims has over " + MAX_CLAIMS + " elements");
        }
        List<ClaimMeta> out = new ArrayList<>();
        for (Object e : a) {
            out.add(claim(e));
        }
        return out;
    }

    private static ClaimMeta claim(Object v) throws TypeMetadataException {
        Map<?, ?> m = obj(v, Kind.CLAIMS, "claim");
        if (!(m.get("path") instanceof List<?> raw) || raw.isEmpty()) {
            throw claimsError("path is absent or not a non-empty array");
        }
        if (raw.size() > MAX_PATH) {
            throw claimsError("path has over " + MAX_PATH + " elements");
        }
        List<Object> path = new ArrayList<>();
        for (Object el : raw) {
            if (el == null || el instanceof String) {
                path.add(el);
                continue;
            }
            long n = el instanceof JsonNumber ? JsonInt.nonNegative(el) : -1;
            if (n < 0) {
                throw claimsError("a path element is not a string, null or a non-negative integer");
            }
            if (n <= Integer.MAX_VALUE) {
                path.add((int) n);
            } else {
                path.add(n);
            }
        }
        List<Document.ClaimDisplay> display = null;
        if (m.containsKey("display")) {
            List<?> a = array(m.get("display"), Kind.CLAIMS, "claim display");
            if (a.size() > MAX_DISPLAY) {
                throw claimsError("claim display has over " + MAX_DISPLAY + " elements");
            }
            display = new ArrayList<>();
            for (Object e : a) {
                Map<?, ?> d = obj(e, Kind.CLAIMS, "claim display element");
                if (!(d.get("locale") instanceof String locale) || !wellFormedLangTag(locale)) {
                    throw claimsError("claim display locale is absent or not a well-formed language tag");
                }
                if (!(d.get("label") instanceof String label)) {
                    throw claimsError("claim display label is absent or not a string");
                }
                display.add(new Document.ClaimDisplay(locale, label,
                        string(d, "description", Kind.CLAIMS, "claim display description")));
            }
        }
        boolean mandatory = false;
        if (m.containsKey("mandatory")) {
            if (!(m.get("mandatory") instanceof Boolean b)) {
                throw claimsError("mandatory is not a boolean");
            }
            mandatory = b;
        }
        String sd = "";
        if (m.containsKey("sd")) {
            if (!(m.get("sd") instanceof String s) || !List.of("always", "allowed", "never").contains(s)) {
                throw claimsError("sd is not always, allowed or never");
            }
            sd = s;
        }
        String svgId = "";
        if (m.containsKey("svg_id")) {
            if (!(m.get("svg_id") instanceof String s) || !s.matches("[A-Za-z_][A-Za-z0-9_]*")) {
                throw claimsError("svg_id is not alphanumerics and underscores starting with no digit");
            }
            svgId = s;
        }
        return new ClaimMeta(new Document.Claim(path, display, mandatory, sd, svgId), m.containsKey("display"),
                m.containsKey("mandatory"), m.containsKey("sd"), m.containsKey("svg_id"));
    }

    static void checkSvgIds(List<ClaimMeta> claims) throws TypeMetadataException {
        Set<String> seen = new HashSet<>();
        for (ClaimMeta c : claims) {
            String id = c.claim().svgId();
            if (!id.isEmpty() && !seen.add(id)) {
                throw claimsError("svg_id " + Jose.quote(id) + " is used by another claim");
            }
        }
    }

    // ---- helpers

    private static String string(Map<?, ?> m, String name, Kind kind, String what) throws TypeMetadataException {
        if (!m.containsKey(name)) {
            return "";
        }
        if (!(m.get(name) instanceof String s)) {
            throw new TypeMetadataException(kind, what + " is not a string");
        }
        return s;
    }

    private static List<?> array(Object v, Kind kind, String what) throws TypeMetadataException {
        if (!(v instanceof List<?> l)) {
            throw new TypeMetadataException(kind, what + " is not an array");
        }
        return l;
    }

    private static Map<?, ?> obj(Object v, Kind kind, String what) throws TypeMetadataException {
        if (!(v instanceof Map<?, ?> m)) {
            throw new TypeMetadataException(kind, what + " is not an object");
        }
        return m;
    }

    private static TypeMetadataException invalid(String m) {
        return new TypeMetadataException(Kind.INVALID, m);
    }

    private static TypeMetadataException claimsError(String m) {
        return new TypeMetadataException(Kind.CLAIMS, m);
    }

    /** {@code #RGB}, {@code #RRGGBB} or {@code rgb(...)} (CSS Color Level 3 §4.2.1). */
    static boolean rgbColor(String s) {
        if (s.startsWith("#")) {
            return s.matches("#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})");
        }
        if (s.length() < 5 || !s.regionMatches(true, 0, "rgb(", 0, 4) || !s.endsWith(")")) {
            return false;
        }
        String[] values = s.substring(4, s.length() - 1).split(",", -1);
        if (values.length != 3) {
            return false;
        }
        boolean percent = trimCss(values[0]).endsWith("%");
        for (String v : values) {
            if (!trimCss(v).matches(percent ? "[+-]?([0-9]+|[0-9]*\\.[0-9]+)%" : "[+-]?[0-9]+")) {
                return false;
            }
        }
        return true;
    }

    private static String trimCss(String s) {
        return s.replaceAll("^[ \t\n\r\f]+|[ \t\n\r\f]+$", "");
    }

    /** RFC 5646 §2.1 well-formedness. */
    static boolean wellFormedLangTag(String s) {
        if (!s.matches("[-A-Za-z0-9]*")) {
            return false;
        }
        s = s.toLowerCase(Locale.ROOT);
        if (IRREGULAR.contains(s)) {
            return true;
        }
        for (String t : s.split("-", -1)) {
            if (t.isEmpty() || t.length() > 8) {
                return false;
            }
        }
        String privateUse = "x(-[a-z0-9]{1,8})+";
        String extlang = "[a-z]{2,3}(-[a-z]{3}){0,3}|[a-z]{4,8}";
        String langtag = "(" + extlang + ")(-[a-z]{4})?(-([a-z]{2}|[0-9]{3}))?(-([a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*"
                + "(-[a-wy-z0-9](-[a-z0-9]{2,8})+)*(-" + privateUse + ")?";
        return s.matches(langtag) || s.matches(privateUse);
    }
}
