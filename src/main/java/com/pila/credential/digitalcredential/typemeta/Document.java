package com.pila.credential.digitalcredential.typemeta;

import com.pila.credential.jose.Jose;
import com.pila.credential.jose.JoseException;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/**
 * The publisher's model of a Type Metadata document (SD-JWT VC draft 19 §5). Null or "" members are left out.
 * {@link #encode} gives the same bytes as Go's {@code Document.Encode}.
 */
public record Document(String vct, String name, String description, String extendsType, String extendsIntegrity,
        List<Display> display, List<Claim> claims) {

    public record Display(String locale, String name, String description, Rendering rendering) {
    }

    public record Rendering(SimpleRendering simple, List<SvgTemplate> svgTemplates) {
        public Rendering {
            svgTemplates = copy(svgTemplates);
        }
    }

    public record SimpleRendering(Image logo, Image backgroundImage, String backgroundColor, String textColor) {
    }

    public record Image(String uri, String uriIntegrity, String altText) {
    }

    public record SvgTemplate(String uri, String uriIntegrity, SvgProperties properties) {
    }

    public record SvgProperties(String orientation, String colorScheme, String contrast) {
    }

    /** @param path object keys (String), array indexes (Integer or Long) and null for every element */
    public record Claim(List<Object> path, List<ClaimDisplay> display, boolean mandatory, String sd, String svgId) {
        public Claim {
            path = copy(path);
            display = copy(display);
        }
    }

    public record ClaimDisplay(String locale, String label, String description) {
    }

    public Document {
        display = copy(display);
        claims = copy(claims);
    }

    private static <T> List<T> copy(List<T> l) {
        return l == null ? null : Collections.unmodifiableList(new ArrayList<>(l));
    }

    /** Validates and encodes; serve exactly these bytes. */
    public Encoded encode() throws TypeMetadataException {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("vct", vct == null ? "" : vct);
        put(m, "name", name);
        put(m, "description", description);
        put(m, "extends", extendsType);
        put(m, "extends#integrity", extendsIntegrity);
        list(m, "display", display, d -> {
            Map<String, Object> o = new LinkedHashMap<>();
            put(o, "locale", d.locale());
            put(o, "name", d.name());
            put(o, "description", d.description());
            if (d.rendering() != null) {
                o.put("rendering", rendering(d.rendering()));
            }
            return o;
        });
        list(m, "claims", claims, c -> {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("path", c.path());
            list(o, "display", c.display(), d -> {
                Map<String, Object> cd = new LinkedHashMap<>();
                put(cd, "locale", d.locale());
                put(cd, "label", d.label());
                put(cd, "description", d.description());
                return cd;
            });
            if (c.mandatory()) {
                o.put("mandatory", true);
            }
            put(o, "sd", c.sd());
            put(o, "svg_id", c.svgId());
            return o;
        });
        StringBuilder b = new StringBuilder();
        try {
            ordered(b, m);
        } catch (JoseException e) {
            throw new TypeMetadataException(Kind.INVALID, "encode: " + e.getMessage());
        }
        // Go's json.Marshal escapes these; they occur only inside strings.
        String json = b.toString().replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026");
        return Encoded.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    private static Map<String, Object> rendering(Rendering r) {
        Map<String, Object> m = new LinkedHashMap<>();
        SimpleRendering s = r.simple();
        if (s != null) {
            Map<String, Object> o = new LinkedHashMap<>();
            if (s.logo() != null) {
                o.put("logo", image(s.logo()));
            }
            if (s.backgroundImage() != null) {
                o.put("background_image", image(s.backgroundImage()));
            }
            put(o, "background_color", s.backgroundColor());
            put(o, "text_color", s.textColor());
            m.put("simple", o);
        }
        list(m, "svg_templates", r.svgTemplates(), t -> {
            Map<String, Object> o = new LinkedHashMap<>();
            put(o, "uri", t.uri());
            if (t.uriIntegrity() != null) {
                o.put("uri#integrity", t.uriIntegrity());
            }
            SvgProperties p = t.properties();
            if (p != null) {
                Map<String, Object> po = new LinkedHashMap<>();
                put(po, "orientation", p.orientation());
                put(po, "color_scheme", p.colorScheme());
                put(po, "contrast", p.contrast());
                o.put("properties", po);
            }
            return o;
        });
        return m;
    }

    private static Map<String, Object> image(Image i) {
        Map<String, Object> o = new LinkedHashMap<>();
        put(o, "uri", i.uri());
        if (i.uriIntegrity() != null) {
            o.put("uri#integrity", i.uriIntegrity());
        }
        put(o, "alt_text", i.altText());
        return o;
    }

    private static void put(Map<String, Object> m, String name, String v) {
        if (v != null && !v.isEmpty()) {
            m.put(name, v);
        }
    }

    private static <T> void list(Map<String, Object> m, String name, List<T> l,
            java.util.function.Function<T, Object> f) {
        if (l != null && !l.isEmpty()) {
            m.put(name, l.stream().map(f).toList());
        }
    }

    /** Compact JSON in member order (struct order in Go), not sorted. */
    private static void ordered(StringBuilder b, Object v) throws JoseException {
        if (v instanceof Map<?, ?> m) {
            String sep = "{";
            for (Map.Entry<?, ?> e : m.entrySet()) {
                b.append(sep);
                sep = ",";
                ordered(b, e.getKey());
                b.append(':');
                ordered(b, e.getValue());
            }
            b.append(m.isEmpty() ? "{}" : "}");
        } else if (v instanceof List<?> l) {
            b.append('[');
            for (int i = 0; i < l.size(); i++) {
                b.append(i == 0 ? "" : ",");
                ordered(b, l.get(i));
            }
            b.append(']');
        } else {
            b.append(new String(Jose.encodeJson(v), StandardCharsets.UTF_8));
        }
    }
}
