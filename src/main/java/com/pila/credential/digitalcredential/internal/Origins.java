package com.pila.credential.digitalcredential.internal;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/** An origin trust list: {@code https://host[:port][/]} or {@code https://*.host} (Go {@code internal/allowlist}). */
public final class Origins {
    private record Origin(String host, String port, boolean subdomain) {
    }

    private final List<Origin> origins;

    private Origins(List<Origin> origins) {
        this.origins = origins;
    }

    /** @throws IllegalArgumentException naming the index of the first bad entry */
    public static Origins of(List<String> entries, String what, String allHint) {
        List<Origin> out = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            String e = entries.get(i);
            Origin o = parse(e);
            if (o == null) {
                throw new IllegalArgumentException(what + "[" + i + "] is not an origin \"https://host\" or "
                        + "\"https://*.host\" in ASCII, with an optional port and final \"/\""
                        + ("*".equals(e) ? "; to cover every https origin, " + allHint : ""));
            }
            out.add(o);
        }
        return new Origins(out);
    }

    private static Origin parse(String e) {
        if (e == null || !e.regionMatches(true, 0, "https://", 0, 8) || !e.chars().allMatch(c -> c < 128)) {
            return null;
        }
        boolean sub = e.startsWith("*.", 8);
        if (sub) {
            e = "https://" + e.substring(10);
        }
        if (e.indexOf('*') >= 0 || e.indexOf('?') >= 0 || e.indexOf('#') >= 0 || !Uris.valid(e)) {
            return null;
        }
        Uris.Parts p = Uris.parts(e);
        if (!p.fetchable(false) || !p.path().isEmpty() && !p.path().equals("/")) {
            return null;
        }
        String host = lower(p.host());
        if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
            return null;
        }
        if ((host.contains(":") || e.contains("[")) && (sub || !Uris.ipv6(host))) {
            return null;
        }
        String port = p.portOrDefault();
        if (!port.matches("[1-9][0-9]{0,4}") || Integer.parseInt(port) > 65535) {
            return null;
        }
        return new Origin(host, port, sub);
    }

    private static String lower(String s) {
        char[] c = s.toCharArray();
        for (int i = 0; i < c.length; i++) {
            if (c[i] >= 'A' && c[i] <= 'Z') {
                c[i] += 'a' - 'A';
            }
        }
        return new String(c);
    }

    public boolean covers(Uris.Parts u) {
        String host = lower(u.host());
        String port = u.portOrDefault();
        return origins.stream().anyMatch(o -> o.port.equals(port) && (o.subdomain
                ? !host.contains(":") && host.endsWith("." + o.host) : host.equals(o.host)));
    }

    public boolean covers(URI u) {
        return covers(Uris.parts(u));
    }

    public static boolean sameOrigin(URI a, URI b) {
        Uris.Parts x = Uris.parts(a);
        Uris.Parts y = Uris.parts(b);
        return x.host() != null && y.host() != null && lower(x.host()).equals(lower(y.host()))
                && x.portOrDefault().equals(y.portOrDefault());
    }
}
