package com.pila.credential.digitalcredential.internal;

import java.net.InetAddress;
import java.net.URI;

/**
 * RFC 3986 syntax check and splitting (Go {@code internal/uri}). {@code java.net.URI} accepts non-ASCII and
 * is stricter elsewhere, so it is not used to validate.
 */
public final class Uris {
    private Uris() {
    }

    /** The pieces of a hierarchical URI, as written. */
    public record Parts(String scheme, String userinfo, String host, String port, String path) {
        /** https with a host and no userinfo (http too when allowed). */
        public boolean fetchable(boolean allowHttp) {
            return (scheme.equalsIgnoreCase("https") || allowHttp && scheme.equalsIgnoreCase("http"))
                    && host != null && !host.isEmpty() && userinfo == null;
        }

        public String portOrDefault() {
            return port != null && !port.isEmpty() ? port : scheme.equalsIgnoreCase("http") ? "80" : "443";
        }
    }

    /** A URI with, for http and https, a host. */
    public static boolean check(String s) {
        if (!valid(s)) {
            return false;
        }
        Parts p = parts(s);
        return !p.scheme.equalsIgnoreCase("http") && !p.scheme.equalsIgnoreCase("https")
                || p.host != null && !p.host.isEmpty();
    }

    /** RFC 7519 StringOrURI: a value with ":" must be a URI. */
    public static boolean stringOrUri(String s) {
        return s.indexOf(':') < 0 || valid(s);
    }

    public static boolean valid(String s) {
        if (s == null) {
            return false;
        }
        int h = s.indexOf('#');
        if (h >= 0) {
            if (!chars(s.substring(h + 1), ":@/?")) {
                return false;
            }
            s = s.substring(0, h);
        }
        int q = s.indexOf('?');
        if (q >= 0) {
            if (!chars(s.substring(q + 1), ":@/?")) {
                return false;
            }
            s = s.substring(0, q);
        }
        int c = s.indexOf(':');
        if (c < 0 || !scheme(s.substring(0, c))) {
            return false;
        }
        String path = s.substring(c + 1);
        if (path.startsWith("//")) {
            String rest = path.substring(2);
            int slash = rest.indexOf('/');
            if (!authority(slash < 0 ? rest : rest.substring(0, slash))) {
                return false;
            }
            path = slash < 0 ? "" : rest.substring(slash + 1);
        }
        return chars(path, ":@/");
    }

    /** Splits a URI that {@link #valid} accepted. Brackets of an IP literal are removed from the host. */
    public static Parts parts(String s) {
        int end = s.length();
        for (char stop : new char[] {'#', '?'}) {
            int i = s.indexOf(stop);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        int c = s.indexOf(':');
        String scheme = s.substring(0, c);
        String rest = s.substring(c + 1, end);
        if (!rest.startsWith("//")) {
            return new Parts(scheme, null, null, null, rest);
        }
        rest = rest.substring(2);
        int slash = rest.indexOf('/');
        String authority = slash < 0 ? rest : rest.substring(0, slash);
        String path = slash < 0 ? "" : rest.substring(slash);
        String userinfo = null;
        int at = authority.indexOf('@');
        if (at >= 0) {
            userinfo = authority.substring(0, at);
            authority = authority.substring(at + 1);
        }
        String host;
        String port = "";
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            host = authority.substring(1, close);
            if (authority.length() > close + 1) {
                port = authority.substring(close + 2);
            }
        } else {
            int colon = authority.indexOf(':');
            host = colon < 0 ? authority : authority.substring(0, colon);
            port = colon < 0 ? "" : authority.substring(colon + 1);
        }
        return new Parts(scheme, userinfo, host, port, path);
    }

    /** The same pieces of a {@code java.net.URI}, for redirect targets. */
    public static Parts parts(URI u) {
        if (u.getScheme() != null && u.getHost() == null && u.getRawAuthority() != null) {
            // java.net.URI leaves the host null for a name such as my_host.example; the string splitter reads it
            return parts(u.getScheme() + "://" + u.getRawAuthority() + (u.getRawPath() == null ? "" : u.getRawPath()));
        }
        String host = u.getHost();
        if (host != null && host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        return new Parts(u.getScheme() == null ? "" : u.getScheme(), u.getRawUserInfo(), host,
                u.getPort() < 0 ? "" : String.valueOf(u.getPort()), u.getRawPath());
    }

    private static boolean scheme(String s) {
        if (s.isEmpty() || !alpha(s.charAt(0))) {
            return false;
        }
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!alpha(c) && !digit(c) && c != '+' && c != '-' && c != '.') {
                return false;
            }
        }
        return true;
    }

    private static boolean authority(String s) {
        int at = s.indexOf('@');
        if (at >= 0) {
            if (!chars(s.substring(0, at), ":")) {
                return false;
            }
            s = s.substring(at + 1);
        }
        String host;
        String port = "";
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close < 0 || !ipLiteral(s.substring(1, close))) {
                return false;
            }
            host = "";
            String after = s.substring(close + 1);
            if (!after.isEmpty()) {
                if (after.charAt(0) != ':') {
                    return false;
                }
                port = after.substring(1);
            }
        } else {
            int colon = s.indexOf(':');
            host = colon < 0 ? s : s.substring(0, colon);
            port = colon < 0 ? "" : s.substring(colon + 1);
        }
        return port.chars().allMatch(c -> digit((char) c)) && chars(host, "");
    }

    private static boolean ipLiteral(String s) {
        if (!s.isEmpty() && (s.charAt(0) == 'v' || s.charAt(0) == 'V')) {
            int dot = s.indexOf('.');
            if (dot < 2 || dot == s.length() - 1) {
                return false;
            }
            String tail = s.substring(dot + 1);
            return s.substring(1, dot).chars().allMatch(c -> hex((char) c)) && tail.indexOf('%') < 0 && chars(tail, ":");
        }
        return ipv6(s);
    }

    /** An IPv6 address without a zone. Only literals reach the JDK parser, so nothing is looked up. */
    static boolean ipv6(String s) {
        if (s.indexOf(':') < 0 || !s.chars().allMatch(c -> hex((char) c) || c == ':' || c == '.')) {
            return false;
        }
        int dot = s.indexOf('.');
        if (dot >= 0) { // netip.ParseAddr: the dotted tail is an IPv4 address of four decimal octets without leading zeros
            String v4 = s.substring(s.lastIndexOf(':') + 1);
            if (!v4.matches("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}")
                    || java.util.Arrays.stream(v4.split("\\.")).anyMatch(o -> Integer.parseInt(o) > 255)) {
                return false;
            }
        }
        try {
            InetAddress.getByName(s);
            return true;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

    private static boolean chars(String s, String extra) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') {
                if (i + 2 >= s.length() || !hex(s.charAt(i + 1)) || !hex(s.charAt(i + 2))) {
                    return false;
                }
                i += 2;
            } else if (!alpha(c) && !digit(c) && "-._~!$&'()*+,;=".indexOf(c) < 0 && extra.indexOf(c) < 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean alpha(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z';
    }

    private static boolean digit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean hex(char c) {
        return digit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F';
    }
}
