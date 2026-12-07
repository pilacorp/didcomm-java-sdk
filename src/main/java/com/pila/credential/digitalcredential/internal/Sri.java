package com.pila.credential.digitalcredential.internal;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** W3C Subresource Integrity metadata (Go {@code internal/sri}). */
public final class Sri {
    private static final String[] NAMES = {"sha512", "sha384", "sha256"}; // strongest first
    private static final String[] JCA = {"SHA-512", "SHA-384", "SHA-256"};

    private Sri() {
    }

    private record Token(int alg, String value) {
    }

    public static boolean wellFormed(String integrity) {
        return tokens(integrity) != null;
    }

    /** Null when data matches the strongest algorithm present, else why not. */
    public static String check(byte[] data, String integrity) {
        List<Token> tokens = tokens(integrity);
        if (tokens == null) {
            return "integrity metadata is not well formed";
        }
        if (tokens.isEmpty()) {
            return "integrity metadata holds no sha256, sha384 or sha512 hash expression";
        }
        int best = tokens.stream().mapToInt(Token::alg).min().getAsInt();
        byte[] sum;
        try {
            sum = MessageDigest.getInstance(JCA[best]).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        for (Token t : tokens) {
            if (t.alg == best && matches(sum, t.value)) {
                return null;
            }
        }
        return "the document does not match its " + NAMES[best] + " integrity metadata";
    }

    private static boolean matches(byte[] sum, String value) {
        try {
            return Arrays.equals(sum, Base64.getDecoder().decode(value.replaceAll("=+$", "")));
        } catch (IllegalArgumentException e) {
            return false; // matches nothing, but still outranks a weaker one
        }
    }

    private static List<Token> tokens(String integrity) {
        List<Token> out = new ArrayList<>();
        for (String tok : integrity.split("[ \t\n\f\r]+")) {
            if (tok.isEmpty()) {
                continue;
            }
            int q = tok.indexOf('?');
            if (q >= 0) {
                if (!tok.substring(q + 1).chars().allMatch(c -> c >= 0x21 && c <= 0x7e)) {
                    return null;
                }
                tok = tok.substring(0, q);
            }
            int dash = tok.indexOf('-');
            if (dash < 0 || !tok.substring(dash + 1).matches("[A-Za-z0-9+/]+={0,2}")) {
                return null;
            }
            String name = tok.substring(0, dash);
            int alg = -1;
            for (int i = 0; i < NAMES.length; i++) {
                // ASCII case only: equalsIgnoreCase would fold U+017F to 's'
                if (name.length() == NAMES[i].length() && name.chars().allMatch(c -> c < 128)
                        && name.equalsIgnoreCase(NAMES[i])) {
                    alg = i;
                }
            }
            if (alg < 0) {
                return null;
            }
            out.add(new Token(alg, tok.substring(dash + 1)));
        }
        return out;
    }
}
