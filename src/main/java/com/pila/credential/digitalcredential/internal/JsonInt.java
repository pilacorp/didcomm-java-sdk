package com.pila.credential.digitalcredential.internal;

import com.pila.credential.jose.JsonNumber;

import java.math.BigDecimal;

/** A JSON number read exactly as a non-negative integer: 1.0, 1e3 and -0 are integers (Go {@code internal/jsonint}). */
public final class JsonInt {
    public static final long NOT_INTEGER = -1;
    public static final long TOO_LARGE = -2;

    private JsonInt() {
    }

    /** @return the value, {@link #NOT_INTEGER} (also for a non-number) or {@link #TOO_LARGE} */
    public static long nonNegative(Object v) {
        if (!(v instanceof JsonNumber n)) {
            return NOT_INTEGER;
        }
        String s = n.toString();
        BigDecimal d;
        try {
            d = new BigDecimal(s);
        } catch (NumberFormatException e) {
            // an exponent past int range: zero, a fraction or far too large
            int exp = Math.max(s.indexOf('e'), s.indexOf('E'));
            if (new BigDecimal(s.substring(0, exp)).signum() == 0) {
                return 0;
            }
            return s.startsWith("-") || s.charAt(exp + 1) == '-' ? NOT_INTEGER : TOO_LARGE;
        }
        if (d.signum() == 0) {
            return 0;
        }
        if (d.signum() < 0) {
            return NOT_INTEGER;
        }
        long digits = (long) d.precision() - d.scale(); // integer digits, without expanding the exponent
        if (digits <= 0) {
            return NOT_INTEGER;
        }
        if (digits > 19) {
            return d.stripTrailingZeros().scale() > 0 ? NOT_INTEGER : TOO_LARGE;
        }
        if (d.stripTrailingZeros().scale() > 0) {
            return NOT_INTEGER;
        }
        return d.compareTo(BigDecimal.valueOf(Long.MAX_VALUE)) > 0 ? TOO_LARGE : d.longValueExact();
    }
}
