package com.pila.credential.jose;

import java.math.BigDecimal;

/** A JSON number kept as its original text (Go {@code json.Number}), so large integers keep every digit. */
public final class JsonNumber extends Number {
    private final String text;

    JsonNumber(String text) {
        this.text = text;
    }

    public BigDecimal bigDecimal() {
        return new BigDecimal(text);
    }

    @Override
    public int intValue() {
        return (int) longValue();
    }

    @Override
    public long longValue() {
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            return (long) doubleValue();
        }
    }

    @Override
    public float floatValue() {
        return (float) doubleValue();
    }

    @Override
    public double doubleValue() {
        return Double.parseDouble(text);
    }

    @Override
    public String toString() {
        return text;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof JsonNumber n && n.text.equals(text);
    }

    @Override
    public int hashCode() {
        return text.hashCode();
    }
}
