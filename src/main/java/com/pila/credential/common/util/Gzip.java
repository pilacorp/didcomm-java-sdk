package com.pila.credential.common.util;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Base64;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/** GZIP and base64 helpers (Go {@code util.Compress} / {@code Decompress} and their base64 forms). */
public final class Gzip {
    private Gzip() {
    }

    public static byte[] compress(byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(data);
        }
        return out.toByteArray();
    }

    /** Unbounded, like Go: do not feed it untrusted input of unknown size. */
    public static byte[] decompress(byte[] data) throws IOException {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(data))) {
            return in.readAllBytes();
        }
    }

    /** Standard base64, padded. */
    public static String compressToBase64(byte[] data) throws IOException {
        return Base64.getEncoder().encodeToString(compress(data));
    }

    public static byte[] decompressFromBase64(String data) throws IOException {
        return decompress(Base64.getDecoder().decode(data));
    }

    /** base64url, unpadded. */
    public static String compressToBase64Url(byte[] data) throws IOException {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(compress(data));
    }

    public static byte[] decompressFromBase64Url(String data) throws IOException {
        return decompress(Base64Url.decode(data));
    }
}
