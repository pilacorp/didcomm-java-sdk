package com.pila.credential.common.util;

import java.io.EOFException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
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
        return decompress(data, Integer.MAX_VALUE);
    }

    /**
     * Every byte must belong to a gzip member, as in Go's reader; {@link GZIPInputStream} on its own silently drops
     * whatever follows the first one.
     */
    private static byte[] decompress(byte[] data, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int off = 0;
        do {
            ByteArrayInputStream rest = new ByteArrayInputStream(data, off, data.length - off);
            new GZIPInputStream(rest).close(); // the constructor reads and checks exactly the header
            int body = data.length - rest.available();
            Inflater inflater = new Inflater(true);
            CRC32 crc = new CRC32();
            try {
                inflater.setInput(data, body, data.length - body);
                while (!inflater.finished()) {
                    int n = inflater.inflate(buf);
                    if (n == 0 && !inflater.finished()) {
                        throw new EOFException("gzip: truncated stream");
                    }
                    crc.update(buf, 0, n);
                    out.write(buf, 0, n);
                    if (out.size() > maxBytes) {
                        throw new IOException("gzip: output exceeds " + maxBytes + " bytes");
                    }
                }
                off = data.length - inflater.getRemaining() + 8;
                if (off > data.length) {
                    throw new EOFException("gzip: truncated trailer");
                }
                ByteBuffer trailer = ByteBuffer.wrap(data, off - 8, 8).order(ByteOrder.LITTLE_ENDIAN);
                if (trailer.getInt() != (int) crc.getValue() || trailer.getInt() != (int) inflater.getBytesWritten()) {
                    throw new IOException("gzip: invalid checksum");
                }
            } catch (DataFormatException e) {
                throw new IOException("gzip: " + e.getMessage(), e);
            } finally {
                inflater.end();
            }
        } while (off < data.length);
        return out.toByteArray();
    }

    /** Standard base64, padded. */
    public static String compressToBase64(byte[] data) throws IOException {
        return Base64.getEncoder().encodeToString(compress(data));
    }

    public static byte[] decompressFromBase64(String data) throws IOException {
        return decompress(Base64.getDecoder().decode(stripNewlines(data)));
    }

    /** base64url, unpadded. */
    public static String compressToBase64Url(byte[] data) throws IOException {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(compress(data));
    }

    public static byte[] decompressFromBase64Url(String data) throws IOException {
        return decompressFromBase64Url(data, Integer.MAX_VALUE);
    }

    public static byte[] decompressFromBase64Url(String data, int maxBytes) throws IOException {
        return decompress(Base64Url.decode(stripNewlines(data)), maxBytes);
    }

    /** Go's base64 decoders skip CR and LF; the JDK's refuse them. */
    private static String stripNewlines(String s) {
        return s.replace("\r", "").replace("\n", "");
    }
}
