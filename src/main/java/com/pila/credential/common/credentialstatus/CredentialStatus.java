package com.pila.credential.common.credentialstatus;

import com.pila.credential.common.util.Base64Url;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import com.pila.credential.common.util.BoundedHttp;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Base64;
import java.util.zip.GZIPInputStream;

/**
 * W3C bitstring status list check (Go {@code credentialstatus.FetchAndCheckRevocation} / {@code IsRevoked}).
 * The status list endpoint returns {@code {"data": <StatusListCredential>}}; {@code encodedList} is
 * base64url(gzip(bitstring)), bit {@code i} is {@code byte[i/8] >> (i%8) & 1}.
 */
public final class CredentialStatus {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** Java-only safety bound on the inflated bitstring; Go enforces none. */
    private static final int MAX_BITSTRING_BYTES = 16 << 20;
    private static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();

    /** Fetches the raw status list credential response for a URL. */
    @FunctionalInterface
    public interface Fetcher {
        byte[] fetch(String url) throws Exception;
    }

    private CredentialStatus() {
    }

    public static byte[] httpFetch(String url) throws Exception {
        if (url == null || url.isEmpty()) {
            throw new Exception("statusListCredential URL is empty");
        }
        // Go: http.Client{Timeout: 10s} bounds the whole exchange and follows up to 9 redirects (https to http too; the 10th stops it).
        BoundedHttp.Response resp = BoundedHttp.get(HTTP, URI.create(url), Map.of(), Duration.ofSeconds(10), 9,
                Integer.MAX_VALUE, null); // Go reads the whole body (http.Client{Timeout} only bounds the time)
        if (resp.status() != 200) {
            throw new Exception("status list credential API returned non-200 status: " + resp.status());
        }
        return resp.body();
    }

    public static boolean fetchAndCheckRevocation(String statusListCredentialURL, int position, Fetcher fetcher)
            throws Exception {
        Fetcher f = fetcher != null ? fetcher : CredentialStatus::httpFetch;
        byte[] body = f.fetch(statusListCredentialURL);
        // Go decodes into typed structs: a missing member is empty, a member of the wrong type is an error (never
        // "not revoked").
        JsonNode response = object(MAPPER.readTree(body), "response");
        JsonNode subject = object(object(response.path("data"), "data").path("credentialSubject"), "credentialSubject");
        return isRevoked(position, string(subject, "statusPurpose"), string(subject, "encodedList"));
    }

    private static JsonNode object(JsonNode n, String name) throws Exception {
        if (n.isObject() || n.isNull() || (n.isMissingNode() && !"response".equals(name))) {
            return n;
        }
        throw new Exception("failed to decode status list credential: " + name + " is not an object");
    }

    private static String string(JsonNode parent, String name) throws Exception {
        JsonNode n = parent.path(name);
        if (n.isTextual() || n.isNull() || n.isMissingNode()) {
            return n.asText("");
        }
        throw new Exception("failed to decode status list credential: " + name + " is not a string");
    }

    /** Only {@code revocation} lists decide revocation; other purposes (e.g. suspension) report false, like Go. */
    public static boolean isRevoked(int position, String statusPurpose, String encodedList) throws Exception {
        if (!"revocation".equals(statusPurpose)) {
            return false;
        }
        byte[] bits = decompress(Base64Url.decode(encodedList));
        int max = bits.length * 8 - 1;
        if (position < 0 || position > max) {
            throw new Exception("position " + position + " is out of range for bitstring of length " + bits.length
                    + " (max position: " + max + ")");
        }
        return ((bits[position / 8] >> (position % 8)) & 1) == 1;
    }

    private static byte[] decompress(byte[] gz) throws Exception {
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(gz))) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > MAX_BITSTRING_BYTES) {
                    throw new Exception("status list bitstring exceeds " + MAX_BITSTRING_BYTES + " bytes");
                }
            }
            return out.toByteArray();
        }
    }
}
