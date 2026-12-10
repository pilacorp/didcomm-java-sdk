package com.pila.credential.common.credentialstatus;

import com.pila.credential.common.util.Gzip;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import com.pila.credential.common.util.BoundedHttp;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Base64;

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
        // Go json.Unmarshal's into model.go's structs: keys match exactly else case-folded (last match wins, null
        // leaves a member as it was), a member of the wrong type is an error (never "not revoked").
        Map<String, String> got = new HashMap<>();
        try (JsonParser p = MAPPER.getFactory().createParser(body)) {
            p.nextToken();
            decode(p, RESPONSE, "", got);
            if (p.nextToken() != null) {
                throw new Exception("unexpected data after the top-level value");
            }
        } catch (JsonProcessingException e) {
            throw new Exception("failed to unmarshal status list credential JSON: " + e.getOriginalMessage(), e);
        }
        return isRevoked(position, got.getOrDefault("data.credentialSubject.statusPurpose", ""),
                got.getOrDefault("data.credentialSubject.encodedList", ""));
    }

    private static final Object STR = "string", STRS = "[]string", MAP = "map";
    private static final Map<String, Object> SUBJECT = Map.of("encodedList", STR, "id", STR, "statusPurpose", STR, "type", STR);
    private static final Map<String, Object> CREDENTIAL = Map.of("@context", STRS, "credentialSubject", SUBJECT, "id", STR,
            "issuer", STR, "proof", MAP, "type", STRS, "validFrom", STR, "validUntil", STR);
    private static final Map<String, Object> RESPONSE = Map.of("data", CREDENTIAL);

    private static void decode(JsonParser p, Map<String, Object> spec, String prefix, Map<String, String> out)
            throws Exception {
        JsonToken t = p.currentToken();
        if (t == JsonToken.VALUE_NULL) {
            return;
        }
        if (t != JsonToken.START_OBJECT) {
            throw new Exception("failed to decode status list credential: " + (t == null ? "empty body" : "not an object"));
        }
        while (p.nextToken() == JsonToken.FIELD_NAME) {
            String key = p.currentName();
            t = p.nextToken();
            String name = field(spec, key);
            if (name == null) {
                p.skipChildren();
                continue;
            }
            Object kind = spec.get(name);
            boolean ok = t == JsonToken.VALUE_NULL;
            if (kind instanceof Map<?, ?> m) {
                @SuppressWarnings("unchecked") Map<String, Object> sub = (Map<String, Object>) m;
                decode(p, sub, prefix + name + ".", out);
                continue;
            } else if (kind == STR) {
                if (t == JsonToken.VALUE_STRING) {
                    out.put(prefix + name, p.getText());
                    ok = true;
                }
            } else if (kind == STRS && t == JsonToken.START_ARRAY) {
                ok = true;
                while (p.nextToken() != JsonToken.END_ARRAY) {
                    ok &= p.currentToken() == JsonToken.VALUE_STRING || p.currentToken() == JsonToken.VALUE_NULL;
                }
            } else if (kind == MAP && t == JsonToken.START_OBJECT) {
                ok = true;
            }
            if (!ok) {
                throw new Exception("failed to decode status list credential: " + prefix + name + " is not a " + kind);
            }
            p.skipChildren();
        }
    }

    /** encoding/json: the exact field name, else the one that case-folds to it (the sharp s and Kelvin sign fold too). */
    private static String field(Map<String, Object> spec, String key) {
        if (spec.containsKey(key)) {
            return key;
        }
        String folded = key.replace('\u017f', 's').replace('\u212a', 'k');
        for (String name : spec.keySet()) {
            if (name.equalsIgnoreCase(folded)) {
                return name;
            }
        }
        return null;
    }

    /** Only {@code revocation} lists decide revocation; other purposes (e.g. suspension) report false, like Go. */
    public static boolean isRevoked(int position, String statusPurpose, String encodedList) throws Exception {
        if (!"revocation".equals(statusPurpose)) {
            return false;
        }
        byte[] bits = Gzip.decompressFromBase64Url(encodedList, MAX_BITSTRING_BYTES);
        int max = bits.length * 8 - 1;
        if (position < 0 || position > max) {
            throw new Exception("position " + position + " is out of range for bitstring of length " + bits.length
                    + " (max position: " + max + ")");
        }
        return ((bits[position / 8] >> (position % 8)) & 1) == 1;
    }
}
