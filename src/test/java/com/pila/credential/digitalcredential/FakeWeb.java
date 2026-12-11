package com.pila.credential.digitalcredential;

import com.pila.credential.common.util.BoundedHttp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** An in-memory web server as the transport of the retrievers. */
public final class FakeWeb implements BoundedHttp.Opener {
    private record Page(int status, Map<String, List<String>> headers, byte[] body) {
    }

    private final Map<String, Page> pages = new HashMap<>();
    public final List<String> requests = new ArrayList<>();
    public final List<Map<String, String>> requestHeaders = new ArrayList<>();

    /** @param headers name, value pairs */
    public FakeWeb put(String url, int status, String body, String... headers) {
        return put(url, status, body.getBytes(StandardCharsets.UTF_8), headers);
    }

    public FakeWeb put(String url, int status, byte[] body, String... headers) {
        Map<String, List<String>> h = new LinkedHashMap<>();
        for (int i = 0; i < headers.length; i += 2) {
            h.computeIfAbsent(headers[i], k -> new ArrayList<>()).add(headers[i + 1]);
        }
        pages.put(url, new Page(status, h, body));
        return this;
    }

    public FakeWeb json(String url, String body, String... headers) {
        String[] all = new String[headers.length + 2];
        all[0] = "content-type";
        all[1] = "application/json";
        System.arraycopy(headers, 0, all, 2, headers.length);
        return put(url, 200, body, all);
    }

    public FakeWeb redirect(String from, String to, String... headers) {
        String[] all = new String[headers.length + 2];
        all[0] = "location";
        all[1] = to;
        System.arraycopy(headers, 0, all, 2, headers.length);
        return put(from, 302, "", all);
    }

    @Override
    public BoundedHttp.Reply open(URI uri, Map<String, String> headers, long deadline) throws IOException {
        requests.add(uri.toString());
        requestHeaders.add(headers);
        Page p = pages.get(uri.toString());
        if (p == null) {
            throw new IOException("no route to " + uri);
        }
        return new BoundedHttp.Reply(p.status, HttpHeaders.of(p.headers, (a, b) -> true),
                new ByteArrayInputStream(p.body));
    }
}
