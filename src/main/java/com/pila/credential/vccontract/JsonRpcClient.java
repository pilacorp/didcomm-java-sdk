package com.pila.credential.vccontract;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Default network implementation: eth_getTransactionReceipt and eth_call over java.net.http JSON-RPC. */
public final class JsonRpcClient implements ReceiptSource, CallSource {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private static final int MAX_RESPONSE_BYTES = 8 << 20;
    private final URI uri;

    public JsonRpcClient(String rpcUrl) {
        if (rpcUrl == null || rpcUrl.isEmpty()) {
            throw new IllegalArgumentException("RPC URL is required");
        }
        URI u;
        try {
            u = URI.create(rpcUrl);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("RPC URL is invalid", e);
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) { // go-ethereum Dial also takes ws, wss and IPC
            throw new IllegalArgumentException("RPC URL scheme \"" + scheme + "\" is not supported: use http or https");
        }
        this.uri = u;
    }

    private JsonNode rpc(String method, List<Object> params) {
        try {
            String body = JSON.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", method, "params", params));
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            HttpRequest.Builder req = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(30))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
            String auth = com.pila.credential.common.util.BoundedHttp.basicAuth(uri); // user:pass@ in the URL, as Go sends it
            if (auth != null) {
                req.header("Authorization", auth);
            }
            HttpResponse<java.io.InputStream> res = http.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
            byte[] raw;
            try (java.io.InputStream in = res.body()) {
                if (res.statusCode() / 100 != 2) {
                    throw new VcContractException(method + ": HTTP " + res.statusCode());
                }
                // the request timeout stops at the headers; this bounds the body too
                raw = com.pila.credential.common.util.BoundedHttp.readBounded(in, deadline, MAX_RESPONSE_BYTES);
            }
            JsonNode root = JSON.readTree(raw);
            if (root.hasNonNull("error")) {
                throw new VcContractException(method + ": " + root.get("error"));
            }
            // no "result" member at all is a broken node, not a null answer (go-ethereum ErrNoResult)
            if (!root.has("result")) {
                throw new VcContractException(method + ": JSON-RPC response has no result");
            }
            return root.get("result");
        } catch (IOException e) {
            throw new VcContractException(method + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new VcContractException(method + " interrupted", e);
        }
    }

    @Override
    public TxReceipt getTransactionReceipt(String txHash) {
        JsonNode r = rpc("eth_getTransactionReceipt", List.of(txHash));
        if (r.isNull()) {
            throw new VcContractException.TxNotFound();
        }
        // "could not check" must never read as "reverted" or "no anchoring"
        if (!r.isObject() || !r.path("logs").isArray()) {
            throw new VcContractException("invalid transaction receipt");
        }
        String status = r.path("status").asText("0x0");
        long st;
        try {
            st = com.pila.credential.didv2.Hex.quantity(status, 64).longValue(); // hexutil.Uint64: "0x01" is refused
        } catch (IllegalArgumentException e) {
            throw new VcContractException("invalid receipt status: " + status, e);
        }
        List<Log> logs = new ArrayList<>();
        for (JsonNode l : r.path("logs")) {
            if (l.isNull()) {
                logs.add(null);
                continue;
            }
            List<String> topics = new ArrayList<>();
            l.path("topics").forEach(t -> topics.add(t.asText()));
            logs.add(new Log(l.path("address").asText(), topics, l.path("data").asText("0x")));
        }
        return new TxReceipt(st, logs);
    }

    @Override
    public String call(String to, String dataHex) {
        return rpc("eth_call", List.of(Map.of("to", to, "data", dataHex), "latest")).asText("0x");
    }
}
