package com.pila.examples;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.verificationmethod.DidKeyP256Resolver;
import com.pila.credential.common.verificationmethod.Multikey;
import com.pila.credential.vc.CredentialOptions;
import com.pila.credential.vc.ECDSASDCredential;
import com.pila.credential.vc.JSONCredential;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Minimal VC API server for the W3C ECDSA test suite (Go {@code credential/examples/w3c-vc-api}):
 * {@code /credentials/issue}, {@code /derive} and {@code /verify} with a P-256 {@code did:key} issuer.
 * Environment: {@code CRYPTOSUITE} (ecdsa-sd-2023 default, or ecdsa-rdfc-2019), {@code ISSUER_P256_HEX},
 * {@code PORT} (8080). Request bodies are limited to 1 MiB.
 *
 * <pre>mvn -q test-compile exec:java -Dexec.classpathScope=test -Dexec.mainClass=com.pila.examples.VcApiServer</pre>
 */
public final class VcApiServer {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BODY = 1 << 20;
    private static final String SD = "ecdsa-sd-2023";
    private static final String RDFC = "ecdsa-rdfc-2019";

    private final P256SignerProvider signer;
    private final String suite;
    public final String issuer;

    public VcApiServer(String issuerHex, String suite) throws Exception {
        if (!SD.equals(suite) && !RDFC.equals(suite)) {
            throw new IllegalArgumentException("CRYPTOSUITE must be " + SD + " or " + RDFC + ", got " + suite);
        }
        this.signer = new P256SignerProvider(issuerHex);
        this.suite = suite;
        this.issuer = "did:key:" + Multikey.encodeP256PublicKey(signer.getPublic());
    }

    public static void main(String[] args) throws Exception {
        String hex = System.getenv("ISSUER_P256_HEX");
        if (hex == null || hex.isEmpty()) {
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            b[0] &= 0x7f;
            hex = HexFormat.of().formatHex(b);
        }
        String suite = System.getenv().getOrDefault("CRYPTOSUITE", SD);
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        VcApiServer s = new VcApiServer(hex, suite);
        s.start(port);
        System.out.println("cryptosuite: " + suite);
        System.out.println("issuer did:key: " + s.issuer);
        System.out.println("listening on :" + port);
        Thread.currentThread().join();
    }

    public HttpServer start(int port) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/credentials/issue", ex -> handle(ex, 201, this::issue));
        server.createContext("/credentials/derive", ex -> handle(ex, 200, this::derive));
        server.createContext("/credentials/verify", ex -> handle(ex, 200, this::verify));
        server.start();
        return server;
    }

    private interface Action {
        Object run(JsonNode body) throws Exception;
    }

    private void handle(HttpExchange ex, int success, Action action) throws java.io.IOException {
        int status = success;
        Object out;
        try {
            byte[] body = ex.getRequestBody().readNBytes(MAX_BODY + 1);
            if (body.length > MAX_BODY) {
                throw new Exception("invalid JSON body: request body too large");
            }
            out = action.run(JSON.readTree(body));
        } catch (Exception e) {
            status = 400;
            out = Map.of("errors", List.of(String.valueOf(e.getMessage())));
        }
        byte[] bytes = JSON.writeValueAsBytes(out);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream o = ex.getResponseBody()) {
            o.write(bytes);
        }
    }

    private CredentialOptions options() {
        return new CredentialOptions().withResolver(new DidKeyP256Resolver());
    }

    private CredentialOptions signing() {
        return options().withVerificationMethodKey(issuer + "#" + issuer.substring("did:key:".length()));
    }

    private Object issue(JsonNode body) throws Exception {
        byte[] raw = JSON.writeValueAsBytes(body.path("credential"));
        if (RDFC.equals(suite)) {
            JSONCredential c = JSONCredential.parseJSONCredential(raw);
            c.addProofByProvider(signer, signing());
            return Map.of("verifiableCredential", c.serialize());
        }
        ECDSASDCredential c = ECDSASDCredential.parse(raw);
        c.addProofByProvider(signer, pointers(body, "mandatoryPointers"), signing());
        return Map.of("verifiableCredential", c.serialize());
    }

    private Object derive(JsonNode body) throws Exception {
        if (!SD.equals(suite)) {
            throw new Exception("derive requires a selective-disclosure cryptosuite; this server issues " + suite);
        }
        ECDSASDCredential base = ECDSASDCredential.parse(JSON.writeValueAsBytes(body.path("verifiableCredential")));
        return Map.of("verifiableCredential", base.derive(pointers(body, "selectivePointers")).serialize());
    }

    private Object verify(JsonNode body) throws Exception {
        JSONCredential c = JSONCredential.parseJSONCredential(JSON.writeValueAsBytes(body.path("verifiableCredential")));
        // the W3C vectors name an https issuer and sign with a did:key
        c.verify(options().withAllowNonDidIssuer());
        return Map.of("checks", List.of("proof"), "verified", true);
    }

    private static List<String> pointers(JsonNode body, String name) {
        List<String> out = new ArrayList<>();
        body.path("options").path(name).forEach(n -> out.add(n.asText()));
        return out;
    }
}
