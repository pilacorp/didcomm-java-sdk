package com.pila.examples;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** DI-243: the VC API example issues (201), derives, verifies (200/400) and caps the body. */
class VcApiServerTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static HttpResponse<String> post(String base, String path, String body) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void issueDeriveVerify() throws Exception {
        for (String suite : new String[] {"ecdsa-sd-2023", "ecdsa-rdfc-2019"}) {
            VcApiServer api = new VcApiServer("1".repeat(64), suite);
            var server = api.start(0);
            try {
                String base = "http://127.0.0.1:" + server.getAddress().getPort();
                String credential = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],"
                        + "\"issuer\":\"" + api.issuer + "\",\"credentialSubject\":{\"id\":\"did:example:s\"}}";
                var issued = post(base, "/credentials/issue",
                        "{\"credential\":" + credential + ",\"options\":{\"mandatoryPointers\":[\"/issuer\"]}}");
                assertEquals(201, issued.statusCode(), issued.body());
                JsonNode vc = JSON.readTree(issued.body()).get("verifiableCredential");
                if (suite.equals("ecdsa-sd-2023")) {
                    var derived = post(base, "/credentials/derive", "{\"verifiableCredential\":" + vc
                            + ",\"options\":{\"selectivePointers\":[\"/credentialSubject\"]}}");
                    assertEquals(200, derived.statusCode(), derived.body());
                    vc = JSON.readTree(derived.body()).get("verifiableCredential");
                }
                var ok = post(base, "/credentials/verify", "{\"verifiableCredential\":" + vc + "}");
                assertEquals(200, ok.statusCode(), ok.body());
                var bad = post(base, "/credentials/verify",
                        "{\"verifiableCredential\":" + vc.toString().replace("did:example:s\"", "did:example:x\"") + "}");
                assertEquals(400, bad.statusCode(), bad.body());
                assertEquals(400, post(base, "/credentials/verify", "x".repeat((1 << 20) + 2)).statusCode());
            } finally {
                server.stop(0);
            }
        }
    }

    /** W3C vector shape: an https issuer signed by a did:key is refused unless the caller opts in. */
    @Test
    void nonDidIssuerNeedsTheOptIn_andADidIssuerIsAlwaysBound() throws Exception {
        VcApiServer api = new VcApiServer("1".repeat(64), "ecdsa-rdfc-2019");
        var signer = new com.pila.credential.common.signer.P256SignerProvider("1".repeat(64));
        var resolver = new com.pila.credential.common.verificationmethod.DidKeyP256Resolver();
        String vm = api.issuer + "#" + api.issuer.substring("did:key:".length());
        for (String issuer : new String[] {"https://vc.example/issuers/5678", "did:example:someoneElse"}) {
            var map = new com.pila.credential.common.jsonmap.JSONMap();
            map.put("@context", java.util.List.of("https://www.w3.org/ns/credentials/v2"));
            map.put("type", java.util.List.of("VerifiableCredential"));
            map.put("issuer", issuer);
            map.put("credentialSubject", java.util.Map.of("id", "did:example:s"));
            map.addECDSAProofByProvider(signer, vm, "assertionMethod", null, signer.getPublic());
            var signed = com.pila.credential.vc.JSONCredential.parseJSONCredential(map.toJSON());
            var strict = new com.pila.credential.vc.CredentialOptions().withResolver(resolver);
            assertThrows(Exception.class, () -> signed.verify(strict), issuer);
            var optIn = new com.pila.credential.vc.CredentialOptions().withResolver(resolver).withAllowNonDidIssuer();
            if (issuer.startsWith("https:")) {
                signed.verify(optIn);
            } else {
                assertThrows(Exception.class, () -> signed.verify(optIn), "a DID issuer is always bound");
            }
        }
    }
}
