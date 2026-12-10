package com.pila.credential.common.verificationmethod;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;

/**
 * HTTP-backed DID document resolver.
 */
public class VerificationMethodResolver implements CredentialResolver {
    private final String baseURL;
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final int HTTP_TIMEOUT_MS = 10000;
    private static final java.net.http.HttpClient DEFAULT_HTTP = java.net.http.HttpClient.newBuilder()
            .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
            .connectTimeout(java.time.Duration.ofMillis(HTTP_TIMEOUT_MS)).build();

    private java.net.http.HttpClient httpClient;

    public VerificationMethodResolver(String baseURL) {
        this.baseURL = baseURL;
    }

    /** Uses the given client for DID lookups (Go {@code WithHTTPClient}); default is {@link HttpURLConnection}. */
    public VerificationMethodResolver withHttpClient(java.net.http.HttpClient client) {
        if (client != null) {
            com.pila.credential.common.util.BoundedHttp.requireNoRedirects(client); // redirects are followed here, counted
        }
        this.httpClient = client;
        return this;
    }

    public String getDefaultPublicKey(String issuer) throws Exception {
        return getDefaultPublicKeyHex(issuer);
    }

    public String getPublicKey(String verificationMethodURL) throws Exception {
        return VerificationMethodMaterial.getPublicKeyHex(this, verificationMethodURL);
    }

    public VerificationMethodEntry resolveAssertionMethod(String issuerDid, String verificationMethodKey)
            throws Exception {
        DIDDocument doc = resolveDocument(issuerDid);
        String fragment = (verificationMethodKey == null || verificationMethodKey.isBlank()) ? "key-1"
                : verificationMethodKey;
        String target = issuerDid + "#" + fragment;
        if (doc.getVerificationMethod() != null) {
            for (VerificationMethodEntry vm : doc.getVerificationMethod()) {
                if (target.equals(vm.getId())) {
                    return vm;
                }
            }
        }
        throw new Exception("verification method '" + target + "' not found for issuer " + issuerDid);
    }

    @Override
    public DIDDocument resolveDocument(String did) throws Exception {
        if (did == null || did.isEmpty()) {
            throw new Exception("did is empty");
        }
        String apiURL = baseURL + "/" + pathEscape(did);

        URI uri = new URI(apiURL);
        String scheme = uri.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            throw new Exception("DID resolver URL must use http or https: " + apiURL);
        }
        if (uri.getHost() == null || uri.getHost().isEmpty()) {
            throw new Exception("DID resolver URL must include a host: " + apiURL);
        }

        // Go's http.Client{Timeout: 10s} bounds the whole exchange, body included, and follows up to 10 redirects
        // (the 10th stops it). No size cap: Go reads the whole body.
        com.pila.credential.common.util.BoundedHttp.Response resp = com.pila.credential.common.util.BoundedHttp.get(
                httpClient != null ? httpClient : DEFAULT_HTTP, uri, java.util.Map.of(),
                java.time.Duration.ofMillis(HTTP_TIMEOUT_MS), 9, Integer.MAX_VALUE, null);
        if (resp.status() != 200) {
            throw new Exception("DID resolver API returned non-200 status: " + resp.status());
        }
        String body = new String(resp.body(), StandardCharsets.UTF_8);

        DIDDocument doc;
        try {
            doc = objectMapper.readerFor(DIDDocument.class)
                    .with(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readValue(body);
        } catch (Exception e) {
            throw new Exception("failed to unmarshal DID document JSON: " + e.getMessage(), e);
        }
        // Go decodes revoked into a *time.Time, so one malformed value fails the whole document.
        if (doc != null && doc.getVerificationMethod() != null) {
            for (VerificationMethodEntry vm : doc.getVerificationMethod()) {
                if (vm.getRevoked() != null) {
                    try {
                        com.pila.credential.common.util.Rfc3339.parse(vm.getRevoked());
                    } catch (java.time.format.DateTimeParseException e) {
                        throw new Exception("failed to unmarshal DID document JSON: revoked is not RFC 3339", e);
                    }
                }
            }
        }
        return doc;
    }

    /** Go {@code url.PathEscape}: ':' and the other pchar delimiters stay; '/', '?', '#', ';' and ',' do not. */
    static String pathEscape(String s) {
        StringBuilder out = new StringBuilder();
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xff);
            if (c < 128 && (Character.isLetterOrDigit(c) || "-_.~$&+=:@".indexOf(c) >= 0)) {
                out.append(c);
            } else {
                out.append(String.format("%%%02X", b & 0xff));
            }
        }
        return out.toString();
    }

    public boolean checkVerificationMethod(String privateKey, String verificationMethod) throws Exception {
        throw new Exception("not implemented");
    }
}
