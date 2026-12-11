package com.pila.credential.common;

import com.pila.credential.common.credentialstatus.CredentialStatus;
import com.pila.credential.common.dto.Proof;
import com.pila.credential.common.jsonmap.JSONMap;
import com.pila.credential.common.jwt.JWTSigner;
import com.pila.credential.common.sdjwt.BuildDisclosuresInput;
import com.pila.credential.common.sdjwt.SDJWT;
import com.pila.credential.common.sdjwt.SDJWTDisclosure;
import com.pila.credential.common.sdjwt.SDJWTReconstruct;
import com.pila.credential.common.sdjwt.SDJWTResult;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.RSASignerProvider;
import com.pila.credential.common.util.Gzip;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.VerificationMethodResolver;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Parity cases of docs/parity/03-common-support.md; expected values come from go-credential-sdk v1.14.1. */
class ParityCommonTest {

    private static Map<String, Object> payload() {
        Map<String, Object> m = new HashMap<>();
        m.put("s", "x");
        m.put("n", null);
        m.put("tags", List.of("x", "y"));
        m.put("a", Map.of("name", "v"));
        return m;
    }

    private static SDJWTResult build(List<String> paths, String decoyPath) throws Exception {
        BuildDisclosuresInput in = new BuildDisclosuresInput();
        in.vc = payload();
        in.selectivePaths = paths;
        in.hashAlgorithm = "";
        in.shuffle = true;
        if (decoyPath != null) {
            BuildDisclosuresInput.DecoyConfig d = new BuildDisclosuresInput.DecoyConfig();
            d.path = decoyPath;
            d.count = 1;
            in.decoys = List.of(d);
        }
        return SDJWTDisclosure.buildDisclosures(in);
    }

    /** CM-001, CM-009, CM-012, CM-015, CM-019 */
    @Test
    void sdJwtPathsLikeGo() throws Exception {
        for (String path : List.of("tags[01]", "tags[+1]", "a..name", " a . name ", "n")) {
            SDJWTResult r = build(List.of(path), null);
            assertEquals("sha-256", r.processedVC.get("_sd_alg"), path);
            Map<String, Object> back = SDJWTReconstruct.reconstruct(r.processedVC, r.disclosures, true);
            assertEquals(payload(), back, path);
        }
        assertThrows(Exception.class, () -> build(List.of("tags[1x]"), null));
    }

    /** CM-026, CM-027 */
    @Test
    void sdJwtDecoyTargets() throws Exception {
        assertThrows(Exception.class, () -> build(List.of(), "s"));
        assertTrue(build(List.of(), "n").processedVC.containsKey("_sd"));
        assertFalse(build(List.of(), "missing").processedVC.containsKey("_sd"));
    }

    /** CM-050, CM-051 */
    @Test
    void sdJwtReconstructSdShapes() throws Exception {
        Map<String, Object> nullSd = new HashMap<>();
        nullSd.put("_sd", null);
        assertThrows(Exception.class, () -> SDJWTReconstruct.reconstruct(nullSd, List.of(), true));
        Map<String, Object> odd = new HashMap<>();
        odd.put("_sd", Arrays.asList(1, null));
        assertEquals(Map.of(), SDJWTReconstruct.reconstruct(odd, List.of(), true));
        assertEquals("jwt~", SDJWT.buildSDJWTPresentation("jwt", List.of(""))); // CM-034
    }

    /** CM-054, CM-097, CM-099: the exact bytes go-ethereum signs. */
    @Test
    void secp256k1SignerBytesMatchGo() throws Exception {
        Vectors v = Vectors.load();
        DefaultSignerProvider signer = new DefaultSignerProvider(Vectors.SECP_KEY);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest("parity".getBytes(StandardCharsets.UTF_8));
        assertEquals(v.get("secpSignature"), Vectors.hex(signer.sign(digest)));
        assertEquals(86, new JWTSigner(signer).signString("a.b").length());
        // SignString does not police the shape (Go); SigningKey.accept does
        assertEquals("AQID", new JWTSigner(d -> new byte[] { 1, 2, 3 }).signString("a.b"));
    }

    /** CM-105, CM-109 */
    @Test
    void signerRefusals() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> new P256SignerProvider("00" + "11".repeat(32)));
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        RSASignerProvider unknown = new RSASignerProvider(g.generateKeyPair().getPrivate(), "HS256");
        assertThrows(IllegalArgumentException.class, () -> unknown.sign(new byte[32]));
    }

    /** CM-112, CM-113 */
    @Test
    void httpResolverPathEscapesLikeGo() throws Exception {
        String[] seen = new String[1];
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", x -> {
            seen[0] = x.getRequestURI().getRawPath();
            byte[] body = "{\"id\":\"did:x:y\"}".getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        server.start();
        try {
            VerificationMethodResolver r = new VerificationMethodResolver(
                    "http://127.0.0.1:" + server.getAddress().getPort());
            r.resolveDocument("did:a:b/c?d#e f%g;h,i@j&k=l+m$n!o*p'q(r)");
            assertEquals("/did:a:b%2Fc%3Fd%23e%20f%25g%3Bh%2Ci@j&k=l+m$n%21o%2Ap%27q%28r%29", seen[0]);
            assertThrows(Exception.class, () -> r.resolveDocument(""));
        } finally {
            server.stop(0);
        }
    }

    /** CM-115, CM-116, CM-117 */
    @Test
    void staticResolverIgnoresUnusableDocuments() throws Exception {
        DIDDocument empty = new DIDDocument();
        StaticDocumentResolver r = new StaticDocumentResolver().register(null).register(empty);
        assertThrows(Exception.class, () -> r.resolveDocument("did:x"));
    }

    /** CM-156, CM-157, CM-160, CM-161 */
    @Test
    void statusListDecodingFailsClosed() throws Exception {
        String list = Gzip.compressToBase64Url(new byte[] { 1 });
        String ok = "{\"data\":{\"credentialSubject\":{\"statusPurpose\":\"revocation\",\"encodedList\":\"" + list
                + "\"}}}";
        assertTrue(check(ok, 0));
        assertFalse(check(ok, 1));
        assertFalse(check("{}", 0));
        for (String bad : List.of("", "[]", "{\"data\":\"x\"}", "{\"data\":{\"credentialSubject\":[]}}",
                "{\"data\":{\"credentialSubject\":{\"statusPurpose\":1}}}")) {
            assertThrows(Exception.class, () -> check(bad, 0), bad);
        }
    }

    private static boolean check(String body, int position) throws Exception {
        return CredentialStatus.fetchAndCheckRevocation("u", position,
                url -> body.getBytes(StandardCharsets.UTF_8));
    }

    // DI-051, DI-056
    /** CM-163 to CM-171 */
    @Test
    void proofModelRoundTrip() throws Exception {
        Map<String, Object> read = new LinkedHashMap<>();
        read.put("type", "DataIntegrityProof");
        read.put("domain", List.of("one"));
        read.put("previousProof", Map.of("odd", true));
        read.put("nonce", null);
        read.put("custom", 1);
        Proof p = JSONMap.parseRawToProof(read);
        p.setCreated("2026-01-01T00:00:00Z");
        p.setType("Changed");
        p.setSignature(new byte[] { 1 });
        Map<String, Object> out = p.toMap();
        assertEquals("one", out.get("domain"));
        assertEquals(Map.of("odd", true), out.get("previousProof"));
        assertEquals("Changed", out.get("type"));
        assertEquals(1, out.get("custom"));
        assertFalse(out.containsKey("nonce"));
        assertFalse(out.containsKey("signature"));
        assertFalse(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(p).contains("signature"));
    }

    /** CM-172 to CM-176 */
    @Test
    void gzipHelpers() throws Exception {
        byte[] data = "xin chào {\"a\":1}".repeat(100).getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(data, Gzip.decompress(Gzip.compress(data)));
        assertArrayEquals(data, Gzip.decompressFromBase64(Gzip.compressToBase64(data)));
        assertArrayEquals(data, Gzip.decompressFromBase64Url(Gzip.compressToBase64Url(data)));
        assertArrayEquals(new byte[0], Gzip.decompress(Gzip.compress(new byte[0])));
        assertThrows(Exception.class, () -> Gzip.decompress(new byte[0]));
        assertThrows(Exception.class, () -> Gzip.decompress(new byte[] { 1, 2, 3 }));
        assertThrows(Exception.class, () -> Gzip.decompressFromBase64(""));
    }
}
