package com.pila.credential.common.ecdsasd;

import static org.junit.jupiter.api.Assertions.*;

import com.pila.credential.common.crypto.Crypto;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.verificationmethod.VerificationMethodMaterial;
import com.pila.credential.common.verificationmethod.VerificationMethodResolver;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

class ReviewDec4Test {
    // DI-225, DI-226
    /** Go VerifyECDSA: a secp256k1 issuer's 65-byte R||S||V base signature is accepted, the recovery byte dropped. */
    @Test
    void sixtyFiveByteBaseSignatureIsAccepted() throws Exception {
        String priv = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        byte[] digest = MessageDigest.getInstance("SHA-256").digest("base".getBytes());
        byte[] sig65 = new DefaultSignerProvider(priv).sign(digest);
        assertEquals(65, sig65.length); // go-ethereum's R||S||V
        var d = new java.math.BigInteger(priv, 16);
        var g = org.bouncycastle.asn1.sec.SECNamedCurves.getByName("secp256k1").getG().multiply(d);
        var pub = VerificationMethodMaterial.secp256k1PubFromHex(org.bouncycastle.util.encoders.Hex.toHexString(g.getEncoded(true)));
        assertTrue(Crypto.verifyEcdsaSd(pub, digest, sig65));
        assertTrue(Crypto.verifyEcdsaSd(pub, digest, java.util.Arrays.copyOf(sig65, 64)));
        assertFalse(Crypto.verifyEcdsaRaw(pub, digest, sig65)); // the plain verifier stays exact
        assertFalse(Crypto.verifyP256(pub, digest, sig65)); // so does VerifyP256: 64 bytes only
        var rsa = java.security.KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        var rsaPub = (java.security.interfaces.RSAPublicKey) rsa.generateKeyPair().getPublic();
        var unknown = org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> Crypto.verifyRsaJws("HS256", rsaPub, digest, new byte[256]));
        assertTrue(unknown.getMessage().contains("HS256"), unknown.getMessage());
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> Crypto.verifyRsaJws("RS256", null, digest, new byte[256]));
        assertFalse(Crypto.verifyEcdsaSd(pub, digest, java.util.Arrays.copyOf(sig65, 66)));
        sig65[3] ^= 1;
        assertFalse(Crypto.verifyEcdsaSd(pub, digest, sig65));
    }

    /** Go parsePointer keeps empty tokens: "/" is the member named "", "/a//b" is a, "", b. */
    @Test
    void emptyPointerTokensAreKept() throws Exception {
        assertEquals(List.of(""), Pointer.parsePointer("/"));
        assertEquals(List.of("a", "", "b"), Pointer.parsePointer("/a//b"));
        assertEquals(List.of(), Pointer.parsePointer(""));
        assertEquals(List.of("a", 0, "b~c", "d/e"), Pointer.parsePointer("/a/0/b~0c/d~1e"));
        Map<String, Object> inner = new LinkedHashMap<>(Map.of("x", 1, "y", 2));
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("", new LinkedHashMap<>(Map.of("k", "v", "z", "w")));
        doc.put("a", new LinkedHashMap<>(Map.of("", inner)));
        assertDoesNotThrow(() -> Pointer.checkPointers(doc, List.of("/", "/a//x")));
        Object sel = Pointer.selectJsonLd(doc, List.of("/a//x")).get("a");
        assertEquals(Map.of("", Map.of("x", 1)), sel);
        assertThrows(Exception.class, () -> Pointer.checkPointers(doc, List.of("/a//missing")));
    }

    /** Go reads the whole DID document under the 10 s timeout: no size cap (owner decision, like the schema fetch). */
    @Test
    void didResolverReadsABodyOverFourMiB() throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            ex.sendResponseHeaders(200, 0);
            byte[] chunk = new byte[1 << 20];
            java.util.Arrays.fill(chunk, (byte) 'x');
            try (var out = ex.getResponseBody()) {
                out.write("{\"id\":\"did:example:a\",\"pad\":\"".getBytes());
                for (int i = 0; i < 6; i++) out.write(chunk); // more than the old 4 MiB bound
                out.write("\"}".getBytes());
            } catch (java.io.IOException ignored) {
                // the client gave up
            }
        });
        s.start();
        try {
            var r = new VerificationMethodResolver("http://127.0.0.1:" + s.getAddress().getPort());
            assertEquals("did:example:a", r.resolveDocument("did:example:a").getId());
        } finally {
            s.stop(0);
        }
    }

    /** Go decodes revoked into a *time.Time: one malformed value fails the whole document, not just its own method. */
    @Test
    void aMalformedRevokedFailsTheWholeDidDocument() throws Exception {
        String[] body = {"{\"id\":\"did:example:a\",\"verificationMethod\":[{\"id\":\"did:example:a#key-1\",\"revoked\":\"\"},"
                + "{\"id\":\"did:example:a#key-2\"}]}"};
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            byte[] b = body[0].getBytes();
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        s.start();
        try {
            var r = new VerificationMethodResolver("http://127.0.0.1:" + s.getAddress().getPort());
            assertTrue(assertThrows(Exception.class, () -> r.resolveDocument("did:example:a")).getMessage().contains("unmarshal"));
            body[0] = body[0].replace("\"revoked\":\"\"", "\"revoked\":\"2024-01-02T03:04:05Z\"");
            assertEquals(2, r.resolveDocument("did:example:a").getVerificationMethod().size());
        } finally {
            s.stop(0);
        }
    }
}
