package com.pila.credential.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.pila.credential.common.credentialstatus.CredentialStatus;
import com.pila.credential.common.jwt.JWTSigner;
import com.pila.credential.common.jwt.JWTVerifier;
import com.pila.credential.common.jwt.SigningKey;
import com.pila.credential.common.signer.DefaultSignerProvider;
import com.pila.credential.common.signer.LowS;
import com.pila.credential.common.signer.P256SignerProvider;
import com.pila.credential.common.signer.RSASignerProvider;
import com.pila.credential.common.signer.SignerProvider;
import com.pila.credential.common.util.Gzip;
import com.pila.credential.common.util.Vcdm;
import com.pila.credential.common.verificationmethod.CredentialResolver;
import com.pila.credential.common.verificationmethod.DIDDocument;
import com.pila.credential.common.verificationmethod.JWK;
import com.pila.credential.common.verificationmethod.Multikey;
import com.pila.credential.common.verificationmethod.ResolveVmUrl;
import com.pila.credential.common.verificationmethod.RevocationReasons;
import com.pila.credential.common.verificationmethod.Selector;
import com.pila.credential.common.verificationmethod.StaticDocumentResolver;
import com.pila.credential.common.verificationmethod.VerificationMethodEntry;
import com.pila.credential.common.verificationmethod.VerificationMethodKeyKind;
import com.pila.credential.common.verificationmethod.VerificationMethodMaterial;
import com.pila.credential.common.verificationmethod.VerificationMethodResolver;
import com.pila.credential.common.verificationmethod.VerificationMethods;
import com.pila.credential.jose.Jws;
import com.pila.credential.jose.JwsSigner;
import com.pila.credential.vc.CredentialHelper;
import com.pila.credential.vc.Subject;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.util.BigIntegers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * JWS, JWT verification, signers, DID resolution, key selection and status list cases; expected verdicts and
 * reasons come from running go-credential-sdk v1.14.1.
 */
class CommonKeysGoCasesTest {
    private static final String KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    private static final String DID = "did:x:1";
    private static final String KID = DID + "#key-1";
    private static final BigInteger K1_N = CustomNamedCurves.getByName("secp256k1").getN();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private static String pubHex() {
        return org.bouncycastle.util.encoders.Hex.toHexString(CustomNamedCurves.getByName("secp256k1").getG()
                .multiply(new BigInteger(KEY, 16)).normalize().getEncoded(false));
    }

    private static DIDDocument doc() {
        return VerificationMethods.newDIDDocument(DID, VerificationMethods.newSecp256k1VM(DID, "key-1", pubHex()));
    }

    private static void refused(String reason, Executable e) {
        Exception x = assertThrows(Exception.class, e);
        assertTrue(String.valueOf(x.getMessage()).contains(reason), x.getMessage());
    }

    private static DefaultSignerProvider signer() throws Exception {
        return new DefaultSignerProvider(KEY);
    }

    private static String token(String header, String payload) throws Exception {
        String in = B64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        return in + "." + new JWTSigner(signer()).signString(in);
    }

    private static String header(String typ) {
        return "{\"alg\":\"ES256K\",\"kid\":\"" + KID + "\",\"typ\":\"" + typ + "\"}";
    }

    /** CM-065 to CM-069, CM-073 to CM-087: each line is Go's verdict; "" means accepted. */
    @Test
    void jwtVerdictsMatchGo() throws Exception {
        JWTVerifier v = new JWTVerifier(new StaticDocumentResolver(doc()));
        String iss = "{\"iss\":\"did:x:1\"}";
        List<String[]> cases = new ArrayList<>();
        // CM-065, CM-066
        for (String alg : List.of("\"alg\":\"none\",", "\"alg\":\"HS256\",", "\"alg\":\"RS256\",", "")) {
            cases.add(new String[] {"{" + alg + "\"kid\":\"" + KID + "\"}", iss, "unsupported algorithm"});
        }
        cases.add(new String[] {"null", iss, "unsupported algorithm"});
        cases.add(new String[] {"{\"alg\":\"ES256K\",\"typ\":\"vc+jwt\"}", iss, "kid not found"});
        cases.add(new String[] {"{\"alg\":\"ES256K\",\"kid\":1}", iss, "kid not found"});
        // CM-067, CM-068, CM-069
        cases.add(new String[] {header("vc+jwt"), "{\"iss\":\"did:x:9\"}", "did:x:9"});
        for (String kid : List.of("#key-1", "key-1")) {
            cases.add(new String[] {"{\"alg\":\"ES256K\",\"kid\":\"" + kid + "\",\"typ\":\"vc+jwt\"}", iss,
                    "not found"});
        }
        cases.add(new String[] {"{\"alg\":\"ES256\",\"kid\":\"" + KID + "\",\"typ\":\"vc+jwt\"}", iss,
                "does not match verification method"});
        // CM-073, CM-074
        for (String typ : List.of("vc+jwt", "application/vc+jwt", "vc+sd-jwt", "application/vc+sd-jwt", "vp+jwt",
                "application/vp+jwt")) {
            cases.add(new String[] {header(typ), iss, ""});
        }
        // CM-075, CM-076
        for (String body : List.of("\"vc\":{}", "\"vp\":{}", "\"type\":[\"VerifiableCredential\"]",
                "\"type\":\"VerifiableCredential\"", "\"type\":[\"x\",\"VerifiablePresentation\"]",
                "\"type\":\"VerifiablePresentation\"")) {
            cases.add(new String[] {header("JWT"), "{\"iss\":\"did:x:1\"," + body + "}", ""});
        }
        // CM-077
        for (String typ : List.of("JWT", "")) {
            cases.add(new String[] {header(typ), iss, "cannot determine proofPurpose"});
        }
        cases.add(new String[] {header("JWT"), "null", "cannot determine proofPurpose"});
        // CM-078
        for (String[] c : new String[][] {{"vc+jwt", "\"vp\":{}", "presentation"},
                {"vc+sd-jwt", "\"type\":\"VerifiablePresentation\"", "presentation"},
                {"vp+jwt", "\"vc\":{}", "credential"},
                {"vp+jwt", "\"type\":[\"VerifiableCredential\"]", "credential"}}) {
            cases.add(new String[] {header(c[0]), "{\"iss\":\"did:x:1\"," + c[1] + "}",
                    "but its payload is a " + c[2]});
        }
        // CM-079, CM-080
        cases.add(new String[] {header("JWT"), "{\"iss\":\"did:x:1\",\"vc\":{},\"vp\":{}}", "ambiguous"});
        for (String types : List.of("\"VerifiableCredential\",\"VerifiablePresentation\"",
                "\"VerifiablePresentation\",\"VerifiableCredential\"")) {
            cases.add(new String[] {header("JWT"), "{\"iss\":\"did:x:1\",\"type\":[" + types + "]}", "ambiguous"});
        }
        // CM-081 to CM-086 on a credential
        String[][] vc = {
                {"{'issuer':'did:x:1'}", ""}, {"{'issuer':{'id':'did:x:1'}}", ""},
                {"{'iss':'did:x:1','issuer':'did:x:1'}", ""}, {"{'iss':'did:x:1','issuer':{'id':'did:x:1'}}", ""},
                {"{'iss':'did:x:1','vc':{'issuer':'did:x:1'}}", ""}, {"{'vc':{'issuer':'did:x:1'}}", ""},
                {"{'iss':1,'issuer':'did:x:1'}", ""},
                {"{'iss':'did:x:1','issuer':'did:x:2'}", "does not match issuer"},
                {"{'iss':'did:x:1','issuer':{'id':'did:x:2'}}", "does not match issuer"},
                {"{'iss':'did:x:1','vc':{'issuer':'did:x:2'}}", "does not match issuer"},
                {"{'holder':'did:x:1'}", "both iss and issuer are absent"},
                {"{}", "both iss and issuer are absent"},
                {"{'iss':'did:x:1','issuer':['did:x:1']}", "must be a string or an object"},
                {"{'iss':'did:x:1','issuer':{'name':'a'}}", "must be a string or an object"},
                {"{'iss':'did:x:1','issuer':{'id':1}}", "must be a string or an object"},
                {"{'iss':'did:x:1','vc':{'issuer':{'id':1}}}", "must be a string or an object"},
                {"{'iss':'did:x:1','issuer':null}", "must be a string or an object"},
                {"{'iss':'did:x:1','issuer':''}", "must be a string or an object"},
                {"{'iss':'did:x:1','Issuer':'did:x:2'}", "only by case"},
                {"{'iss':'did:x:1','ISSUER':'did:x:2'}", "only by case"},
                {"{'iss':'did:x:1','vc':{'Issuer':'did:x:2'}}", "only by case"},
                {"{'iss':'did:x:1','iſsuer':'did:x:2'}", "only by case"}}; // CM-087
        for (String[] c : vc) {
            cases.add(new String[] {header("vc+jwt"), c[0].replace('\'', '"'), c[1]});
        }
        // CM-081 to CM-086 on a presentation
        String[][] vp = {
                {"{'holder':'did:x:1'}", ""}, {"{'holder':{'id':'did:x:1'}}", ""},
                {"{'iss':'did:x:1','holder':'did:x:2'}", "does not match holder"},
                {"{'issuer':'did:x:1'}", "both iss and holder are absent"},
                {"{'iss':'did:x:1','Holder':'did:x:2'}", "only by case"},
                {"{'iss':'did:x:1','HOLDER':'did:x:2'}", "only by case"},
                {"{'iss':'did:x:1','holder':[]}", "must be a string or an object"}};
        for (String[] c : vp) {
            cases.add(new String[] {header("vp+jwt"), c[0].replace('\'', '"'), c[1]});
        }
        for (String[] c : cases) {
            String t = token(c[0], c[1]);
            if (c[2].isEmpty()) {
                assertDoesNotThrow(() -> v.verifyJWT(t), c[0] + c[1]);
            } else {
                refused(c[2], () -> v.verifyJWT(t));
            }
        }
        // Go's Unmarshal does not skip a byte order mark
        String bom = token(header("vc+jwt"), "﻿" + iss);
        assertThrows(Exception.class, () -> v.verifyJWT(bom));
    }

    /** CM-067, CM-070, CM-071, CM-095 */
    @Test
    void jwtSignatureResolverAndPurpose() throws Exception {
        String t = token(header("vc+jwt"), "{\"iss\":\"did:x:1\"}");
        refused("resolver is not configured", () -> new JWTVerifier((CredentialResolver) null).verifyJWT(t));
        JWTVerifier v = new JWTVerifier(new StaticDocumentResolver(doc()));
        String input = t.substring(0, t.lastIndexOf('.') + 1);
        byte[] sig = Base64.getUrlDecoder().decode(t.substring(input.length()));
        byte[] high = sig.clone();
        System.arraycopy(BigIntegers.asUnsignedByteArray(32, K1_N.subtract(new BigInteger(1, sig, 32, 32))), 0,
                high, 32, 32);
        assertFalse(Arrays.equals(sig, high));
        assertDoesNotThrow(() -> v.verifyJWT(input + B64.encodeToString(high)));
        for (int n : new int[] {0, 63, 65}) {
            refused("invalid signature length",
                    () -> v.verifyJWT(input + B64.encodeToString(Arrays.copyOf(sig, n))));
        }
        DIDDocument narrow = doc();
        narrow.setAssertionMethod(List.of("#key-1"));
        narrow.setAuthentication(List.of());
        JWTVerifier n = new JWTVerifier(new StaticDocumentResolver(narrow));
        assertDoesNotThrow(() -> n.verifyJWT(t));
        String vp = token(header("vp+jwt"), "{\"iss\":\"did:x:1\"}");
        refused("not granted purpose 'authentication'", () -> n.verifyJWT(vp));
    }

    /** CM-096 */
    @Test
    void expiryBoundaryIsExclusive() throws Exception {
        long now = java.time.Instant.now().getEpochSecond();
        refused("expired", () -> Vcdm.checkTimeClaims(Map.of("exp", now), 0));
        refused("expired", () -> Vcdm.checkTimeClaims(Map.of("exp", now - 60), 60_000));
        Vcdm.checkTimeClaims(Map.of("exp", now + 60), 0);
        Vcdm.checkTimeClaims(Map.of("exp", now - 60), 120_000);
    }

    /** CM-055 to CM-063 */
    @Test
    void jwsSigningAndAcceptance() throws Exception {
        byte[] digestKept = new byte[64];
        Arrays.fill(digestKept, (byte) 7);
        assertEquals(B64.encodeToString(digestKept), new JWTSigner(d -> digestKept).signString("a.b"));
        // CM-055: a provider returning 64 bytes verifies as ES256K
        String in = B64.encodeToString(header("vc+jwt").getBytes()) + "."
                + B64.encodeToString("{\"iss\":\"did:x:1\"}".getBytes());
        DefaultSignerProvider real = signer();
        String sig64 = new JWTSigner(d -> Arrays.copyOf(real.sign(d), 64)).signString(in);
        new JWTVerifier(new StaticDocumentResolver(doc())).verifyJWT(in + "." + sig64);
        // CM-056
        refused("cannot be null", () -> new JWTSigner((SignerProvider) null));
        refused("hsm down", () -> new JWTSigner(d -> {
            throw new Exception("hsm down");
        }).signString("a.b"));
        // CM-057, CM-058
        SigningKey key = SigningKey.resolve(DID, "assertionMethod", "", new StaticDocumentResolver(doc()));
        assertEquals("ES256K", key.alg()); // CM-062
        byte[] sha = java.security.MessageDigest.getInstance("SHA-256").digest(in.getBytes());
        byte[] rsv = real.sign(sha);
        assertEquals(65, rsv.length);
        assertEquals(sig64, key.accept(in, Arrays.copyOf(rsv, 64)));
        assertEquals(sig64, key.accept(in, rsv));
        // CM-059
        byte[] other = new DefaultSignerProvider("22".repeat(32)).sign(sha);
        refused("does not verify against verification method", () -> key.accept(in, other));
        refused("does not verify against verification method", () -> key.accept(in + "x", rsv));
        // CM-060
        for (int n : new int[] {32, 63, 72, 256}) {
            refused("got " + n + " bytes", () -> key.accept(in, new byte[n]));
        }
        // CM-061
        assertEquals(B64.encodeToString(Arrays.copyOf(other, 64)), SigningKey.NONE.accept("zzz", other));
        refused("got 63 bytes", () -> SigningKey.NONE.accept("zzz", new byte[63]));
        // CM-062
        ECPublicKey p256 = (ECPublicKey) new P256SignerProvider("05").getPublic();
        assertEquals("ES256", SigningKey.resolve(DID, "assertionMethod", "", new StaticDocumentResolver(
                VerificationMethods.newDIDDocument(DID, VerificationMethods.newP256VM(DID, "key-1", p256)))).alg());
        DIDDocument rsa = VerificationMethods.newDIDDocument(DID,
                VerificationMethods.newRSAVM(DID, "key-1", (RSAPublicKey) rsa().getPublic()));
        refused("not supported for JWT",
                () -> SigningKey.resolve(DID, "assertionMethod", "", new StaticDocumentResolver(rsa)));
        // CM-063
        for (String bad : List.of("zz", " " + KEY, KEY.substring(0, 62) + "  ", "4c", "0X" + KEY)) {
            assertThrows(IllegalArgumentException.class, () -> new JWTSigner(bad), bad);
        }
    }

    private static java.security.KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    /** CM-098, CM-101, CM-102, CM-103, CM-104, CM-106, CM-110 */
    @Test
    void signerProviders() throws Exception {
        for (int n : new int[] {0, 31, 33}) {
            refused("32 bytes", () -> signer().sign(new byte[n]));
        }
        BigInteger n = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
        BigInteger half = n.shiftRight(1);
        assertEquals(BigInteger.ONE, LowS.normalize(n, BigInteger.ONE));
        assertEquals(half, LowS.normalize(n, half));
        assertEquals(n.subtract(half.add(BigInteger.ONE)), LowS.normalize(n, half.add(BigInteger.ONE)));
        assertEquals(BigInteger.ONE, LowS.normalize(n, n.subtract(BigInteger.ONE)));
        // CM-102
        P256SignerProvider p = new P256SignerProvider("05");
        String jws = Jws.sign(JwsSigner.digest("ES256", p::sign), p.getPublic(), Map.of(), "hi".getBytes());
        assertEquals("ES256", Jws.verify(jws, p.getPublic(), List.of("ES256")).header().alg());
        // CM-103, CM-110
        refused("nil", () -> new P256SignerProvider((java.security.PrivateKey) null));
        refused("nil", () -> new RSASignerProvider(null));
        refused("nil", () -> RSASignerProvider.fromFunc(null, "RS256"));
        // Go's crypto/rsa refuses to sign with a key under 1024 bits, and both SDKs refuse to verify one
        java.security.KeyPairGenerator weak = java.security.KeyPairGenerator.getInstance("RSA");
        weak.initialize(512);
        java.security.PrivateKey weakKey = weak.generateKeyPair().getPrivate();
        assertThrows(IllegalArgumentException.class, () -> new RSASignerProvider(weakKey));
        weak.initialize(1024);
        assertEquals("RS256", new RSASignerProvider(weak.generateKeyPair().getPrivate()).algorithm());
        // CM-104: "0x" optional, a short scalar is left padded; Go refuses odd length, "0X" and white space
        String full = "00".repeat(31) + "05";
        for (String ok : List.of("05", "0x05", full)) {
            assertEquals(p.getPublic(), new P256SignerProvider(ok).getPublic(), ok);
        }
        for (String bad : List.of("5", "0X05", " 05", "05 ", "0x", "zz")) {
            assertThrows(Exception.class, () -> new P256SignerProvider(bad), bad);
        }
        // CM-106: the callback's output is returned as is, high s included
        byte[] raw = new byte[64];
        Arrays.fill(raw, (byte) 0xff);
        P256SignerProvider fn = P256SignerProvider.fromFunc(d -> raw);
        assertArrayEquals(raw, fn.sign(new byte[32]));
    }

    private static HttpServer serve(String body, List<String> seen) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", x -> {
            seen.add(x.getRequestURI().toString());
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, b.length);
            x.getResponseBody().write(b);
            x.close();
        });
        server.start();
        return server;
    }

    private static long seconds(Executable call) {
        long start = System.nanoTime();
        assertThrows(Exception.class, call);
        return (System.nanoTime() - start) / 1_000_000_000L;
    }

    /** CM-114, CM-162: client override and null override, and the 10 s default against a silent server. */
    @Test
    void httpClientDefaultsAndOverride() throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve("{\"id\":\"did:x:1\"}", seen);
        HttpServer list = serve("{\"data\":{\"credentialSubject\":{\"statusPurpose\":\"revocation\",\"encodedList\":\""
                + Gzip.compressToBase64Url(new byte[] {1}) + "\"}}}", seen);
        try (ServerSocket silent = new ServerSocket(0)) {
            HttpClient viaProxy = HttpClient.newBuilder()
                    .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", server.getAddress().getPort())))
                    .build();
            assertEquals(DID, new VerificationMethodResolver("http://resolver.invalid")
                    .withHttpClient(viaProxy).resolveDocument(DID).getId());
            assertEquals("http://resolver.invalid/did:x:1", seen.get(0));
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            assertEquals(DID, new VerificationMethodResolver(base).withHttpClient(null).resolveDocument(DID).getId());

            boolean[] used = new boolean[1];
            assertThrows(Exception.class, () -> CredentialStatus.fetchAndCheckRevocation("u", 0, url -> {
                used[0] = true;
                return "{}x".getBytes(); // Go's Unmarshal refuses trailing data
            }));
            assertTrue(used[0]);
            assertTrue(CredentialStatus.fetchAndCheckRevocation(
                    "http://127.0.0.1:" + list.getAddress().getPort(), 0, null));

            String hang = "http://127.0.0.1:" + silent.getLocalPort();
            CompletableFuture<Long> status = CompletableFuture.supplyAsync(
                    () -> seconds(() -> CredentialStatus.fetchAndCheckRevocation(hang, 0, null)));
            long resolver = seconds(() -> new VerificationMethodResolver(hang).resolveDocument(DID));
            assertTrue(resolver >= 9 && resolver <= 20, "resolver " + resolver);
            long s = status.join();
            assertTrue(s >= 9 && s <= 20, "status " + s);
        } finally {
            server.stop(0);
            list.stop(0);
        }
        // Go's Unmarshal refuses anything after the document
        HttpServer trailing = serve("{\"id\":\"did:x:1\"} x", seen);
        try {
            refused("unmarshal", () -> new VerificationMethodResolver(
                    "http://127.0.0.1:" + trailing.getAddress().getPort()).resolveDocument(DID));
        } finally {
            trailing.stop(0);
        }
    }

    /** CM-118, CM-119, CM-120, CM-121, CM-122 */
    @Test
    void staticResolverAndBuilders() throws Exception {
        StaticDocumentResolver r = new StaticDocumentResolver(doc());
        java.util.stream.IntStream.range(0, 2000).parallel().forEach(i -> {
            DIDDocument d = doc();
            d.setId("did:x:" + (i + 2));
            r.register(d);
            assertDoesNotThrow(() -> r.resolveDocument(d.getId()));
            assertDoesNotThrow(() -> r.resolveDocument(DID));
        });
        DIDDocument two = VerificationMethods.newDIDDocument(DID, VerificationMethods.newSecp256k1VM(DID, "a", "02"),
                VerificationMethods.newSecp256k1VM(DID, "b", "03"));
        assertEquals(List.of(DID + "#a", DID + "#b"), two.getAssertionMethod());
        assertEquals(List.of(DID + "#a", DID + "#b"), two.getAuthentication());
        assertEquals("EcdsaSecp256k1VerificationKey2019", two.getVerificationMethod().get(0).getType());
        assertEquals("02", two.getVerificationMethod().get(0).getPublicKeyHex());
        ECPublicKey p256 = (ECPublicKey) new P256SignerProvider("05").getPublic();
        VerificationMethodEntry jwk = VerificationMethods.newP256VM(DID, "k", p256);
        assertEquals("JsonWebKey2020", jwk.getType());
        assertEquals("EC", jwk.getPublicKeyJwk().getKty());
        assertEquals("P-256", jwk.getPublicKeyJwk().getCrv());
        refused("non-nil", () -> VerificationMethods.newP256VM(DID, "k", null));
        refused("P-256", () -> VerificationMethods.newP256MultikeyVM(DID, "k", null));
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
        ECPublicKey p384 = (ECPublicKey) g.generateKeyPair().getPublic();
        refused("P-256", () -> VerificationMethods.newP256VM(DID, "k", p384));
        refused("P-256", () -> VerificationMethods.newP256MultikeyVM(DID, "k", p384));
        assertEquals("Multikey", VerificationMethods.newP256MultikeyVM(DID, "k", p256).getType());
    }

    private static DIDDocument keys(String... fragments) {
        VerificationMethodEntry[] vms = Arrays.stream(fragments)
                .map(f -> VerificationMethods.newSecp256k1VM(DID, f, pubHex()))
                .toArray(VerificationMethodEntry[]::new);
        return VerificationMethods.newDIDDocument(DID, vms);
    }

    private static String signing(DIDDocument d, String pin) throws Exception {
        return ResolveVmUrl.resolveSigningVM(DID, "assertionMethod", pin, x -> d).url();
    }

    /** CM-123, CM-125 to CM-129, CM-131, CM-132, CM-134, CM-135, CM-138, CM-139 */
    @Test
    void signingKeySelection() throws Exception {
        assertEquals("did:other:2#k", ResolveVmUrl.normalizeVerificationMethodURL(DID, "did:other:2#k"));
        assertEquals("did:a", VerificationMethodMaterial.didFromVerificationMethodURL("did:a#b#c")); // CM-124
        // CM-125
        assertEquals(KID, VerificationMethodMaterial.findVerificationMethod(doc(), KID).getId());
        refused("not found", () -> VerificationMethodMaterial.findVerificationMethod(doc(), "#key-1"));
        refused("verification method is empty", () -> VerificationMethodMaterial.findVerificationMethod(doc(), ""));
        refused("did document is nil",
                () -> VerificationMethodMaterial.findVerificationMethod((DIDDocument) null, KID));
        // CM-126: the only method is taken, then checked
        DIDDocument one = keys("solo");
        assertEquals(DID + "#solo", signing(one, ""));
        one.setAssertionMethod(List.of());
        refused("not granted purpose", () -> signing(one, ""));
        one.getVerificationMethod().get(0).setRevoked("2026-01-01T00:00:00Z");
        refused("was revoked at", () -> signing(one, ""));
        // CM-127, CM-128, CM-129
        DIDDocument many = keys("key-9", "key-10", "key-2");
        assertEquals(DID + "#key-10", signing(many, ""));
        many.getVerificationMethod().get(1).setRevoked("2026-01-01T00:00:00Z");
        assertEquals(DID + "#key-9", signing(many, ""));
        many.getVerificationMethod().forEach(vm -> vm.setRevoked("2026-01-01T00:00:00Z"));
        refused("no active verification method", () -> signing(many, ""));
        // CM-131
        DIDDocument empty = keys("key-1", "key-2");
        empty.setAssertionMethod(List.of());
        refused("no verification methods listed", () -> signing(empty, ""));
        refused("unsupported purpose", () -> Selector.selectLatestActiveVMForPurpose(keys("a"), "keyAgreement"));
        // CM-132: a revocation dated in the future still blocks signing
        DIDDocument future = keys("key-1");
        future.getVerificationMethod().get(0).setRevoked("2999-01-01T00:00:00Z");
        refused("was revoked at 2999-01-01T00:00:00Z", () -> signing(future, "key-1"));
        // CM-134
        List<String> asked = new ArrayList<>();
        DIDDocument other = VerificationMethods.newDIDDocument("did:other:2",
                VerificationMethods.newSecp256k1VM("did:other:2", "k", pubHex()));
        assertEquals("did:other:2#k", ResolveVmUrl.resolveSigningVM(DID, "assertionMethod", "did:other:2#k", x -> {
            asked.add(x);
            return other;
        }).url());
        assertEquals(List.of("did:other:2"), asked);
        // CM-135
        refused("resolver is not configured", () -> ResolveVmUrl.resolveVerificationMethodURLForKey(DID,
                "assertionMethod", VerificationMethodKeyKind.SECP256K1, null));
        // CM-138
        refused("did document is nil", () -> Selector.selectDefaultSigningVM(null, "assertionMethod"));
        refused("did document is nil", () -> Selector.ensureVMAuthorizedForPurpose(null, KID, "assertionMethod"));
        refused("did document is nil", () -> Selector.selectLatestActiveVMForPurpose(null, "assertionMethod"));
        refused("did document is nil", () -> Selector.selectVMForPurpose(null, "assertionMethod", "k"));
        assertFalse(VerificationMethodKeyKind.vmIsP256(null));
        assertFalse(VerificationMethodKeyKind.vmIsSecp256k1(null));
        assertEquals(VerificationMethodKeyKind.UNKNOWN, VerificationMethodKeyKind.fromEntry(null));
        refused("verification method is nil", () -> VerificationMethodMaterial.ecPublicKeyFromEntry(null));
        // CM-139
        assertTrue(RevocationReasons.isHardRevocationReason("keyCompromise"));
        for (String soft : Arrays.asList("superseded", "KeyCompromise", "", null)) {
            assertFalse(RevocationReasons.isHardRevocationReason(soft));
        }
    }

    private static JWK jwk(String kty, String crv, String x, String y) {
        JWK j = new JWK();
        j.setKty(kty);
        j.setCrv(crv);
        j.setX(x);
        j.setY(y);
        return j;
    }

    /** CM-140, CM-141, CM-143, CM-144, CM-146, CM-149 to CM-153, CM-155 */
    @Test
    void keyMaterial() throws Exception {
        byte[] point = org.bouncycastle.util.encoders.Hex.decode(pubHex());
        String x = B64.encodeToString(Arrays.copyOfRange(point, 1, 33));
        String y = B64.encodeToString(Arrays.copyOfRange(point, 33, 65));
        // CM-144, CM-150
        var fromHex = VerificationMethodMaterial.secp256k1PubFromHex(pubHex());
        assertEquals(fromHex, VerificationMethodMaterial.ecPubFromJwk(jwk("EC", "secp256k1", x, y)));
        assertEquals(fromHex, VerificationMethodMaterial.secp256k1PubFromHex("0x" + pubHex()));
        String compressed = ((point[64] & 1) == 0 ? "02" : "03") + pubHex().substring(2, 66);
        assertEquals(fromHex, VerificationMethodMaterial.secp256k1PubFromHex(compressed));
        // CM-140: the type string is ignored
        VerificationMethodEntry vm = new VerificationMethodEntry();
        vm.setType("RsaVerificationKey2018");
        vm.setPublicKeyJwk(jwk("EC", "secp256k1", x, y));
        assertEquals(VerificationMethodKeyKind.SECP256K1, VerificationMethodKeyKind.fromEntry(vm));
        vm.setPublicKeyJwk(jwk("RSA", null, null, null));
        assertEquals(VerificationMethodKeyKind.RSA, VerificationMethodKeyKind.fromEntry(vm));
        // CM-141
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
        var w = ((ECPublicKey) g.generateKeyPair().getPublic()).getW();
        JWK p384 = jwk("EC", "P-384", B64.encodeToString(BigIntegers.asUnsignedByteArray(48, w.getAffineX())),
                B64.encodeToString(BigIntegers.asUnsignedByteArray(48, w.getAffineY())));
        assertEquals(w, ((ECPublicKey) VerificationMethodMaterial.ecPubFromJwk(p384)).getW());
        vm.setPublicKeyJwk(p384);
        assertEquals(VerificationMethodKeyKind.UNKNOWN, VerificationMethodKeyKind.fromEntry(vm));
        // CM-143, CM-146
        refused("no public key material",
                () -> VerificationMethodMaterial.ecPublicKeyFromEntry(new VerificationMethodEntry()));
        refused("jwk is nil", () -> VerificationMethodMaterial.ecPubFromJwk(null));
        // CM-149
        refused("jwk is nil", () -> VerificationMethodMaterial.rsaPubKeyFromJwk(null));
        refused("unsupported key type", () -> VerificationMethodMaterial.rsaPubKeyFromJwk(jwk("EC", null, null, null)));
        JWK rsa = jwk("RSA", null, null, null);
        rsa.setE("AQAB");
        refused("missing n or e", () -> VerificationMethodMaterial.rsaPubKeyFromJwk(rsa));
        for (String bad : List.of("***", "AQ==")) {
            rsa.setN(bad);
            refused("failed to decode n", () -> VerificationMethodMaterial.rsaPubKeyFromJwk(rsa));
        }
        // CM-151
        for (String bad : List.of("02" + pubHex().substring(2), "05" + pubHex().substring(2),
                "04" + compressed.substring(2), compressed.substring(2), "abc", "zz")) {
            assertThrows(Exception.class, () -> VerificationMethodMaterial.secp256k1PubFromHex(bad), bad);
        }
        // CM-152
        ECPublicKey p256 = (ECPublicKey) new P256SignerProvider("05").getPublic();
        String mb = Multikey.encodePublicKey(p256);
        assertEquals(p256.getW(), ((ECPublicKey) Multikey.decodeEc(mb).toPublicKey()).getW());
        assertEquals(p256.getW(), ((ECPublicKey) VerificationMethodMaterial.ecPubFromJwk(
                VerificationMethods.newP256VM(DID, "k", p256).getPublicKeyJwk())).getW());
        // CM-153: ed25519-pub (0xed01) and secp256k1-pub (0xe701)
        for (int first : new int[] {0xed, 0xe7}) {
            byte[] raw = new byte[34];
            raw[0] = (byte) first;
            raw[1] = 1;
            refused("unsupported multicodec prefix", () -> Multikey.decodeEc(Multikey.encodeMultibaseKey(raw)));
        }
        // CM-155
        byte[] pub = new byte[34];
        pub[0] = (byte) 0x80;
        pub[1] = 0x24;
        pub[33] = 5;
        refused("not a p256-priv", () -> Multikey.decodeP256PrivMultibase(Multikey.encodeMultibaseKey(pub)));
    }

    /** CM-158, CM-159: Go's gzip reader refuses anything after the last member and ignores CR/LF in base64. */
    @Test
    void statusListDecoding() throws Exception {
        byte[] one = Gzip.compress(new byte[] {1});
        String list = B64.encodeToString(one);
        assertTrue(CredentialStatus.isRevoked(0, "revocation", list));
        assertTrue(CredentialStatus.isRevoked(0, "revocation", list.substring(0, 4) + "\r\n" + list.substring(4)));
        assertFalse(CredentialStatus.isRevoked(7, "revocation", list));
        for (int position : new int[] {-1, 8, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            refused("out of range", () -> CredentialStatus.isRevoked(position, "revocation", list));
        }
        // two members are one stream
        byte[] two = Arrays.copyOf(one, one.length * 2);
        System.arraycopy(one, 0, two, one.length, one.length);
        assertTrue(CredentialStatus.isRevoked(8, "revocation", B64.encodeToString(two)));
        byte[] badCrc = one.clone();
        badCrc[badCrc.length - 5] ^= 1;
        for (byte[] bad : List.of(new byte[0], new byte[] {1, 2, 3}, badCrc, Arrays.copyOf(one, one.length - 1),
                Arrays.copyOf(one, 5), Arrays.copyOf(one, one.length + 3), Arrays.copyOf(one, one.length + 20))) {
            assertThrows(Exception.class, () -> CredentialStatus.isRevoked(0, "revocation", B64.encodeToString(bad)),
                    Arrays.toString(bad));
        }
        for (String bad : List.of(list + "=", "+/+/")) {
            assertThrows(IllegalArgumentException.class, () -> CredentialStatus.isRevoked(0, "revocation", bad), bad);
        }
    }

    /** CM-179 */
    @Test
    void typedSubjectIdWinsOverCustomField() {
        Subject s = new Subject();
        s.setId("did:typed");
        s.setCustomFields(new java.util.HashMap<>(Map.of("id", "did:custom", "n", 1)));
        assertEquals(Map.of("id", "did:typed", "n", 1), new java.util.HashMap<>(CredentialHelper.serializeSubject(s)));
    }
}
