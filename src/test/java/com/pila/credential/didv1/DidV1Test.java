package com.pila.credential.didv1;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.didv2.Hex;
import com.pila.credential.didv2.Keccak256;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** DID v1 parity. Expected hashes were produced by go-credential-sdk v1.14.1 (module did). */
class DidV1Test {
    private static final String KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static String hashFor(Object type) throws Exception {
        Map<String, Object> md = new LinkedHashMap<>();
        md.put("type", type);
        return new DIDGenerator().reGenerateDIDTX(KEY, md).txHash();
    }

    @Test // D1-001, D1-002, D1-003
    void config() {
        assertEquals(new Config("https://rpc-testnet.pila.vn", 6789, "0x0000000000000000000000000000000000018888",
                "did:nda"), Config.defaults());
        assertEquals(new Config("u", 6789, "0x0000000000000000000000000000000000018888", "did:x"),
                Config.of("u", 0, "", "did:x"));
        Exception e = assertThrows(Exception.class,
                () -> new DIDGenerator(new Config(null, 1, "", "did:x")).generateDID(new CreateDID("item", null, null)));
        assertEquals("invalid configuration: RPC URL or DID address missing", e.getMessage());
    }

    @Test // D1-004..D1-009, D1-011..D1-013, D1-014
    void generate() throws Exception {
        DIDGenerator g = new DIDGenerator();
        DID d = g.generateDID(new CreateDID(DIDType.PEOPLE, Map.of("type", "item", "n", "v"), "h"));
        assertTrue(d.secret().privateKeyHex().matches("0x[0-9a-f]{64}"));
        assertTrue(d.did().matches("did:nda:0x[0-9a-f]{40}"));
        JsonNode j = MAPPER.valueToTree(d);
        String id = d.did();
        assertEquals(MAPPER.readTree("{\"@context\":[\"https://w3id.org/security/v1\",\"https://www.w3.org/ns/did/v1\"],"
                + "\"id\":\"" + id + "\",\"controller\":\"" + id + "\",\"verificationMethod\":[{\"id\":\"" + id
                + "#key-1\",\"type\":\"EcdsaSecp256k1VerificationKey2019\",\"controller\":\"" + id
                + "\",\"publicKeyHex\":\"" + d.document().verificationMethod().get(0).publicKeyHex() + "\"}],"
                + "\"authentication\":[\"" + id + "#key-1\"],\"assertionMethod\":[\"" + id + "#key-1\"],"
                + "\"didDocumentMetadata\":{\"hash\":\"h\",\"n\":\"v\",\"type\":\"people\"}}"), j.get("document"));
        assertTrue(d.document().verificationMethod().get(0).publicKeyHex().matches("0x0[23][0-9a-f]{64}"));
        assertEquals(d.secret().privateKeyHex(), j.get("secret").get("privateKeyHex").asText());
        String txHex = j.get("transaction").get("TxHex").asText();
        assertEquals(j.get("transaction").get("TxHash").asText(), Keccak256.hashHex(Hex.decode(txHex)));
        assertEquals(d.transaction(), g.reGenerateDIDTX(d.secret().privateKeyHex(), d.document().documentMetadata()));
    }

    @Test // D1-010
    void emptyType() throws Exception {
        DID d = new DIDGenerator().generateDID(new CreateDID("", null, ""));
        assertTrue(d.document().documentMetadata().isEmpty());
        // empty tx value: the ABI tail is just a zero length word before v, r, s
        assertTrue(d.transaction().txHex().contains("0".repeat(64) + "82352"));
        assertEquals("0xbe6c1040a67fdb13c54bada38315065e83c4ae8a687f4bfc833ddf874c054a13",
                new EthereumDIDRegistry("", "zz", 6789).generateSetAttributeTx(KEY, "0xabzz", "").txHash());
    }

    @Test // D1-012, D1-015, D1-018, D1-A04: bytes equal Go
    void goTransactionBytes() throws Exception {
        assertEquals("0xcdcc66c4de9eafdbecc149c298cb9593be6755650e623d751d056c39493928e6", hashFor("people"));
        assertEquals("0xcdcc66c4de9eafdbecc149c298cb9593be6755650e623d751d056c39493928e6",
                new DIDGenerator().reGenerateDIDTX(KEY.substring(2), Map.of("type", "people")).txHash());
        assertEquals("0xbb50c96b141e08e79061e6cfd91ccf4e8b11f79b8779cc9af36e4e83b5fbcf35", hashFor(7));
        assertEquals("0x06ebc17a0f1bea7b45cbf506165eb9f73a7b6353b5c497e664b89e7bea81994c", hashFor(1000000.0));
        assertEquals("0xe88bc56faaffdf3cc94f2a21814210d7ae9312cc98c0189bcfc36090e2fe49d6", hashFor(1.5));
        assertEquals("0x5459c9ec9501bf1a7e84eabcc1026487a2bf80ab14b4cebd07a2c7b61ceb824e", hashFor(true));
        assertEquals("0x4e48f43dc7eb11c0ba4b05fb124eb668917f4a0cac99a37edb867ef498a03050", hashFor(null));
        assertEquals("0x34348bd2c8db95817fcb4e292bcb030b18e064baa6f79d9b46cb47ceb601c5f3",
                hashFor(Arrays.asList("a", 1.0)));
        assertEquals("0xec2295d164033c38709598abd2975cffa33ff05b3a050ab1c135ca1f5bbd96e8",
                hashFor(Map.of("b", 1, "a", "x")));
        assertEquals("0xfa2894ad6d0f8de3f3e3e938c5d516d33dec36bc0e724396d7cc33f0441c48c5",
                hashFor("a long type string that is definitely more than thirty two bytes long"));
        assertEquals("0xa27430673205f049089da9eae6ce59e485613aa31ac23c80742605e7ba1974a9", hashFor(1e-7));
        assertEquals("0x5ed7a531cd3d3d36262c996fcfe4cec09442fb5be5added6eb1a620ac74cbe82", hashFor(1e21));
        assertEquals("0xf0a0d08d2f1b03c564fa3299bedf35a3d30029db3a9727281d602bda103b0167", hashFor(123456.0));
        // chain id 0 (partial config)
        assertEquals("0x06baa545f29ff8a31a7fcfe8abe6e50f287c8b6ed4ec000ff84ef7cc488c65bc",
                new DIDGenerator(new Config("", 0, Config.DEFAULT_DID_ADDRESS, ""))
                        .reGenerateDIDTX(KEY, Map.of("type", "item")).txHash());
    }

    @Test // D1-016, D1-017, D1-019
    void rejects() {
        DIDGenerator g = new DIDGenerator();
        for (String bad : new String[] { "", "0x", "abc", "zz", "00", "0".repeat(64), "f".repeat(64) }) {
            assertThrows(Exception.class, () -> EthereumDIDRegistry.parsePrivateKey(bad), bad);
            Exception e = assertThrows(Exception.class, () -> g.reGenerateDIDTX(bad, Map.of("type", "x")), bad);
            assertTrue(e.getMessage().startsWith("failed to parse private key"), e.getMessage());
        }
        for (Map<String, Object> md : Arrays.asList(null, Map.<String, Object>of(), Map.<String, Object>of("type", ""))) {
            Exception e = assertThrows(Exception.class, () -> g.reGenerateDIDTX(KEY, md));
            assertEquals("did type is required", e.getMessage());
        }
    }

    @Test // D1-020, D1-021, D1-022, D1-023
    void attributeInputs() throws Exception {
        assertThrows(Exception.class, () -> EthereumDIDRegistry.prepareAttributeInputs("", "type", "v"));
        assertThrows(Exception.class, () -> EthereumDIDRegistry.prepareAttributeInputs("0x1", "", "v"));
        assertThrows(Exception.class, () -> EthereumDIDRegistry.prepareAttributeInputs("0x1", "n".repeat(33), "v"));
        assertArrayEquals(Arrays.copyOf("type".getBytes(), 32),
                EthereumDIDRegistry.prepareAttributeInputs("0x1", "type", "v").name());
        String[][] addresses = {
                { "0x1", "0000000000000000000000000000000000000001" },
                { "abzz12", "00000000000000000000000000000000000000ab" },
                { "0x0Xff", "00000000000000000000000000000000000000ff" },
                { "1234567890123456789012345678901234567890ff", "34567890123456789012345678901234567890ff" } };
        for (String[] a : addresses) {
            assertEquals(a[1], Hex.encode(EthereumDIDRegistry.prepareAttributeInputs(a[0], "type", "").identity()));
        }
        assertThrows(Exception.class, () -> new EthereumDIDRegistry("u", "", 1));
    }

    @Test // D1-024
    void rpcBasedTx() throws Exception {
        List<String> methods = new ArrayList<>();
        EthereumDIDRegistry r = new EthereumDIDRegistry("http://rpc", Config.DEFAULT_DID_ADDRESS, 6789, (url, body) -> {
            String m = MAPPER.readTree(body).get("method").asText();
            methods.add(m);
            String result = m.equals("eth_getTransactionCount") ? "0x5" : m.equals("eth_gasPrice") ? "0x3e8" : "0xea60";
            return "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"" + result + "\"}";
        });
        assertEquals("0xed7d4da7026452727b2f6f6629ac12d5bd1298ed9f72f04790a555cd0cf7628f",
                r.reGenerateSetAttributeTx(KEY, "people").txHash());
        assertEquals(List.of("eth_getTransactionCount", "eth_gasPrice", "eth_estimateGas"), methods);
    }

    @Test // D1-025
    void randomHex() {
        assertTrue(DIDGenerator.randomHex(16).matches("[0-9a-f]{32}"));
    }
}
