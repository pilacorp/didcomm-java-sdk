package com.pila.credential.didv2;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pila.credential.didv2.didcontract.Abi;
import com.pila.credential.didv2.didcontract.ChainClient;
import com.pila.credential.didv2.didcontract.Contract;
import com.pila.credential.didv2.didcontract.CreateDIDRequest;
import com.pila.credential.didv2.didcontract.JsonRpcClient;
import com.pila.credential.didv2.didcontract.SetDocumentHashByIssuerRequest;
import com.pila.credential.didv2.didcontract.SetDocumentHashRequest;
import com.pila.credential.didv2.didcontract.WriterAnchor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** DID v2 parity cases; signatures, raw transactions and errors were produced by Go v1.14.1. */
class DidV2GeneratorGapTest {
    private static final String CAP7 = "0x" + "00".repeat(31) + "07";
    private static final String DOC_HASH = "0xd40e8cdf47ef809607d4be35edfc75aa9cbc3bda443ab93c706956ecdba3d8a8";
    private static final String DID_ADDR = "0x86b2efd244acb31eb238a65ca05476ab42558071";
    private static final String ISSUER_ADDR = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
    private static final String PUB = "03354b9ae48c3cecaf6636ba88e321847edbf450a2777a012240d6d51705de73d7";
    private static final DefaultProvider ISSUER = new DefaultProvider("11".repeat(32));
    private static final DefaultProvider DID =
            new DefaultProvider("46c9a6cf35b07f7d3f5d37f75bf671cc1251d9399a2db28e35b0942765cde8e8");

    // Go issuer signatures (v=27) for epoch 5 and epoch 9
    private static final String[] SIG5 = { "5da3a8762094f4d05ba1e69e0a030fd53896a860e60ccb093847de7d5b008eef",
            "083403d2145cf16a984e21696437eb56248c9d37e7d561445d68832ab3deb5fb" };
    private static final String[] SIG9 = { "cf493165681360a25dcfdfebf84fdd711fcd7d37e558628486bb9acd76bc5597",
            "44258a60a56819758c36e7445fdd2efa9bee451f1832e4f01571492512ec880d" };

    // Go TxHash values: create nonce 3, create nonce 17, setDocumentHash 17, setDocumentHashByIssuer 17
    private static final String CREATE_3 = "0x9bd889e4acf3ca3d93970c7c99548f947cd4172cd8b2f66ca154558dec1cd52c";
    private static final String CREATE_17 = "0xcf6a0767c0caf8397d4f4ed9a239260d2a82976658938e31346779a58fda8f7b";
    private static final String SET_17 = "0x672340f9779fb392ff2eb7ec3e44295324de11846cd8f52ad5b3d274a985cb2b";
    private static final String BY_ISSUER_17 = "0x4b75c8302219cb0f346101ebde017280046399a0de57edf30b9a1a0ae0791cab";

    private final List<JsonNode> requests = new ArrayList<>();
    private boolean fail;

    /** A node answering epoch 9 and nonce 17. */
    private DIDGenerator generator() {
        ChainClient node = new JsonRpcClient("http://node", (url, body) -> {
            JsonNode req = new ObjectMapper().readTree(body);
            requests.add(req);
            if (fail) {
                return "{\"error\":{\"code\":-32000,\"message\":\"boom\"}}";
            }
            return req.get("method").asText().equals("eth_call")
                    ? "{\"result\":\"0x" + "00".repeat(31) + "09\"}"
                    : "{\"result\":\"0x11\"}";
        });
        return new DIDGenerator(Config.withChainClient(node), Config.withIssuerSignerProvider(ISSUER),
                Config.withDIDSignerProvider(DID));
    }

    private static void assertSig(String[] want, Issuer.IssuerSignature got) {
        assertEquals(27, got.v.intValue());
        assertEquals(new BigInteger(want[0], 16), got.r);
        assertEquals(new BigInteger(want[1], 16), got.s);
    }

    private static Issuer.IssuerSignature sig(String[] rs) {
        Issuer.IssuerSignature s = new Issuer.IssuerSignature();
        s.v = BigInteger.valueOf(27);
        s.r = new BigInteger(rs[0], 16);
        s.s = new BigInteger(rs[1], 16);
        return s;
    }

    private static void refused(String reason, Executable call) {
        Exception e = assertThrows(Exception.class, call);
        assertTrue(e.getMessage().contains(reason), e.getMessage());
    }

    @Test // D2-005: the full-config option overwrites every field, zero values too
    void didConfigOverwritesWithZeroValues() {
        Config zero = new Config();
        zero.rpc = "";
        zero.chainId = 0;
        zero.didSmcAddr = "";
        zero.method = "";
        zero.capId = "";
        Config c = Config.apply(Config.withRPC("http://x"), Config.withMethod("did:x"), Config.withEpoch(5),
                Config.withNonce(6), Config.withCapID("c"), Config.withSyncEpoch(true), Config.withSyncNonce(true),
                Config.withIssuerSignerProvider(ISSUER), Config.withDIDSignerProvider(DID),
                Config.withVerificationMethods(new Documents.VmSpec(null, null)), Config.withP256VerificationMethod(),
                Config.withDIDConfig(zero));
        assertEquals("", c.rpc);
        assertEquals(0, c.chainId);
        assertEquals("", c.didSmcAddr);
        assertEquals("", c.method);
        assertEquals("", c.capId);
        assertEquals(0, c.epoch);
        assertEquals(0, c.nonce);
        assertNull(c.issuerSigner);
        assertNull(c.didSigner);
        assertTrue(!c.syncEpoch && !c.syncNonce && !c.enableP256VM && c.extraVMs.isEmpty());
    }

    @Test // D2-009: per-call RPC, chain id and registry do not reach the signature or the transaction
    void perCallConnectionOptionsAreIgnored() throws Exception {
        DIDGenerator gen = generator();
        var rpc = Config.withRPC("http://127.0.0.1:1");
        var chain = Config.withDIDChainID(1);
        var registry = Config.withDIDAddressSMC("0x" + "11".repeat(20));
        assertSig(SIG5, gen.generateIssuerSignature(0, DID_ADDR, ISSUER_ADDR, rpc, chain, registry,
                Config.withEpoch(5), Config.withCapID(CAP7)));
        assertEquals(CREATE_3, gen.generateDIDCreateTransaction(0, DOC_HASH, DID_ADDR, ISSUER_ADDR, sig(SIG5), rpc,
                chain, registry, Config.withCapID(CAP7), Config.withNonce(3)).txHash);
    }

    @Test // D2-017, D2-158 (eth_call reads the latest block)
    void syncedEpochReplacesTheConfiguredOne() throws Exception {
        DIDGenerator gen = generator();
        assertSig(SIG9, gen.generateIssuerSignature(0, DID_ADDR, ISSUER_ADDR, Config.withEpoch(5),
                Config.withSyncEpoch(true), Config.withCapID(CAP7)));
        JsonNode params = requests.get(0).get("params");
        assertEquals("0x5882b6b7" + "00".repeat(12) + ISSUER_ADDR.substring(2), params.get(0).get("data").asText());
        assertEquals(Config.DEFAULT_DID_SMC_ADDRESS, params.get(0).get("to").asText());
        assertEquals("latest", params.get(1).asText());
        fail = true;
        refused("failed to get capability epoch: contract call failed", () -> gen.generateIssuerSignature(0, DID_ADDR,
                ISSUER_ADDR, Config.withSyncEpoch(true), Config.withCapID(CAP7)));
    }

    @Test // D2-018, D2-019: the pending nonce overrides the manual one; the node is asked for a 0x lower-case address
    void syncedNonceOverridesTheManualOne() throws Exception {
        DIDGenerator gen = generator();
        var manual = Config.withNonce(3);
        var sync = Config.withSyncNonce(true);
        var cap = Config.withCapID(CAP7);
        String bare = DID_ADDR.substring(2).toUpperCase();
        assertEquals(CREATE_17, gen.generateDIDCreateTransaction(0, DOC_HASH, bare, ISSUER_ADDR, sig(SIG5), cap,
                manual, sync).txHash);
        assertEquals(SET_17, gen.generateSetDocumentHashTransaction(DOC_HASH, DID_ADDR, sig(SIG5), cap, manual,
                sync).txHash);
        assertEquals(BY_ISSUER_17, gen.generateSetDocumentHashByIssuerTransaction(DOC_HASH, DID_ADDR, manual,
                sync).txHash);
        List<String> asked = new ArrayList<>();
        for (JsonNode r : requests) {
            assertEquals("eth_getTransactionCount", r.get("method").asText());
            assertEquals("pending", r.get("params").get(1).asText());
            asked.add(r.get("params").get(0).asText());
        }
        assertEquals(List.of(DID_ADDR, DID_ADDR, ISSUER_ADDR), asked);
        fail = true;
        refused("failed to get nonce",
                () -> gen.generateSetDocumentHashByIssuerTransaction(DOC_HASH, DID_ADDR, sync));
    }

    @Test // D2-026, D2-027
    void addressFromPublicKey() throws Exception {
        assertEquals(DID_ADDR, Documents.addressFromPublicKeyHex(PUB));
        assertEquals(DID_ADDR, Documents.addressFromPublicKeyHex("0x" + PUB));
        assertEquals("0x952b7fe6c47fb5aafab8aa0f5f5538fdace6439b",
                Documents.addressFromPublicKeyHex("02" + PUB.substring(2)));
        String uncompressed = Hex.encode(Secp256k1.decompress(Hex.decode(PUB)));
        assertEquals(DID_ADDR, Documents.addressFromPublicKeyHex(uncompressed));

        refused("unsupported public key format", () -> Documents.addressFromPublicKeyHex("05" + PUB.substring(2)));
        refused("unsupported public key format",
                () -> Documents.addressFromPublicKeyHex("06" + uncompressed.substring(2)));
        refused("unsupported public key format", () -> Documents.addressFromPublicKeyHex(PUB.substring(0, 64)));
        refused("unsupported public key format", () -> Documents.addressFromPublicKeyHex(""));
        refused("failed to decode public key hex", () -> Documents.addressFromPublicKeyHex("zz"));
        refused("failed to decode public key hex", () -> Documents.addressFromPublicKeyHex("0X" + PUB));
        refused("failed to decompress public key", () -> Documents.addressFromPublicKeyHex("02" + "ff".repeat(32)));
        refused("failed to decompress public key",
                () -> Documents.addressFromPublicKeyHex("02" + "00".repeat(31) + "05"));
        refused("failed to unmarshal public key",
                () -> Documents.addressFromPublicKeyHex("04" + "00".repeat(63) + "01"));
    }

    @Test // D2-095, D2-096
    void issuerPayloadValidation() {
        Issuer.IssueDIDPayload p = new Issuer.IssueDIDPayload();
        p.contractAddress = "0x1234";
        p.issuerAddress = ISSUER_ADDR;
        p.didAddress = DID_ADDR;
        p.capId = CAP7;
        refused("invalid contract address", () -> Issuer.generateIssueDIDSignature(p, ISSUER));
        p.contractAddress = Config.DEFAULT_DID_SMC_ADDRESS;
        p.issuerAddress = "";
        refused("invalid issuer address", () -> Issuer.generateIssueDIDSignature(p, ISSUER));
        p.issuerAddress = ISSUER_ADDR;
        p.didAddress = "0x" + "zz".repeat(20);
        refused("invalid did address", () -> Issuer.generateIssueDIDSignature(p, ISSUER));
        p.didAddress = DID_ADDR;
        p.capId = CAP7.substring(0, 65);
        refused("invalid cap id length", () -> Issuer.generateIssueDIDSignature(p, ISSUER));
        p.capId = "0xzz" + "0".repeat(62);
        refused("invalid bytes32", () -> Issuer.generateIssueDIDSignature(p, ISSUER));
    }

    @Test // D2-102
    void transactionRequestValidation() throws Exception {
        CreateDIDRequest c = new CreateDIDRequest();
        SetDocumentHashRequest s = new SetDocumentHashRequest();
        SetDocumentHashByIssuerRequest b = new SetDocumentHashByIssuerRequest();
        c.issuerAddress = ISSUER_ADDR;
        s.didAddress = DID_ADDR;
        b.didAddress = DID_ADDR;
        c.docHash = s.docHash = b.docHash = DOC_HASH;
        c.capId = s.capId = CAP7.substring(2); // 0x is optional
        c.issuerSig = s.issuerSig = sig(SIG5);
        c.validate();
        s.validate();
        b.validate();

        for (int missing = 0; missing < 4; missing++) {
            Issuer.IssuerSignature bad = missing == 3 ? null : sig(SIG5);
            if (missing == 0) {
                bad.v = null;
            } else if (missing == 1) {
                bad.r = null;
            } else if (missing == 2) {
                bad.s = null;
            }
            c.issuerSig = s.issuerSig = bad;
            refused("issuer signature", c::validate);
            refused("issuer signature", s::validate);
        }
        c.issuerSig = s.issuerSig = sig(SIG5);

        c.issuerAddress = "0x12";
        refused("invalid issuer address", c::validate);
        c.issuerAddress = ISSUER_ADDR;
        s.didAddress = b.didAddress = "0x12";
        refused("invalid did address", s::validate);
        refused("invalid did address", b::validate);
        s.didAddress = b.didAddress = DID_ADDR;

        c.docHash = s.docHash = b.docHash = DOC_HASH + "0";
        refused("invalid docHash length", c::validate);
        refused("invalid docHash length", s::validate);
        refused("invalid docHash length", b::validate);
        c.docHash = s.docHash = DOC_HASH;
        c.capId = s.capId = "0x07";
        refused("invalid capID length", c::validate);
        refused("invalid capID length", s::validate);
    }

    private static Contract.ReceiptLog writerLog(String emitter, byte[] data) {
        Contract.ReceiptLog log = new Contract.ReceiptLog();
        log.address = emitter;
        log.topics = List.of(Contract.WRITER_ANCHOR_TOPIC0,
                "0x" + "00".repeat(12) + "5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3");
        log.data = Hex.encode0x(data);
        return log;
    }

    @Test // D2-105, D2-106, D2-108
    void writerAnchorDecoding() throws Exception {
        List<String> dids = new ArrayList<>();
        List<BigInteger> indexes = new ArrayList<>();
        List<String> roots = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            dids.add(String.format("0x%040x", 1000 + i));
            indexes.add(BigInteger.valueOf(i));
            roots.add(Keccak256.hashHex(i == 0 ? new byte[0] : new byte[] { (byte) i }));
        }
        byte[] data = Abi.encodeWriterLogData(dids, indexes, roots);
        // the 6336 bytes go-ethereum packs for the same batch
        assertEquals("0x18b4a379c69dafa2a65750ad94ae9fddf5e202324a68d12e991a10783a61ccba", Keccak256.hashHex(data));

        Contract.Receipt receipt = new Contract.Receipt();
        receipt.status = 0; // not checked by the decoder
        receipt.logs = Arrays.asList(writerLog("0x0000000000000000000000000000000000000bad", data), null,
                writerLog(Config.DEFAULT_DID_SMC_ADDRESS, data));
        List<WriterAnchor> anchors = Contract.decodeWriterAnchors(receipt.logs, Config.DEFAULT_DID_SMC_ADDRESS);
        assertEquals(64, anchors.size());
        for (int i = 0; i < 64; i++) {
            assertEquals("0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3", anchors.get(i).writer);
            assertEquals(dids.get(i), anchors.get(i).did);
            assertEquals(indexes.get(i), anchors.get(i).treeIndex);
            assertEquals(roots.get(i), anchors.get(i).root);
        }

        byte[] unequal = Abi.encodeWriterLogData(dids.subList(0, 2), indexes.subList(0, 2), roots.subList(0, 2));
        // head, dids (len + 2), then the index array's length word: claim one element instead of two
        unequal[96 + 96 + 31] = 1;
        refused("arrays have lengths 2, 1 and 2", () -> Contract.decodeWriterAnchors(
                List.of(writerLog(Config.DEFAULT_DID_SMC_ADDRESS, unequal)), Config.DEFAULT_DID_SMC_ADDRESS));
    }

    @Test // D2-109
    void hasRoleErrors() {
        for (int length : new int[] { 0, 31, 33, 64 }) {
            refused("want 32", () -> Contract.hasRole(answering(new byte[length]), Config.DEFAULT_DID_SMC_ADDRESS,
                    Contract.SUBTREE_WRITER_ROLE, ISSUER_ADDR));
        }
        refused("didcontract: call hasRole", () -> Contract.hasRole(answering(null),
                Config.DEFAULT_DID_SMC_ADDRESS, Contract.SUBTREE_WRITER_ROLE, ISSUER_ADDR));
    }

    /** A node answering eth_call with {@code out}, or failing it when null. */
    private static ChainClient answering(byte[] out) {
        return new JsonRpcClient("http://node", (url, body) -> out == null
                ? "{\"error\":{\"message\":\"execution reverted\"}}"
                : "{\"result\":\"" + Hex.encode0x(out) + "\"}");
    }
}
