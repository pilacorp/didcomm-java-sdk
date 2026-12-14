package com.pila.credential.didv1;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.pila.credential.didv2.DefaultProvider;
import com.pila.credential.didv2.Hex;
import com.pila.credential.didv2.Secp256k1;
import com.pila.credential.didv2.didcontract.Abi;
import com.pila.credential.didv2.didcontract.JsonRpcClient;
import com.pila.credential.didv2.didcontract.LegacyTx;
import com.pila.credential.didv2.didcontract.RpcTransport;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Builds signed, unsent {@code setAttribute} transactions for an ERC-1056 registry (Go did/blockchain). */
public final class EthereumDIDRegistry {
    public static final String ATTRIBUTE_NAME = "type";
    public static final int MAX_ATTRIBUTE_NAME_LENGTH = 32;
    public static final long ATTRIBUTE_VALIDITY_SECONDS = 86400;
    private static final long GAS_LIMIT = 80000;

    /** A signed transaction: RLP hex without 0x, and its 0x hash. */
    public record SubmitDIDTX(@JsonProperty("TxHex") String txHex, @JsonProperty("TxHash") String txHash) {
    }

    public record AttributeInputs(byte[] identity, byte[] name, byte[] value, BigInteger validity) {
    }

    private final JsonRpcClient rpc;
    private final String contract;
    private final long chainId;

    public EthereumDIDRegistry(String rpcUrl, String didAddress, long chainId) throws Exception {
        this(new JsonRpcClient(rpcUrl), didAddress, chainId);
    }

    public EthereumDIDRegistry(String rpcUrl, String didAddress, long chainId, RpcTransport transport)
            throws Exception {
        this(new JsonRpcClient(rpcUrl, transport), didAddress, chainId);
    }

    private EthereumDIDRegistry(JsonRpcClient rpc, String didAddress, long chainId) throws Exception {
        if (didAddress == null || didAddress.isEmpty()) {
            throw new Exception("invalid configuration: RPC URL or DID address missing");
        }
        this.rpc = rpc;
        this.contract = Hex.encode0x(toAddress(didAddress));
        this.chainId = chainId;
    }

    /** Signs offline with nonce 0, gas price 0 and gas 80000; nothing is sent. */
    public SubmitDIDTX generateSetAttributeTx(String privKey, String address, String value) throws Exception {
        byte[] key = parsePrivateKey(privKey);
        byte[] data = callData(prepareAttributeInputs(address, ATTRIBUTE_NAME, value));
        return sign(key, data, 0, GAS_LIMIT, BigInteger.ZERO);
    }

    /**
     * The same call with the pending nonce, gas price and gas estimate taken from the node. Go panics here (no
     * transactor for the estimate); this is the behaviour it meant to have.
     */
    public SubmitDIDTX reGenerateSetAttributeTx(String privKey, String value) throws Exception {
        byte[] key = parsePrivateKey(privKey);
        String from = Secp256k1.addressFromPrivate(key);
        byte[] data = callData(prepareAttributeInputs(from, ATTRIBUTE_NAME, value));
        long nonce = rpc.pendingNonceAt(from).longValueExact();
        BigInteger gasPrice = quantity(rpc.call("eth_gasPrice"), "eth_gasPrice", 256);
        BigInteger gas = quantity(rpc.call("eth_estimateGas", Map.of("from", from, "to", contract,
                "gasPrice", "0x" + gasPrice.toString(16), "value", "0x0", "input", Hex.encode0x(data))),
                "eth_estimateGas", 64);
        return sign(key, data, nonce, gas.longValueExact(), gasPrice);
    }

    private SubmitDIDTX sign(byte[] key, byte[] data, long nonce, long gas, BigInteger gasPrice) throws Exception {
        LegacyTx.Signed tx = LegacyTx.sign(contract, data, nonce, gas, gasPrice, chainId,
                new DefaultProvider(Hex.encode(key)));
        return new SubmitDIDTX(tx.txHex, tx.txHash);
    }

    private static BigInteger quantity(JsonNode n, String what, int bits) throws Exception {
        if (!n.isTextual()) {
            throw new Exception("rpc: " + what + " result is not a hex quantity");
        }
        try {
            return Hex.quantity(n.asText(), bits); // hexutil.Big (256 bits) or hexutil.Uint64
        } catch (IllegalArgumentException e) {
            throw new Exception("rpc: " + what + " result is not a hex quantity: " + e.getMessage(), e);
        }
    }

    /** setAttribute(address identity, bytes32 name, bytes value, uint256 validity). */
    private static byte[] callData(AttributeInputs in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(Abi.encodeHeadTail(Abi.selector("setAttribute(address,bytes32,bytes,uint256)"),
                List.of(in.identity(), in.name(), BigInteger.valueOf(128).toByteArray(), in.validity().toByteArray())));
        out.writeBytes(Abi.pad32(BigInteger.valueOf(in.value().length).toByteArray()));
        out.writeBytes(Arrays.copyOf(in.value(), (in.value().length + 31) / 32 * 32));
        return out.toByteArray();
    }

    /** 32-byte key from hex with an optional "0x"; 0 &lt; d &lt; n. */
    public static byte[] parsePrivateKey(String key) throws Exception {
        String k = trim0x(key == null ? "" : key);
        if (k.isEmpty() || k.length() % 2 != 0) {
            throw new Exception("invalid private key: empty or odd length");
        }
        return keyBytes(k);
    }

    /** go-ethereum {@code crypto.HexToECDSA} (no prefix handling). */
    static byte[] keyBytes(String hex) throws Exception {
        for (int i = 0; i < hex.length(); i++) {
            if (!isHex(hex.charAt(i))) {
                throw new Exception("failed to parse private key: invalid hex character '" + hex.charAt(i)
                        + "' in private key");
            }
        }
        if (hex.length() % 2 != 0) {
            throw new Exception("failed to parse private key: invalid hex data for private key");
        }
        if (hex.length() != 64) {
            throw new Exception("failed to parse private key: invalid length, need 256 bits");
        }
        BigInteger d = new BigInteger(hex, 16);
        if (d.signum() == 0) {
            throw new Exception("failed to parse private key: invalid private key, zero or negative");
        }
        if (d.compareTo(Secp256k1.N) >= 0) {
            throw new Exception("failed to parse private key: invalid private key, >=N");
        }
        return Hex.decodeGo(hex);
    }

    /** Validates the inputs. The address is converted, not validated (as in Go). */
    public static AttributeInputs prepareAttributeInputs(String address, String name, String value) throws Exception {
        if (address == null || address.isEmpty()) {
            throw new Exception("identity is empty");
        }
        if (name == null || name.isEmpty()) {
            throw new Exception("name is empty");
        }
        byte[] n = name.getBytes(StandardCharsets.UTF_8);
        if (n.length > MAX_ATTRIBUTE_NAME_LENGTH) {
            throw new Exception("name exceeds " + MAX_ATTRIBUTE_NAME_LENGTH + " bytes");
        }
        return new AttributeInputs(toAddress(trim0x(address)), Arrays.copyOf(n, 32),
                (value == null ? "" : value).getBytes(StandardCharsets.UTF_8),
                BigInteger.valueOf(ATTRIBUTE_VALIDITY_SECONDS));
    }

    static String trim0x(String s) {
        return s.startsWith("0x") ? s.substring(2) : s;
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    /** go-ethereum {@code common.HexToAddress}: decodes up to the first bad pair, keeps the last 20 bytes. */
    private static byte[] toAddress(String s) {
        if (s.startsWith("0x") || s.startsWith("0X")) {
            s = s.substring(2);
        }
        if (s.length() % 2 != 0) {
            s = "0" + s;
        }
        int n = 0;
        while (n + 2 <= s.length() && isHex(s.charAt(n)) && isHex(s.charAt(n + 1))) {
            n += 2;
        }
        return Hex.toFixed(Hex.decodeGo(s.substring(0, n)), 20);
    }
}
