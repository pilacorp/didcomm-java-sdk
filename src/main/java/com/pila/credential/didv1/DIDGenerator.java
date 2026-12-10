package com.pila.credential.didv1;

import com.pila.credential.didv2.Hex;
import com.pila.credential.didv2.Secp256k1;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** DID v1: a new secp256k1 DID, its document and a signed, unsent registration transaction (Go did). */
public final class DIDGenerator {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Config config;

    public DIDGenerator() {
        this(Config.defaults());
    }

    /** Uses {@code config} as is (Go WithConfig): empty fields are not defaulted. */
    public DIDGenerator(Config config) {
        this.config = config;
    }

    public DID generateDID(CreateDID request) throws Exception {
        KeyPair key = newKeyPair(config.method());
        Map<String, Object> metadata = new LinkedHashMap<>();
        if (request.metadata() != null) {
            metadata.putAll(request.metadata());
        }
        if (request.type() != null && !request.type().isEmpty()) {
            metadata.put("type", request.type());
        }
        if (request.hash() != null && !request.hash().isEmpty()) {
            metadata.put("hash", request.hash());
        }
        String id = key.identifier();
        String keyId = id + "#key-1";
        DID.DIDDocument document = new DID.DIDDocument(
                List.of("https://w3id.org/security/v1", "https://www.w3.org/ns/did/v1"), id, id,
                List.of(new DID.VerificationMethod(keyId, "EcdsaSecp256k1VerificationKey2019", id, key.publicKey())),
                List.of(keyId), List.of(keyId), metadata);
        EthereumDIDRegistry.SubmitDIDTX tx = registry()
                .generateSetAttributeTx(key.privateKey(), key.address(), request.type());
        return new DID(id, new DID.Secret(key.privateKey()), document, tx);
    }

    /** Rebuilds the registration transaction; only {@code metadata.type} is read. */
    public EthereumDIDRegistry.SubmitDIDTX reGenerateDIDTX(String privKey, Map<String, Object> metadata)
            throws Exception {
        byte[] key = EthereumDIDRegistry.keyBytes(EthereumDIDRegistry.trim0x(privKey == null ? "" : privKey));
        if (metadata == null || !metadata.containsKey("type") || "".equals(metadata.get("type"))) {
            throw new Exception("did type is required");
        }
        return registry().generateSetAttributeTx(privKey, Secp256k1.addressFromPrivate(key),
                sprint(metadata.get("type")));
    }

    /** {@code length} random bytes as lower-case hex, without 0x. */
    public static String randomHex(int length) {
        byte[] b = new byte[length];
        RANDOM.nextBytes(b);
        return Hex.encode(b);
    }

    private EthereumDIDRegistry registry() throws Exception {
        return new EthereumDIDRegistry(config.rpc(), config.didAddress(), config.chainId());
    }

    private static KeyPair newKeyPair(String method) {
        byte[] priv = new byte[32];
        BigInteger d;
        do {
            RANDOM.nextBytes(priv);
            d = new BigInteger(1, priv);
        } while (d.signum() == 0 || d.compareTo(Secp256k1.N) >= 0);
        String address = Secp256k1.addressFromPrivate(priv);
        return new KeyPair(address, Hex.encode0x(Secp256k1.publicFromPrivate(priv, true)), Hex.encode0x(priv),
                ((method == null ? "" : method) + ":" + address).toLowerCase(Locale.ROOT));
    }

    /** Go {@code fmt.Sprintf("%v", v)} for JSON-shaped values. */
    private static String sprint(Object v) {
        if (v == null) {
            return "<nil>";
        }
        if (v instanceof Double || v instanceof Float) {
            double x = ((Number) v).doubleValue();
            if (Double.isNaN(x) || Double.isInfinite(x)) {
                return Double.isNaN(x) ? "NaN" : x > 0 ? "+Inf" : "-Inf";
            }
            if (x == 0) {
                return 1 / x < 0 ? "-0" : "0";
            }
            BigDecimal b = com.pila.credential.common.processor.Processor.shortestDecimal(Math.abs(x));
            int exp = b.precision() - b.scale() - 1;
            if (exp >= -4 && exp < 6) {
                return (x < 0 ? "-" : "") + b.toPlainString();
            }
            String digits = b.unscaledValue().abs().toString();
            return (x < 0 ? "-" : "") + digits.charAt(0) + (digits.length() > 1 ? "." + digits.substring(1) : "")
                    + String.format(java.util.Locale.ROOT, "e%c%02d", exp < 0 ? '-' : '+', Math.abs(exp));
        }
        if (v instanceof Map<?, ?> map) {
            Map<String, Object> sorted = new TreeMap<>();
            map.forEach((k, x) -> sorted.put(String.valueOf(k), x));
            return sorted.entrySet().stream().map(e -> e.getKey() + ":" + sprint(e.getValue()))
                    .collect(Collectors.joining(" ", "map[", "]"));
        }
        if (v instanceof List<?> list) {
            return list.stream().map(DIDGenerator::sprint).collect(Collectors.joining(" ", "[", "]"));
        }
        return v.toString();
    }
}
