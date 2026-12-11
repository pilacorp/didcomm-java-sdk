package com.pila.credential.didv1;

/** DID v1 configuration (Go did/config). The constructor keeps fields as given; {@link #of} merges the defaults. */
public record Config(String rpc, long chainId, String didAddress, String method) {
    public static final String DEFAULT_RPC = "https://rpc-testnet.pila.vn";
    public static final long DEFAULT_CHAIN_ID = 6789;
    public static final String DEFAULT_DID_ADDRESS = "0x0000000000000000000000000000000000018888";
    public static final String DEFAULT_METHOD = "did:nda";

    /** Go {@code config.New}: a null/empty (0 for chain id) argument takes the default. */
    public static Config of(String rpc, long chainId, String didAddress, String method) {
        return new Config(
                rpc == null || rpc.isEmpty() ? DEFAULT_RPC : rpc,
                chainId == 0 ? DEFAULT_CHAIN_ID : chainId,
                didAddress == null || didAddress.isEmpty() ? DEFAULT_DID_ADDRESS : didAddress,
                method == null || method.isEmpty() ? DEFAULT_METHOD : method);
    }

    public static Config defaults() {
        return of(null, 0, null, null);
    }
}
