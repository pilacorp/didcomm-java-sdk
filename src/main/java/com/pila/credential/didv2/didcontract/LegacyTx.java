package com.pila.credential.didv2.didcontract;

import com.pila.credential.didv2.Hex;
import com.pila.credential.didv2.Keccak256;
import com.pila.credential.didv2.Signer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class LegacyTx {
    public static final class Signed {
        @com.fasterxml.jackson.annotation.JsonProperty("TxHex")
        public String txHex;
        @com.fasterxml.jackson.annotation.JsonProperty("TxHash")
        public String txHash;
    }

    private LegacyTx() {
    }

    public static Signed sign(String to, byte[] data, long nonce, long gasLimit, BigInteger gasPrice, long chainId,
            Signer signer) throws Exception {
        // Go takes uint64 / *big.Int: a negative value would be RLP-encoded as two's complement here (nonce -1 -> 255)
        if (nonce < 0 || gasLimit < 0 || chainId < 0 || gasPrice != null && gasPrice.signum() < 0) {
            throw new Exception("nonce, gas limit, gas price and chain id must not be negative");
        }
        byte[] toBytes = Hex.decode(to);
        List<byte[]> unsigned = new ArrayList<>();
        unsigned.add(Rlp.encodeUint(BigInteger.valueOf(nonce)));
        unsigned.add(Rlp.encodeUint(gasPrice == null ? BigInteger.ZERO : gasPrice));
        unsigned.add(Rlp.encodeUint(BigInteger.valueOf(gasLimit)));
        unsigned.add(Rlp.encodeItem(toBytes));
        unsigned.add(Rlp.encodeUint(BigInteger.ZERO));
        unsigned.add(Rlp.encodeItem(data));
        unsigned.add(Rlp.encodeUint(BigInteger.valueOf(chainId)));
        unsigned.add(Rlp.encodeUint(BigInteger.ZERO));
        unsigned.add(Rlp.encodeUint(BigInteger.ZERO));
        byte[] unsignedRlp = Rlp.encodeList(unsigned);
        byte[] hash = Keccak256.hash(unsignedRlp);
        byte[] sig = signer.sign(hash);
        // go-ethereum WithSignature wants exactly 65 bytes and uses the signer's v as is (v = sig[64] + 35 + 2*chainId,
        // the byte sum wrapping at 256): a 27/28 recovery byte is NOT normalized to 0/1.
        if (sig == null || sig.length != 65) {
            throw new Exception("wrong size for signature: got " + (sig == null ? 0 : sig.length) + ", want 65");
        }
        // chain id 0 keeps the pre-EIP-155 v of 27 + recovery id (go-ethereum EIP155Signer.SignatureValues)
        int recId = (sig[64] + (chainId == 0 ? 27 : 35)) & 0xff;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, 32, 64));
        BigInteger v = BigInteger.valueOf(recId + 2L * chainId);
        List<byte[]> signed = new ArrayList<>();
        signed.add(Rlp.encodeUint(BigInteger.valueOf(nonce)));
        signed.add(Rlp.encodeUint(gasPrice == null ? BigInteger.ZERO : gasPrice));
        signed.add(Rlp.encodeUint(BigInteger.valueOf(gasLimit)));
        signed.add(Rlp.encodeItem(toBytes));
        signed.add(Rlp.encodeUint(BigInteger.ZERO));
        signed.add(Rlp.encodeItem(data));
        signed.add(Rlp.encodeUint(v));
        signed.add(Rlp.encodeUint(r));
        signed.add(Rlp.encodeUint(s));
        byte[] signedRlp = Rlp.encodeList(signed);
        Signed out = new Signed();
        out.txHex = Hex.encode(signedRlp);
        out.txHash = Hex.encode0x(Keccak256.hash(signedRlp));
        return out;
    }
}
