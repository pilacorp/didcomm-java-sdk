package com.pila.credential.vccontract;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static com.pila.credential.vccontract.Fx.*;
import static org.junit.jupiter.api.Assertions.*;

class VcContractParityTest {

    @Test // CT-036: an answer that is not a receipt is "could not check", never "no"
    void malformedRpcAnswersAreErrors() throws Exception {
        AtomicReference<String> reply = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            ex.getRequestBody().readAllBytes();
            byte[] out = reply.get().getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
        try {
            JsonRpcClient c = new JsonRpcClient("http://127.0.0.1:" + server.getAddress().getPort());
            for (String body : List.of("{}", "<html>", "{\"result\":\"x\"}", "{\"result\":{}}",
                    "{\"result\":{\"status\":\"1\",\"logs\":[]}}")) {
                reply.set(body);
                VcContractException e = assertThrows(VcContractException.class,
                        () -> c.getTransactionReceipt(leaf(1)), body);
                assertFalse(e instanceof VcContractException.TxNotFound, body);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test // CT-048, CT-049: view results are read from the first word
    @SuppressWarnings("deprecation")
    void viewResultsMayBeLongerThanOneWord() {
        CallSource twoWords = (to, data) -> "0x" + "00".repeat(31) + "01" + "00".repeat(32);
        CredentialRegistry r = new CredentialRegistry(null, twoWords, REGISTRY);
        assertTrue(r.hasTree(ISSUER, 1));
        assertEquals("0x" + "00".repeat(31) + "01", r.getTreeRoot(ISSUER, 1));
        CredentialRegistry shortResult = new CredentialRegistry(null, (to, data) -> "0x01", REGISTRY);
        assertThrows(VcContractException.class, () -> shortResult.hasTree(ISSUER, 1));
        CredentialRegistry failing = new CredentialRegistry(null, (to, data) -> {
            throw new VcContractException("execution reverted");
        }, REGISTRY);
        assertThrows(VcContractException.class, () -> failing.hasTree(ISSUER, 1));
    }

    @Test // CT-013, CT-A02: fold takes 32-byte values only; request JSON uses Go's field names
    void foldInputsAndRequestJson() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> CredentialRegistry.foldProof("0x12", List.of()));
        assertThrows(IllegalArgumentException.class, () -> CredentialRegistry.foldProof(leaf(1), List.of("0x12")));
        assertEquals(leaf(1), CredentialRegistry.foldProof(leaf(1).substring(2), List.of()));
        ObjectMapper m = new ObjectMapper();
        VerifyByTxRequest req = m.readValue("{\"IssuerAddress\":\"a\",\"TreeIndex\":3,\"Leaf\":\"l\",\"Proof\":[\"p\"],"
                + "\"TxHash\":\"t\",\"ContractAddress\":\"c\"}", VerifyByTxRequest.class);
        JsonNode out = m.valueToTree(req);
        for (String field : List.of("IssuerAddress", "TreeIndex", "Leaf", "Proof", "TxHash", "ContractAddress")) {
            assertTrue(out.has(field), field);
        }
        assertEquals(6, out.size());
        assertEquals("a", m.readValue("{\"issuerAddress\":\"a\"}", VerifyByTxRequest.class).issuerAddress);
    }
}
