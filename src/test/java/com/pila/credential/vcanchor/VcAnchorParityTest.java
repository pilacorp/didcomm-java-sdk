package com.pila.credential.vcanchor;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.function.Consumer;

import static com.pila.credential.vcanchor.VcAnchorTest.*;
import static org.junit.jupiter.api.Assertions.*;

class VcAnchorParityTest {

    @Test // AN-006, AN-007
    void hashNormalisation() {
        String upper = "  0X" + h(0xab).substring(2).toUpperCase() + "\t\n";
        assertEquals(h(0xab), build("t", List.of(upper)).root);
        for (String bad : new String[] { "\u0001" + h(1), h(1) + "00", "0x" + "g".repeat(64), "", null }) {
            assertThrows(IllegalArgumentException.class, () -> build("t", java.util.Arrays.asList(bad)), bad);
        }
    }

    @Test // AN-020, AN-021
    void verifyInputErrors() {
        Batch b = build("t", seq(2));
        Receipt r = b.receipt(h(1), "0xtx");
        assertThrows(IllegalArgumentException.class,
                () -> VcAnchor.verifyReceiptLocal(r.with("0x12", 2, r.root, r.proof), b.root, 2));
        assertThrows(IllegalArgumentException.class,
                () -> VcAnchor.verifyReceiptLocal(r.with(r.vcHash, 2, "0x12", r.proof), b.root, 2));
        assertThrows(IllegalArgumentException.class, () -> VcAnchor.verifyReceiptLocal(r, "0x12", 2));
        Receipt badSibling = r.with(r.vcHash, 2, r.root, List.of("zz"));
        assertThrows(IllegalArgumentException.class, () -> VcAnchor.verifyReceiptLocal(badSibling, b.root, 2));
        // the count is checked first, so the sibling is never read
        assertFalse(VcAnchor.verifyReceiptLocal(badSibling, b.root, 3));
    }

    @Test // AN-028, AN-029, AN-032
    void storedBatchChecks() {
        InMemoryStore store = new InMemoryStore();
        new Manager(store).createBatch(new BatchInput(ISSUER, "t", seq(3)));
        assertEquals("created", store.getBatch(ISSUER, "t").status);
        Manager none = new Manager(null);
        assertThrows(IllegalStateException.class, () -> none.markAnchored(ISSUER, "t", "0xtx"));
        assertThrows(IllegalStateException.class, () -> none.generateReceipt(ISSUER, "t", h(1)));
        assertThrows(IllegalStateException.class, () -> none.validateStoredBatch(ISSUER, "t"));
        List<Consumer<StoredBatch>> edits = List.of(s -> s.root = h(9), s -> s.leafCount = 2,
                s -> s.hashScheme = "other", s -> s.leavesDigest = h(9));
        for (Consumer<StoredBatch> edit : edits) {
            Manager m = new Manager(new Store() {
                public void saveBatch(StoredBatch b) {
                }

                public StoredBatch getBatch(String i, String t) {
                    StoredBatch s = store.getBatch(i, t);
                    s.txHash = "0xtx";
                    edit.accept(s);
                    return s;
                }

                public void markAnchored(String i, String t, String tx) {
                }
            });
            assertThrows(IllegalStateException.class, () -> m.validateStoredBatch(ISSUER, "t"));
            assertThrows(IllegalStateException.class, () -> m.generateReceipt(ISSUER, "t", h(1)));
        }
    }

    @Test // AN-033: only issuer, tree id, root, count, scheme and digest decide
    void sameBatchContentComparesSixFields() {
        StoredBatch a = build("t", seq(2)).toStored();
        StoredBatch same = a.copy();
        same.orderedVcHashes.clear();
        same.txHash = "0xtx";
        same.status = "anchored";
        same.createdAtUnix = same.anchoredAtUnix = same.lastModifiedUnix = 7;
        assertTrue(VcAnchor.sameBatchContent(a, same));
        List<Consumer<StoredBatch>> edits = List.of(s -> s.issuerDid = "x", s -> s.externalTreeId = "x",
                s -> s.root = h(9), s -> s.leafCount = 9, s -> s.hashScheme = "x", s -> s.leavesDigest = h(9));
        for (Consumer<StoredBatch> edit : edits) {
            StoredBatch other = a.copy();
            edit.accept(other);
            assertFalse(VcAnchor.sameBatchContent(a, other));
        }
        // Go zero values compare equal
        assertTrue(VcAnchor.sameBatchContent(new StoredBatch(), new StoredBatch()));
    }

    @Test // AN-A02, AN-A05: unknown JSON members are ignored, as by Go
    void wireFormatsIgnoreUnknownMembers() throws Exception {
        ObjectMapper m = new ObjectMapper();
        assertEquals("a", m.readValue("{\"vc_hash\":\"a\",\"x\":1}", Receipt.class).vcHash);
        assertEquals("a", m.readValue("{\"issuer_did\":\"a\",\"x\":1}", StoredBatch.class).issuerDid);
    }
}
