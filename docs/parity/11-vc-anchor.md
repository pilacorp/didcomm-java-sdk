# 11 VC batch anchoring parity (Go v1.14.1)

Package `com.pila.credential.vcanchor`. Roots, digests and receipts are checked byte for byte against Go-produced
vectors (`VcAnchorTest.byteExactAgainstGoVectors`).

| ID | Status | Java class / test | Note |
|---|---|---|---|
| AN-A01 | SAME | VcAnchor.buildBatch, BatchInput, Batch | |
| AN-A02 | FIXED | Batch.receipt, Receipt / VcAnchorParityTest.wireFormatsIgnoreUnknownMembers | |
| AN-A03 | SAME | VcAnchor.verifyReceiptLocal | |
| AN-A04 | SAME | Manager / ManagerTest | |
| AN-A05 | FIXED | Store, StoredBatch, sameBatchContent / ManagerTest, VcAnchorParityTest.wireFormatsIgnoreUnknownMembers | |
| AN-A06 | SAME | VcAnchor constants, VcAnchorException | |
| AN-001 | SAME | VcAnchorTest.buildBatchGeneratesVerifiableReceipt | |
| AN-002 | SAME | VcAnchorTest.buildBatchGeneratesVerifiableReceipt | |
| AN-003 | SAME | VcAnchorTest.rejectsDuplicateHashesAndBadInput | |
| AN-004 | SAME | VcAnchorTest.rejectsMoreThanMaxLeaves | |
| AN-005 | SAME | VcAnchorTest.rejectsDuplicateHashesAndBadInput | |
| AN-006 | FIXED | VcAnchorParityTest.hashNormalisation | trims Unicode white space only, as Go |
| AN-007 | SAME | VcAnchorParityTest.hashNormalisation | |
| AN-008 | SAME | VcAnchorTest.rejectsDuplicateHashesAndBadInput | |
| AN-009 | SAME | VcAnchorTest.byteExactAgainstGoVectors | |
| AN-010 | SAME | VcAnchorTest.byteExactAgainstGoVectors | |
| AN-011 | SAME | VcAnchorTest.proofLenMatchesGeneratedProofs | |
| AN-012 | SAME | VcAnchorTest.receiptCarriesLeafCountAndVerifies | |
| AN-013 | SAME | VcAnchorTest.rejectsTamperedLeaf | |
| AN-014 | SAME | VcAnchorTest.rejectsInternalNodeAsLeaf | |
| AN-015 | SAME | VcAnchorTest.rejectsInternalNodeAsLeaf | |
| AN-016 | SAME | VcAnchorTest.rejectsReceiptWithoutLeafCount | |
| AN-017 | SAME | VcAnchorTest.rejectsReceiptWithoutLeafCount | |
| AN-018 | SAME | VcAnchorTest.rejectsReceiptFromForeignTree | |
| AN-019 | SAME | VcAnchorTest.rejectsReceiptFromForeignTree | |
| AN-020 | SAME | VcAnchorTest.rejectsReceiptWithoutLeafCount | |
| AN-021 | SAME | VcAnchorParityTest.verifyInputErrors | |
| AN-022 | SAME | ManagerTest.persistsBatchAndGeneratesReceiptFromStore | |
| AN-023 | SAME | ManagerTest.generateReceiptRequiresMarkAnchored | |
| AN-024 | SAME | ManagerTest.generateReceiptRequiresMarkAnchored | |
| AN-025 | SAME | ManagerTest.storeRejectsSameTreeWithDifferentDigestButAcceptsRetry | |
| AN-026 | SAME | ManagerTest.storeContractRoundTrip | |
| AN-027 | SAME | ManagerTest.storeRejectsSameTreeWithDifferentDigestButAcceptsRetry | |
| AN-028 | SAME | VcAnchorParityTest.storedBatchChecks | |
| AN-029 | SAME | VcAnchorParityTest.storedBatchChecks | |
| AN-030 | SAME | ManagerTest.markAnchoredOnUnknownBatchAndNullStoreMiss | |
| AN-031 | SAME | ManagerTest.markAnchoredOnUnknownBatchAndNullStoreMiss | |
| AN-032 | SAME | VcAnchorParityTest.storedBatchChecks | |
| AN-033 | SAME | ManagerTest.storeRejectsSameTreeWithDifferentDigestButAcceptsRetry | |
