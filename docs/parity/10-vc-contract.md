# 10 On-chain VC verification parity (Go v1.14.1)

Package `com.pila.credential.vccontract`. Tests live in the same package; calldata, topics and log data are checked
against Go-produced vectors (`VcContractTest.goVectorTopicsCalldataFoldAndLogData`).

| ID | Status | Java class / test | Note |
|---|---|---|---|
| CT-A01 | SAME | CredentialRegistry / RegistryConfigTest | no `close()`: java.net.http holds nothing to release on Java 17 |
| CT-A02 | FIXED | verifyVCHashByTx, VerifyByTxRequest / VcContractParityTest.foldInputsAndRequestJson | request JSON uses Go field names |
| CT-A03 | SAME | isRootAnchored(AtContract) / RegistryLogsTest | |
| CT-A04 | FIXED | foldProof / VcContractParityTest.foldInputsAndRequestJson | refuses non-32-byte input |
| CT-A05 | SAME | verifyVCHashOnChain / RegistryConfigTest | |
| CT-A06 | SAME | getTreeRoot, hasTree, getAnchoredRoot / RegistryLogsTest | |
| CT-A07 | SAME | VcContractException.* | |
| CT-001 | SAME | RegistryConfigTest.connectRequiresRpcUrl | |
| CT-002 | SAME | RegistryConfigTest.acceptsNoContractAddressAndTrustsAlsoTrust | |
| CT-003 | SAME | RegistryConfigTest.noContractAddressStillReadsLogs | |
| CT-004 | SAME | RegistryConfigTest.viewFunctionsReportTheMissingContractAddress | |
| CT-005 | SAME | RegistryConfigTest.emptyTrustedSetBelievesEveryEmitter | |
| CT-006 | SAME | RegistryConfigTest.emptyTrustedSetBelievesEveryEmitter | |
| CT-007 | SAME | RegistryConfigTest.emptyTrustedSetBelievesEveryEmitter | |
| CT-008 | SAME | RegistryConfigTest.refusesTheZeroAddress | |
| CT-009 | SAME | RegistryConfigTest.refusesAMalformedAddressNamingTheEntry | |
| CT-010 | SAME | VcContractTest.verifyRequestValidate | |
| CT-011 | SAME | VcContractTest.verifyByTxRequestValidate | |
| CT-012 | SAME | VcContractTest.verifyRequestValidate, VerifyByTxTest.malformedRequestsAreErrors | |
| CT-013 | SAME | VcContractTest.hexToBytes32, parseProof | |
| CT-014 | SAME | VcContractTest.hashPairSortedAndKnownVector | |
| CT-015 | SAME | VcContractTest.hashPairSortedAndKnownVector | |
| CT-016 | SAME | VcContractTest.foldProofMerkle | |
| CT-017 | SAME | VcContractTest.foldProofMerkle | |
| CT-018 | SAME | VcContractTest.foldProofMerkle | |
| CT-019 | SAME | RegistryLogsTest.readsEveryEventShape | |
| CT-020 | SAME | RegistryLogsTest.rejectsARootNotInTheLogs | |
| CT-021 | SAME | RegistryLogsTest.rejectsAnotherIssuersRoot | |
| CT-022 | SAME | RegistryLogsTest.rejectsForeignEmitter | |
| CT-023 | SAME | RegistryLogsTest.trustsEveryConfiguredContract | |
| CT-024 | SAME | RegistryLogsTest.readsMixedLogsInOneReceipt | |
| CT-025 | SAME | RegistryLogsTest.pinsEmitter | |
| CT-026 | SAME | RegistryLogsTest.rejectsUntrustedPin | |
| CT-027 | SAME | RegistryLogsTest.topiclessAndTruncatedLogs | |
| CT-028 | SAME | RegistryLogsTest.topiclessAndTruncatedLogs | |
| CT-029 | SAME | RegistryLogsTest.receiptOutcomes | |
| CT-030 | SAME | RegistryLogsTest.withoutAReceiptSource | |
| CT-031 | SAME | RegistryLogsTest.receiptOutcomes | |
| CT-032 | SAME | RegistryLogsTest.rejectsABatchLogWithMismatchedArrays | |
| CT-033 | SAME | RegistryLogsTest.skipsNilLogs, JsonRpcClientTest | |
| CT-034 | SAME | RegistryLogsTest.emptyRootIsAVerdictAndSkipsTheReceiptLookup | |
| CT-035 | SAME | RegistryLogsTest.emptyRootIsAVerdictAndSkipsTheReceiptLookup | |
| CT-036 | FIXED | VcContractParityTest.malformedRpcAnswersAreErrors, RegistryLogsTest | a broken RPC answer used to read as not found or reverted |
| CT-037 | SAME | VerifyByTxTest.verdicts | |
| CT-038 | SAME | VerifyByTxTest.verdicts | |
| CT-039 | SAME | VerifyByTxTest.verdicts | |
| CT-040 | SAME | VerifyByTxTest.unminedIsAFailureNotAVerdict | |
| CT-041 | SAME | VerifyByTxTest.previousContractsAnchoringsKeepVerifying | |
| CT-042 | SAME | VerifyByTxTest.pinning | |
| CT-043 | SAME | VerifyByTxTest.malformedRequestsAreErrors | |
| CT-044 | SAME | VerifyByTxTest.treeIndexIsIgnored | |
| CT-045 | SAME | RegistryLogsTest.getAnchoredRootStillServesLegacyAnchorings | |
| CT-046 | SAME | RegistryLogsTest.getAnchoredRootFindsNothingInCurrentEvents | |
| CT-047 | SAME | RegistryLogsTest.skipsNilLogs | |
| CT-048 | FIXED | RegistryConfigTest.verifyVCHashOnChain..., VcContractParityTest.viewResultsMayBeLongerThanOneWord | longer results accepted as go-ethereum does |
| CT-049 | FIXED | same as CT-048 | |
