# 07 DID v1 parity (Go v1.14.1)

New package `com.pila.credential.didv1`. Tests: `DidV1Test`; expected hashes come from running the Go module.

| ID | Status | Java class / test | Note |
|---|---|---|---|
| D1-A01 | PORTED | DIDGenerator / config | `new DIDGenerator(config)` = WithConfig |
| D1-A02 | PORTED | Config / config | `Config.of` = config.New |
| D1-A03 | PORTED | DIDGenerator.generateDID / generate | |
| D1-A04 | PORTED | DIDGenerator.reGenerateDIDTX / goTransactionBytes | |
| D1-A05 | PORTED | DIDType / generate | string constants; ToBlockchainType is a cast, so omitted |
| D1-A06 | PORTED | DID, KeyPair, CreateDID / generate | records |
| D1-A07 | PORTED | DIDGenerator.randomHex / randomHex | |
| D1-A08 | PORTED | EthereumDIDRegistry / attributeInputs | HardhatArtifact omitted: only wraps the ABI file; call data is encoded directly |
| D1-A09 | PORTED | generateSetAttributeTx / goTransactionBytes | |
| D1-A10 | PORTED | reGenerateSetAttributeTx / rpcBasedTx | Go panics; Java estimates gas |
| D1-A11 | PORTED | parsePrivateKey, prepareAttributeInputs / rejects, attributeInputs | |
| D1-001 | PORTED | config | |
| D1-002 | PORTED | config | |
| D1-003 | PORTED | config, goTransactionBytes | chain id 0 gives v=27/28 as in go-ethereum (also fixed in didv2 LegacyTx) |
| D1-004 | PORTED | generate | |
| D1-005 | PORTED | generate | |
| D1-006 | PORTED | generate | |
| D1-007 | PORTED | generate | |
| D1-008 | PORTED | generate | |
| D1-009 | PORTED | generate | |
| D1-010 | PORTED | emptyType | |
| D1-011 | PORTED | generate | |
| D1-012 | PORTED | goTransactionBytes | byte-equal to Go |
| D1-013 | PORTED | generate | |
| D1-014 | PORTED | generate | |
| D1-015 | PORTED | goTransactionBytes | |
| D1-016 | PORTED | rejects | |
| D1-017 | PORTED | rejects | |
| D1-018 | PORTED | goTransactionBytes | Go `%v` formatting |
| D1-019 | PORTED | rejects | |
| D1-020 | PORTED | attributeInputs | |
| D1-021 | PORTED | attributeInputs | |
| D1-022 | PORTED | attributeInputs | |
| D1-023 | PORTED | attributeInputs, config | |
| D1-024 | PORTED | rpcBasedTx | |
| D1-025 | PORTED | randomHex | |
