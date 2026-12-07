# 08 DID v2 parity (Go v1.14.1)

Package `com.pila.credential.didv2`. Golden values come from running the Go module.

| ID | Status | Java class / test | Note |
|---|---|---|---|
| D2-A01 | SAME | DIDGenerator, Config.DEFAULT_* | |
| D2-A02 | SAME | Config.with* | |
| D2-A03 | SAME | Config.with* | |
| D2-A04 | SAME | Config.withVerificationMethods / withP256VerificationMethod | |
| D2-A05 | SAME | DIDGenerator.generateDID, Secret | |
| D2-A06 | SAME | generateDIDTX | |
| D2-A07 | SAME | generateIssuerSignature | |
| D2-A08 | SAME | generateDIDCreateTransaction | |
| D2-A09 | SAME | generateSetDocumentHash(ByIssuer)Transaction | |
| D2-A10 | FIXED | Documents.generate*KeyPair, KeyPair getters | |
| D2-A11 | SAME | Types, Documents.addressFromPublicKeyHex, DIDType | |
| D2-A12 | SAME | Documents.generateDIDDocument | |
| D2-A13 | SAME | Documents.new*VM / newSpec / newVerificationMethods | |
| D2-A14 | SAME | Documents.validate/hashDIDDocument | |
| D2-A15 | SAME | did.DIDDocumentOps | |
| D2-A16 | SAME | did.DIDDocumentOps | |
| D2-A17 | SAME | Rfc8785.transform / numberToJson | |
| D2-A18 | SAME | Signer, DefaultProvider | |
| D2-A19 | FIXED | Issuer (signPayload added) | |
| D2-A20 | SAME | didcontract.Contract, LegacyTx.Signed | |
| D2-A21 | SAME | Contract.*Tx, *Request | |
| D2-A22 | SAME | Contract.getCapabilityEpoch/getNonce/hasRole | |
| D2-A23 | SAME | Contract.decodeWriterAnchors | |
| D2-A24 | SAME | subdid.GenerateSubDID | |
| D2-A25 | SAME | subdid.SubDIDKeys | |
| D2-A26 | SAME | subdid.SubDIDDocuments | |
| D2-A27 | FIXED | subdid.SubDIDSignatures, SubDIDException.Kind | |
| D2-A28 | SAME | subdid.Merkle | |
| D2-A29 | SAME | subdid.Verifier, ProofResponse | |
| D2-001 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-002 | SAME | DidV2ParityTest.configuration |  |
| D2-003 | SAME | DidV2ParityTest.configuration |  |
| D2-004 | SAME | DidV2ParityTest.configuration | no warning is printed |
| D2-005 | SAME | ReviewGapsDidV2Test.namedOptionsAndDidConfigCopy |  |
| D2-006 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-007 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-008 | SAME | DidV2ParityTest.configuration, ReviewGapsDidV2Test.generatorResolvesConfigGeneratesCapIdAndSyncsEpochAndNonce |  |
| D2-009 | SAME | ReviewGapsDidV2Test.generatorResolvesConfigGeneratesCapIdAndSyncsEpochAndNonce |  |
| D2-010 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-011 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-012 | SAME | DidV2ParityTest.generateDidAndOptionAccumulation |  |
| D2-013 | SAME | DidV2ParityTest.generatorRejects |  |
| D2-014 | FIXED | DidV2ParityTest.generatorRejects | now "tx signer is required" |
| D2-015 | FIXED | DidV2ParityTest.didTxEqualsGo | Jackson writes Go wire format |
| D2-016 | FIXED | DidV2ParityTest.generatorRejects | error is prefixed "invalid DID document: " |
| D2-017 | SAME | ReviewGapsDidV2Test.generatorResolvesConfigGeneratesCapIdAndSyncsEpochAndNonce |  |
| D2-018 | SAME | ReviewGapsDidV2Test.generatorResolvesConfigGeneratesCapIdAndSyncsEpochAndNonce |  |
| D2-019 | SAME | ReviewGapsDidV2Test.generatorResolvesConfigGeneratesCapIdAndSyncsEpochAndNonce |  |
| D2-020 | SAME | DidV2ParityTest.generatorRejects |  |
| D2-021 | SAME | DidV2ParityTest.generatorRejects |  |
| D2-022 | SAME | DidV2GoFixturesTest.multikeyVector |  |
| D2-023 | SAME | DidV2ParityTest.keysAndIdentifiers |  |
| D2-024 | FIXED | DidV2ParityTest.keysAndIdentifiers | KeyPair getters added |
| D2-025 | FIXED | DidV2ParityTest.keysAndIdentifiers | lower-casing is locale independent |
| D2-026 | SAME | ReviewGapsDidV2Test.addressFromPublicKeyHexIsStrict |  |
| D2-027 | SAME | ReviewGapsDidV2Test.addressFromPublicKeyHexIsStrict |  |
| D2-028 | SAME | DidV2ParityTest.keysAndIdentifiers |  |
| D2-029 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-030 | SAME | DidV2GoFixturesTest.multikeyVector, DidV2ParityTest.p256VmRefusesOtherCurves |  |
| D2-031 | SAME | DidV2ParityTest.p256VmRefusesOtherCurves |  |
| D2-032 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-033 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-034 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-035 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-036 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-037 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-038 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-039 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-040 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-041 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-042 | SAME | DidV2GoFixturesTest.buildersAndContext |  |
| D2-043 | SAME | DidV2ParityTest.didTxEqualsGo |  |
| D2-044 | SAME | DidV2GoFixturesTest.validate |  |
| D2-045 | SAME | DidV2GoFixturesTest.validate |  |
| D2-046 | SAME | DidV2GoFixturesTest.validate |  |
| D2-047 | FIXED | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections | message prefix as Go |
| D2-048 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-049 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-050 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-051 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-052 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-053 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-054 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-055 | SAME | DidV2GoFixturesTest.validate, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-056 | SAME | DidV2GoFixturesTest.validate |  |
| D2-057 | SAME | DidV2ParityTest.didTxEqualsGo, DidV2VectorsTest.generateSubDIDVector |  |
| D2-058 | SAME | DidV2GoFixturesTest.documentSignatureFixtures |  |
| D2-059 | FIXED | DidV2ParityTest.parsedDocumentHashEqualsGo | a non-string controller is refused (Go cannot unmarshal it) |
| D2-060 | SAME | DidV2ParityTest.parsedDocumentHashEqualsGo |  |
| D2-061 | SAME | DidV2ParityTest.jsonCanonicalization |  |
| D2-062 | SAME | DidV2ParityTest.jsonCanonicalization |  |
| D2-063 | SAME | DidV2ParityTest.didTxEqualsGo, DidV2ParityTest.jsonCanonicalization |  |
| D2-064 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-065 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-066 | SAME | DidV2GoFixturesTest.addVerificationMethod, DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-067 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-068 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-069 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-070 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-071 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-072 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-073 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-074 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-075 | SAME | DidV2GoFixturesTest.addVerificationMethod |  |
| D2-076 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-077 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-078 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-079 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-080 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-081 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-082 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-083 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-084 | N/A |  | Java keeps Go fix #184 (owner decision): a soft-revoked key can be raised to keyCompromise. Test RevokeAgainTest |
| D2-085 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-086 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-087 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-088 | SAME | DidV2ParityTest.validateAndLifecycleRejections |  |
| D2-089 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-090 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-091 | SAME | DidV2GoFixturesTest.rotateRevokeAndPurposes |  |
| D2-092 | SAME | DidV2ParityTest.keysAndIdentifiers |  |
| D2-093 | SAME | DidV2ParityTest.keysAndIdentifiers |  |
| D2-094 | SAME | DidV2ParityTest.capabilitySignatureAndUpdateTxEqualGo |  |
| D2-095 | SAME | ReviewGapsDidV2Test.capIdMustBeExactly66CharactersAndAddressesStrictHex |  |
| D2-096 | SAME | ReviewGapsDidV2Test.capIdMustBeExactly66CharactersAndAddressesStrictHex |  |
| D2-097 | FIXED | DidV2ParityTest.capabilitySignatureAndUpdateTxEqualGo | JSON is {"V","R","S"} |
| D2-098 | FIXED | DidV2ParityTest.didTxEqualsGo | JSON is {"TxHex","TxHash"} |
| D2-099 | SAME | DidV2ParityTest.didTxEqualsGo |  |
| D2-100 | SAME | DidV2ParityTest.capabilitySignatureAndUpdateTxEqualGo |  |
| D2-101 | SAME | DidV2ParityTest.capabilitySignatureAndUpdateTxEqualGo |  |
| D2-102 | SAME | ReviewGapsDidV2Test.requestsValidateAddressesAndHexLengths |  |
| D2-103 | SAME | DidV2ParityTest.configuration |  |
| D2-104 | SAME | DidV2VectorsTest.writerTopicAndHasRoleSelector |  |
| D2-105 | SAME | DidV2VectorsTest.decodeWriterAnchorsFromRegistryOnly |  |
| D2-106 | SAME | ReviewGapsDidV2Test.writerLogDecodingChecksBounds |  |
| D2-107 | SAME | VerifierTest.malformedProofsAndUnreadableChains |  |
| D2-108 | SAME | VerifierTest.malformedProofsAndUnreadableChains | decodeWriterAnchors takes logs only, so status cannot affect it |
| D2-109 | SAME | ReviewGapsDidV2Test.hasRoleNeedsAnExactBoolWord |  |
| D2-110 | SAME | DidV2GoFixturesTest.kdfRows |  |
| D2-111 | SAME | DidV2ParityTest.subDidInputRejections |  |
| D2-112 | FIXED | DidV2GoFixturesTest.kdfRows | only a lower-case 0x root prefix, as Go |
| D2-113 | SAME | DidV2GoFixturesTest.kdfRows |  |
| D2-114 | SAME | DidV2GoFixturesTest.kdfRows |  |
| D2-115 | SAME | DidV2ParityTest.subDidInputRejections |  |
| D2-116 | SAME | DidV2GoFixturesTest.kdfRows |  |
| D2-117 | SAME | DidV2ParityTest.subDidInputRejections |  |
| D2-118 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-119 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-120 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-121 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-122 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-123 | SAME | DidV2GoFixturesTest.validateSubDid |  |
| D2-124 | SAME | DidV2GoFixturesTest.documentSignatureFixtures |  |
| D2-125 | FIXED | DidV2ParityTest.subDidSignaturesAndRequestBody | typed CONSENT_INVALID |
| D2-126 | FIXED | DidV2ParityTest.subDidSignaturesAndRequestBody | typed CONSENT_INVALID |
| D2-127 | SAME | DidV2GoFixturesTest.documentSignatureFixtures |  |
| D2-128 | FIXED | DidV2GoFixturesTest.documentSignatureFixtures, DidV2ParityTest.subDidSignaturesAndRequestBody | typed POSSESSION_INVALID |
| D2-129 | FIXED | DidV2ParityTest.subDidSignaturesAndRequestBody | r/s range checked on recovery |
| D2-130 | SAME | DidV2GoFixturesTest.documentSignatureFixtures, DidV2VectorsTest.generateSubDIDVector |  |
| D2-131 | SAME | DidV2ParityTest.subDidSignaturesAndRequestBody |  |
| D2-132 | SAME | DidV2ParityTest.subDidGenerationRejects |  |
| D2-133 | SAME | DidV2ParityTest.subDidGenerationRejects |  |
| D2-134 | SAME | DidV2ParityTest.subDidGenerationRejects |  |
| D2-135 | SAME | DidV2ParityTest.subDidGenerationRejects |  |
| D2-136 | SAME | DidV2ParityTest.subDidGenerationRejects |  |
| D2-137 | FIXED | DidV2ParityTest.subDidSignaturesAndRequestBody, DidV2VectorsTest.generateSubDIDVector | GenerateSubDID.Result serialises as the request body |
| D2-138 | SAME | DidV2VectorsTest.merkleRootVectors |  |
| D2-139 | SAME | DidV2GoFixturesTest.merkleProofs |  |
| D2-140 | SAME | DidV2GoFixturesTest.merkleProofs |  |
| D2-141 | SAME | DidV2GoFixturesTest.merkleProofs |  |
| D2-142 | SAME | DidV2ParityTest.subDidInputRejections |  |
| D2-143 | SAME | DidV2ParityTest.subDidInputRejections |  |
| D2-144 | SAME | VerifierTest.proofResponseParsesTheApiJson |  |
| D2-145 | SAME | VerifierTest.constructionAndRequestValidation |  |
| D2-146 | SAME | VerifierTest.constructionAndRequestValidation |  |
| D2-147 | SAME | VerifierTest.activeAndRevokedLeaves |  |
| D2-148 | SAME | VerifierTest.activeAndRevokedLeaves |  |
| D2-149 | SAME | VerifierTest.activeAndRevokedLeaves |  |
| D2-150 | SAME | VerifierTest.everyInvalidReason |  |
| D2-151 | SAME | VerifierTest.malformedProofsAndUnreadableChains |  |
| D2-152 | SAME | VerifierTest.everyInvalidReason |  |
| D2-153 | SAME | VerifierTest.everyInvalidReason |  |
| D2-154 | SAME | VerifierTest.everyInvalidReason |  |
| D2-155 | SAME | VerifierTest.everyInvalidReason |  |
| D2-156 | SAME | VerifierTest.malformedProofsAndUnreadableChains |  |
| D2-157 | SAME | VerifierTest.everyInvalidReason |  |
| D2-158 | SAME | VerifierTest.everyInvalidReason |  |
| D2-159 | SAME | VerifierTest.lastEntryForTheTreeWins |  |
| D2-160 | SAME | VerifierTest.onlyTheNamedChainIsRead |  |
| D2-161 | SAME | VerifierTest.nodeOnAnotherChainId |  |
| D2-162 | SAME | VerifierTest.malformedProofsAndUnreadableChains, VerifierTest.namedChainMissingFromTheProof |  |
| D2-163 | SAME | VerifierTest.malformedProofsAndUnreadableChains |  |
