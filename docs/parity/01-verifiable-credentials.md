# Parity with go-credential-sdk v1.14.1: verifiable credentials

FIXED: 26, N/A: 1, SAME: 237, NOT DONE: 0

README bug "JSON-LD VC signer is not compared with issuer": FIXED, `JSONMap.requireProofBy`, `VcProofCasesTest.signerMustBeIssuer`.
README bug "JwtProof2020 token is not compared with the document": not part of this module (common/proofs).

| ID | Status | Java | Test | Note |
|---|---|---|---|---|
| VC-A01 | SAME | CredentialConfig | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A02 | FIXED | Credential | VcContentsAndOptionsCasesTest / VcProofCasesTest | getContents bytes |
| VC-A03 | SAME | CredentialData | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A04 | SAME | CredentialContents | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A05 | SAME | Status/Subject/Schema/TermsOfUse | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A06 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A07 | SAME | CredentialParser | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A08 | SAME | CredentialParser | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A09 | SAME | JSONCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A10 | SAME | JSONCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A11 | SAME | JSONCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A12 | FIXED | JSONCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest | issuer binding (Go bug not copied) |
| VC-A13 | SAME | JWTCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A14 | FIXED | JWTCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest | token bytes; deterministic ES256K |
| VC-A15 | SAME | JWTCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A16 | SAME | JWTCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A17 | SAME | JOSECredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A18 | FIXED | JOSECredential | VcContentsAndOptionsCasesTest / VcProofCasesTest | token bytes; deterministic ES256K |
| VC-A19 | SAME | JOSECredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A20 | SAME | JOSECredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A21 | SAME | ECDSASDCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A22 | FIXED | ECDSASDCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest | path conversion |
| VC-A23 | SAME | ECDSASDCredential | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A24 | SAME | CredentialOptions | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A25 | SAME | CredentialOptions | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A26 | SAME | CredentialOptions | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-A27 | SAME | SDJWTRequiresJOSEException, JOSECredential, CredentialParser | VcContentsAndOptionsCasesTest / VcProofCasesTest |  |
| VC-001 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.requiredProperties |  |
| VC-002 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.requiredProperties |  |
| VC-003 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.requiredProperties |  |
| VC-004 | FIXED | CredentialHelper | VcContentsAndOptionsCasesTest.invalidContext | message now says invalid @context |
| VC-005 | FIXED | CredentialHelper | VcContentsAndOptionsCasesTest.invalidContext | message now says invalid @context |
| VC-006 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.singleValueVersusArray |  |
| VC-007 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.singleValueVersusArray |  |
| VC-008 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.singleValueVersusArray |  |
| VC-009 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-010 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-011 | FIXED | CredentialHelper | VcContentsAndOptionsCasesTest.singleValueVersusArray | unset schema id/type are written as "" (were null) |
| VC-012 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-013 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-014 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-015 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.statusAndTermsOfUse |  |
| VC-016 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.singleValueVersusArray |  |
| VC-018 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.termsOfUseTypeInNQuads |  |
| VC-019 | SAME | CredentialHelper | VcContentsAndOptionsCasesTest.termsOfUseTypeInNQuads |  |
| VC-020 | FIXED | CredentialHelper | VcContentsAndOptionsCasesTest.fixedContentsAndSigningInput | contents bytes are Go JSON (sorted keys) |
| VC-021 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectRefusals |  |
| VC-022 | FIXED | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectRefusals | trailing data after a JSON object is refused |
| VC-023 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectRefusals |  |
| VC-024 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-025 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-026 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-027 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-028 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-029 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-030 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-031 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-032 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-033 | SAME | CredentialParser | VcContentsAndOptionsCasesTest.parseWithValidationAndConstructorChecks |  |
| VC-034 | FIXED | CredentialParser | VcContentsAndOptionsCasesTest.autoDetectRefusals | trailing data after a JSON object is refused |
| VC-035 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-036 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-037 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-038 | FIXED | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.autoDetectFormats | contents bytes are Go JSON |
| VC-039 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.autoDetectFormats |  |
| VC-040 | FIXED | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders | issuer object is read |
| VC-041 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-042 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-043 | FIXED | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders | null subject id refused |
| VC-044 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-045 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-046 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-047 | SAME | Vcdm, CredentialHelper | VcContentsAndOptionsCasesTest.fieldReaders |  |
| VC-048 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.optionDefaults |  |
| VC-049 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.optionDefaults |  |
| VC-050 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.optionDefaults |  |
| VC-051 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.parseWithValidationAndConstructorChecks |  |
| VC-052 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.parseWithValidationAndConstructorChecks |  |
| VC-053 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.checkOrder |  |
| VC-054 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.optionDefaults |  |
| VC-055 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-056 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-057 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-058 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-059 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-060 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-061 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-062 | SAME | CredentialOptions, CredentialSupport | VcContentsAndOptionsCasesTest.signingOptionRules |  |
| VC-063 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-064 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-065 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-066 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-067 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-068 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-069 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-070 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-071 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-072 | SAME | CredentialSupport | VcContentsAndOptionsCasesTest.schemaValidation |  |
| VC-073 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-074 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-075 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-076 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-077 | FIXED | Vcdm | VcContentsAndOptionsCasesTest.validityWindow | null validFrom/validUntil refused |
| VC-078 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-079 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-080 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-081 | SAME | Vcdm | VcContentsAndOptionsCasesTest.validityWindow |  |
| VC-082 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaims |  |
| VC-083 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaims |  |
| VC-084 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaims |  |
| VC-085 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaims |  |
| VC-086 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaimsPerFormat |  |
| VC-087 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaimsPerFormat |  |
| VC-088 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaimsPerFormat |  |
| VC-089 | SAME | Vcdm | VcContentsAndOptionsCasesTest.timeClaimsPerFormat |  |
| VC-090 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-091 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-092 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-093 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck | like the checklist; the doc calls rejecting an array a Go bug, kept for parity |
| VC-094 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-095 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-096 | SAME | CredentialSupport, CredentialStatus | VcContentsAndOptionsCasesTest.revocationCheck |  |
| VC-097 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-098 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-099 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-100 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-101 | FIXED | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey | message says unsupported key kind |
| VC-102 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-103 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-104 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-105 | FIXED | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone | message says does not verify against verification method |
| VC-106 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-107 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-108 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-109 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-110 | SAME | JSONCredential, JSONMap | VcProofCasesTest.suiteFollowsTheKey |  |
| VC-111 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-112 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-113 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-114 | SAME | JSONCredential, JSONMap | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-115 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-116 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-117 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-118 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-119 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-120 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-121 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-122 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-123 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-124 | SAME | JSONCredential, JSONMap | VcProofCasesTest.externalSigning |  |
| VC-125 | SAME | JSONCredential, JSONMap | VcProofCasesTest.legacyHex |  |
| VC-126 | SAME | JSONCredential, JSONMap | VcProofCasesTest.legacyHex |  |
| VC-127 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-128 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-129 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-130 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-131 | FIXED | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa | Java-only: one proof must be by the issuer (Go bug not copied); co-signers still allowed |
| VC-132 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-133 | SAME | JSONCredential, JSONMap | VcProofCasesTest.proofSetsAndRsa |  |
| VC-134 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-135 | SAME | JSONCredential, JSONMap | VcProofCasesTest.legacyHex |  |
| VC-136 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-137 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-138 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-139 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-140 | SAME | JSONCredential, JSONMap | VcProofCasesTest.secp256k1ProofTampering |  |
| VC-141 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash |  |
| VC-142 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash |  |
| VC-143 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash |  |
| VC-144 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash |  |
| VC-145 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash, VcProofCasesTest.legacyHex, VcProofCasesTest.secp256k1ProofTampering |  |
| VC-146 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.jsonHash |  |
| VC-147 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.tokenHash |  |
| VC-148 | SAME | JSONCredential, JWTCredential, JOSECredential | VcProofCasesTest.tokenHash |  |
| VC-149 | FIXED | JWTCredential | VcProofCasesTest.jwtBytes | JWT segments are Go JSON byte for byte |
| VC-150 | FIXED | JWTCredential | VcProofCasesTest.jwtBytes | JWT segments are Go JSON byte for byte |
| VC-151 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-152 | FIXED | JWTCredential | VcProofCasesTest.jwtSigningAndVerify | message says not supported for JWT |
| VC-153 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-154 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-155 | FIXED | JWTCredential | VcProofCasesTest.jwtSigningAndVerify | message hints withVerificationMethodKey |
| VC-156 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-157 | FIXED | JWTCredential | VcProofCasesTest.jwtSigningAndVerify | DefaultSignerProvider uses RFC 6979 like Go |
| VC-158 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-159 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-160 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-161 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-162 | SAME | JWTCredential | VcProofCasesTest.jwtSigningAndVerify |  |
| VC-163 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-164 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-165 | SAME | JWTCredential | VcContentsAndOptionsCasesTest.sdRefusalBeforeResolution, VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-166 | SAME | JWTCredential | VcContentsAndOptionsCasesTest.sdRefusalBeforeResolution, VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-167 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-168 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-169 | SAME | JWTCredential | VcContentsAndOptionsCasesTest.sdRefusalBeforeResolution, VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-170 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-171 | SAME | JWTCredential | VcProofCasesTest.jwtParsingAndSdRefusal |  |
| VC-172 | FIXED | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild | JWT segments are Go JSON byte for byte |
| VC-173 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild |  |
| VC-174 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild |  |
| VC-175 | FIXED | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild | type is no longer defaulted at build |
| VC-176 | N/A | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild | contents model has no field that can put vc/vp at the root (same in Go); removal code is present |
| VC-177 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild |  |
| VC-178 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-179 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-180 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-181 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-182 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseBuild |  |
| VC-183 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-184 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-185 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-186 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-187 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-188 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.joseParseAndExternalSignature |  |
| VC-189 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.issuerForgery |  |
| VC-190 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.issuerForgery |  |
| VC-191 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.issuerForgery |  |
| VC-192 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.issuerForgery |  |
| VC-193 | SAME | JOSECredential, JWTVerifier | VcProofCasesTest.issuerForgery |  |
| VC-194 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-195 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-196 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-197 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-198 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-199 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-200 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-201 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-202 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-203 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdIssuance |  |
| VC-204 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-205 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-206 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-207 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-208 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-209 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-210 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-211 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-212 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-213 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-214 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-215 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-216 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-217 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-218 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.sdParsingSecurity |  |
| VC-219 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-220 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-221 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-222 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-223 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-224 | SAME | JOSECredential, common/sdjwt | VcProofCasesTest.holderPresentation |  |
| VC-225 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-226 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-227 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-228 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSdSecpBaseProof |  |
| VC-229 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-230 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-231 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-232 | SAME | ECDSASDCredential | VcProofCasesTest.pathConversion |  |
| VC-233 | FIXED | ECDSASDCredential | VcProofCasesTest.pathConversion | trailing empty segments kept; blank (non-empty) paths kept |
| VC-234 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-235 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd |  |
| VC-236 | SAME | ECDSASDCredential | VcProofCasesTest.signingFailuresLeaveTheDocumentAlone |  |
| VC-237 | SAME | ECDSASDCredential | VcProofCasesTest.derivedCredentialInPresentation |  |
| VC-238 | SAME | ECDSASDCredential | VcProofCasesTest.ecdsaSd | differs only if issuer is not mandatory/selected: derive() fails at once (Go fails at re-parse) |
