# Parity with go-credential-sdk v1.14.1: verifiable presentations

FIXED: 17, SAME: 165, NOT DONE: 0

README bug "JSON-LD VP signer is not compared with holder": FIXED, `JSONMap.requireProofBy` (signer DID = holder and proofPurpose authentication), `VpCasesTest.signerMustBeHolder`.

| ID | Status | Java | Test | Note |
|---|---|---|---|---|
| VP-A01 | FIXED | PresentationConfig | VpCasesTest.accessorsAndDefaults | vp base URL no longer follows vc.init |
| VP-A02 | SAME | Presentation | VpCasesTest |  |
| VP-A03 | SAME | PresentationContents/PresentationData | VpCasesTest |  |
| VP-A04 | SAME | PresentationParser | VpCasesTest |  |
| VP-A05 | SAME | PresentationParser | VpCasesTest |  |
| VP-A06 | FIXED | JSONPresentation | VpCasesTest | holder binding (Go bug not copied) |
| VP-A07 | SAME | JWTPresentation | VpCasesTest |  |
| VP-A08 | SAME | JOSEPresentation | VpCasesTest |  |
| VP-A09 | SAME | JSONPresentation/JWTPresentation/JOSEPresentation | VpCasesTest | vp+jwt calls the signer before content checks, like Go |
| VP-A10 | FIXED | JSONPresentation/JWTPresentation/JOSEPresentation | VpCasesTest | added JOSEPresentation.addProof(hex) |
| VP-A11 | SAME | JSONPresentation/JWTPresentation/JOSEPresentation | VpCasesTest |  |
| VP-A12 | SAME | JSONPresentation/JWTPresentation/JOSEPresentation | VpCasesTest |  |
| VP-A13 | SAME | JOSEPresentation | VpCasesTest |  |
| VP-A14 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A15 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A16 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A17 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A18 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A19 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A20 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A21 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A22 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A23 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A24 | SAME | PresentationOptions | VpCasesTest |  |
| VP-A25 | SAME | JOSEPresentation | VpCasesTest |  |
| VP-001 | SAME | PresentationParser | VpCasesTest.formatDetection |  |
| VP-002 | SAME | PresentationParser | VpCasesTest.formatDetection |  |
| VP-003 | SAME | PresentationParser | VpCasesTest.formatDetection |  |
| VP-004 | SAME | PresentationParser | VpCasesTest.formatDetection |  |
| VP-005 | FIXED | PresentationParser | VpCasesTest.formatDetection | JWT parser no longer strips whitespace |
| VP-006 | SAME | PresentationParser | VpCasesTest.formatDetection |  |
| VP-007 | FIXED | PresentationParser | VpCasesTest.formatDetection | trailing data after a JSON object is refused |
| VP-008 | FIXED | PresentationParser | VpCasesTest.formatDetection | trailing data after a JSON object is refused |
| VP-009 | SAME | PresentationParser | VpCasesTest.parseOptionsAndRoundTrips |  |
| VP-010 | SAME | PresentationParser | VpCasesTest.parseOptionsAndRoundTrips |  |
| VP-011 | SAME | PresentationParser | VpCasesTest.parseOptionsAndRoundTrips |  |
| VP-012 | SAME | PresentationParser | VpCasesTest.parseOptionsAndRoundTrips |  |
| VP-013 | SAME | PresentationParser | VpCasesTest.parserClaimRules |  |
| VP-014 | SAME | PresentationParser | VpCasesTest.parserClaimRules |  |
| VP-015 | SAME | PresentationParser | VpCasesTest.parserClaimRules |  |
| VP-016 | SAME | PresentationParser | VpCasesTest.parserClaimRules |  |
| VP-017 | SAME | PresentationParser | VpCasesTest.parserClaimRules |  |
| VP-018 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-019 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-020 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-021 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-022 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-023 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-024 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-025 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-026 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-027 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-028 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-029 | SAME | JOSEPresentation | VpCasesTest.joseShape |  |
| VP-030 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-031 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-032 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-033 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-034 | FIXED | PresentationHelper | VpCasesTest.contentsModel | message says invalid @context |
| VP-035 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-036 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-037 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-038 | SAME | PresentationHelper | VpCasesTest.serialize |  |
| VP-039 | SAME | PresentationHelper | VpCasesTest.serialize |  |
| VP-040 | SAME | PresentationHelper | VpCasesTest.serialize |  |
| VP-041 | SAME | PresentationHelper | VpCasesTest.contentsModel |  |
| VP-042 | FIXED | JWTPresentation | VpCasesTest.jwtShape | JWT segments are Go JSON byte for byte |
| VP-043 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-044 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-045 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-046 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-047 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-048 | SAME | JWTPresentation | VpCasesTest.jwtShape |  |
| VP-049 | FIXED | JWTPresentation | VpCasesTest.jwtShape | JWT segments are Go JSON byte for byte |
| VP-050 | SAME | JWTPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-051 | FIXED | JWTPresentation | VpCasesTest.jwtShape | contents bytes are Go JSON |
| VP-052 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-053 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-054 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-055 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-056 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-057 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-058 | SAME | JOSEPresentation | VpCasesTest.joseEnvelopes |  |
| VP-059 | SAME | JOSEPresentation | VpCasesTest.joseEnvelopes |  |
| VP-060 | SAME | JOSEPresentation | VpCasesTest.joseEnvelopes |  |
| VP-061 | SAME | JOSEPresentation | VpCasesTest.joseEnvelopes |  |
| VP-062 | FIXED | JOSEPresentation | VpCasesTest.joseShapeAndSigning | contents bytes are Go JSON |
| VP-063 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-064 | SAME | JOSEPresentation | VpCasesTest.joseShapeAndSigning |  |
| VP-065 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-066 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-067 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-068 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-069 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-070 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-071 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures |  |
| VP-072 | FIXED | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSignatures | DefaultSignerProvider uses RFC 6979 like Go |
| VP-073 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-074 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-075 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-076 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-077 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-078 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-079 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-080 | SAME | JWTPresentation, JOSEPresentation | VpCasesTest.tokenSigningOptions |  |
| VP-081 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-082 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-083 | FIXED | JSONPresentation | VpCasesTest.jsonSigning | message says unsupported key kind |
| VP-084 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-085 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-086 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-087 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-088 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-089 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-090 | SAME | JSONPresentation | VpCasesTest.jsonSigning |  |
| VP-091 | SAME | JSONPresentation | VpCasesTest.jsonTermsAndProofSets |  |
| VP-092 | SAME | JSONPresentation | VpCasesTest.jsonTermsAndProofSets |  |
| VP-093 | SAME | JSONPresentation | VpCasesTest.jsonTermsAndProofSets |  |
| VP-094 | SAME | JSONPresentation | VpCasesTest.jsonTermsAndProofSets |  |
| VP-095 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-096 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-097 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-098 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-099 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-100 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-101 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-102 | SAME | JSONPresentation | VpCasesTest.jsonExternalProof |  |
| VP-103 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-104 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-105 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-106 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-107 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-108 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-109 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-110 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-111 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.jws2020Rsa |  |
| VP-112 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.legacyHex |  |
| VP-113 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.proofVerification |  |
| VP-114 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.jsonTermsAndProofSets |  |
| VP-115 | SAME | JSON/JWT/JOSEPresentation, JSONMap | VpCasesTest.jsonTermsAndProofSets |  |
| VP-116 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-117 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-118 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-119 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-120 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-121 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-122 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-123 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-124 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.domainSetsAndSeveralProofs |  |
| VP-125 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.domainSetsAndSeveralProofs |  |
| VP-126 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.domainSetsAndSeveralProofs |  |
| VP-127 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-128 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-129 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-130 | SAME | PresentationAudience, JSONPresentation | VpCasesTest.challengeAndDomain |  |
| VP-131 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-132 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-133 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-134 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-135 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-136 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-137 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-138 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-139 | FIXED | Vcdm | VpCasesTest.validityWindow | null validFrom/validUntil refused |
| VP-140 | SAME | Vcdm | VpCasesTest.validityWindow |  |
| VP-141 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-142 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-143 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-144 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-145 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-146 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-147 | FIXED | PresentationHelper | VpCasesTest.embeddedCredentials | explicit zero VC leeway overrides the presentation leeway |
| VP-148 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-149 | FIXED | PresentationHelper | VpCasesTest.embeddedCredentials | empty credential array refused |
| VP-150 | SAME | PresentationHelper | VpCasesTest.embeddedCredentials |  |
| VP-151 | FIXED | PresentationHelper | VpCasesTest.embeddedCredentials | type, context and dates are checked under VC validation |
| VP-152 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.contentsModel |  |
| VP-153 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.accessorsAndDefaults |  |
| VP-154 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.accessorsAndDefaults |  |
| VP-155 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.accessorsAndDefaults |  |
| VP-156 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.accessorsAndDefaults |  |
| VP-157 | SAME | PresentationOptions, PresentationConfig | VpCasesTest.accessorsAndDefaults |  |
