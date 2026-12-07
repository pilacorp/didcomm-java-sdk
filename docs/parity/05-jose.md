# Parity: jose (com.pila.credential.jose)

Reference: go-credential-sdk v1.14.1. Tests: src/test/java/com/pila/credential/jose.

| Case | Status | Java class / test | Note |
|---|---|---|---|
| JO-A01 | PORTED | Jose |  |
| JO-A02 | PORTED | Jose |  |
| JO-A03 | PORTED | Jose |  |
| JO-A04 | PORTED | Jose |  |
| JO-A05 | PORTED | JoseException.Code |  |
| JO-A06 | PORTED | Jws.sign |  |
| JO-A07 | PORTED | Jws.verify |  |
| JO-A08 | PORTED | Jws.unverifiedHeader/unverifiedPayload |  |
| JO-A09 | PORTED | Jws.Header |  |
| JO-A10 | PORTED | JwsSigner |  |
| JO-A11 | PORTED | JwsSigner.of |  |
| JO-A12 | PORTED | JwsSigner.digest |  |
| JO-A13 | PORTED | Jws.ES256/ES256K |  |
| JO-A14 | PORTED | JoseException.Code |  |
| JO-A15 | PORTED | Jwt.numericDate/dateClaim |  |
| JO-A16 | PORTED | Jwt.checkExpNbf |  |
| JO-A17 | PORTED | Jwt.checkAud |  |
| JO-A18 | PORTED | Jwk |  |
| JO-A19 | PORTED | SdJwt.split |  |
| JO-A20 | PORTED | SdJwt.parseDisclosure |  |
| JO-A21 | PORTED | SdJwt.conceal |  |
| JO-A22 | PORTED | SdJwt (path = List of String/Integer) |  |
| JO-A23 | PORTED | Recreated.of |  |
| JO-A24 | PORTED | Recreated.disclosures |  |
| JO-A25 | PORTED | Recreated.disclosed |  |
| JO-A26 | PORTED | Recreated.issued / Node |  |
| JO-A27 | PORTED | SdJwt.sdHash |  |
| JO-A28 | PORTED | SdJwt.newKbJwt |  |
| JO-A29 | PORTED | SdJwt.verifyKbJwt |  |
| JO-A30 | PORTED | JoseException.Code KB_* |  |
| JO-001 | PORTED | Jose.decodeSegment / JoseJsonTest |  |
| JO-002 | PORTED | Jose.decodeSegment / JoseJsonTest |  |
| JO-003 | PORTED | Jose.decodeSegment / JoseJsonTest |  |
| JO-004 | PORTED | Jose.decodeSegment / JoseJsonTest |  |
| JO-005 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-006 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-007 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-008 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-009 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-010 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-011 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-012 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-013 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-014 | PORTED | Jose.decodeJson / JoseJsonTest |  |
| JO-015 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-016 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-017 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-018 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-019 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest | no value is retained; keys are transient strings |
| JO-020 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-021 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-022 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-023 | PORTED | Jose.decodeJsonStringMember / JoseJsonTest |  |
| JO-024 | PORTED | Jose.encodeJson / JoseJsonTest |  |
| JO-025 | PORTED | Jose.encodeJson / JoseJsonTest |  |
| JO-026 | PORTED | Jose.encodeJson / JoseJsonTest |  |
| JO-027 | N/A | Jose.encodeJson / JoseJsonTest | Java encoder takes no pre-encoded raw fragment (no json.RawMessage) |
| JO-028 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-029 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-030 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-031 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-032 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-033 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-034 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-035 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-036 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-037 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-038 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-039 | PORTED | Jws.sign / JwsJwkTest | depth and 64 KiB; the duplicate-key-in-raw-value input cannot be built |
| JO-040 | PORTED | Jws.sign / JwsJwkTest | nil signer and unencodable header; Java has no context argument |
| JO-041 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-042 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-043 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-044 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-045 | PORTED | Jws.sign / JwsJwkTest | cancellation is thread interrupt: SIGNER_FAILED with InterruptedException as cause |
| JO-046 | PORTED | Jws.sign / JwsJwkTest |  |
| JO-047 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-048 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-049 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-050 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-051 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-052 | PORTED | JwsSigner / JwsJwkTest |  |
| JO-053 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-054 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-055 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-056 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-057 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-058 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-059 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-060 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-061 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-062 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-063 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-064 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-065 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-066 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-067 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-068 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-069 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-070 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-071 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-072 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-073 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-074 | PORTED | Jws.verify / JwsJwkTest |  |
| JO-075 | PORTED | Jws.Header.typIs / JwsJwkTest |  |
| JO-076 | PORTED | Jws.Header.typIs / JwsJwkTest |  |
| JO-077 | PORTED | Jws.Header.typIs / JwsJwkTest |  |
| JO-078 | PORTED | Jwt / JoseJsonTest |  |
| JO-079 | PORTED | Jwt / JoseJsonTest |  |
| JO-080 | PORTED | Jwt / JoseJsonTest | range is that of java.time.Instant (the Go range is Go-specific) |
| JO-081 | PORTED | Jwt / JoseJsonTest |  |
| JO-082 | PORTED | Jwt / JoseJsonTest |  |
| JO-083 | PORTED | Jwt / JoseJsonTest |  |
| JO-084 | PORTED | Jwt / JoseJsonTest |  |
| JO-085 | PORTED | Jwt / JoseJsonTest |  |
| JO-086 | PORTED | Jwt / JoseJsonTest |  |
| JO-087 | PORTED | Jwt / JoseJsonTest |  |
| JO-088 | PORTED | Jwt / JoseJsonTest |  |
| JO-089 | PORTED | Jwt / JoseJsonTest |  |
| JO-090 | PORTED | Jwt / JoseJsonTest |  |
| JO-091 | PORTED | Jwt / JoseJsonTest |  |
| JO-092 | PORTED | Jwt / JoseJsonTest |  |
| JO-093 | PORTED | Jwt / JoseJsonTest |  |
| JO-094 | PORTED | Jwk / JwsJwkTest |  |
| JO-095 | PORTED | Jwk / JwsJwkTest |  |
| JO-096 | PORTED | Jwk / JwsJwkTest |  |
| JO-097 | PORTED | Jwk / JwsJwkTest |  |
| JO-098 | PORTED | Jwk / JwsJwkTest |  |
| JO-099 | PORTED | Jwk / JwsJwkTest |  |
| JO-100 | PORTED | Jwk / JwsJwkTest |  |
| JO-101 | PORTED | Jwk / JwsJwkTest |  |
| JO-102 | PORTED | Jwk / JwsJwkTest |  |
| JO-103 | PORTED | Jwk / JwsJwkTest |  |
| JO-104 | PORTED | Jwk / JwsJwkTest |  |
| JO-105 | PORTED | Jwk / JwsJwkTest |  |
| JO-106 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-107 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-108 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-109 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-110 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-111 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-112 | PORTED | SdJwt.split / SdJwtTest |  |
| JO-113 | PORTED | SdJwt.parseDisclosure / SdJwtTest |  |
| JO-114 | PORTED | SdJwt.parseDisclosure / SdJwtTest |  |
| JO-115 | PORTED | SdJwt.parseDisclosure / SdJwtTest |  |
| JO-116 | PORTED | Recreated / SdJwtTest |  |
| JO-117 | PORTED | Recreated / SdJwtTest |  |
| JO-118 | PORTED | Recreated / SdJwtTest |  |
| JO-119 | PORTED | Recreated / SdJwtTest |  |
| JO-120 | PORTED | Recreated / SdJwtTest |  |
| JO-121 | PORTED | Recreated / SdJwtTest |  |
| JO-122 | PORTED | Recreated / SdJwtTest |  |
| JO-123 | PORTED | Recreated / SdJwtTest |  |
| JO-124 | PORTED | Recreated / SdJwtTest |  |
| JO-125 | PORTED | Recreated / SdJwtTest |  |
| JO-126 | PORTED | Recreated / SdJwtTest |  |
| JO-127 | PORTED | Recreated / SdJwtTest |  |
| JO-128 | PORTED | Recreated / SdJwtTest |  |
| JO-129 | PORTED | Recreated / SdJwtTest |  |
| JO-130 | PORTED | Recreated / SdJwtTest |  |
| JO-131 | PORTED | Recreated / SdJwtTest |  |
| JO-132 | PORTED | Recreated / SdJwtTest |  |
| JO-133 | PORTED | Recreated / SdJwtTest |  |
| JO-134 | PORTED | Recreated / SdJwtTest |  |
| JO-135 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-136 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-137 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-138 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-139 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-140 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-141 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-142 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-143 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-144 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-145 | PORTED | SdJwt.conceal / SdJwtTest |  |
| JO-146 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-147 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-148 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-149 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-150 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-151 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-152 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-153 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-154 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-155 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-156 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-157 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-158 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-159 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-160 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-161 | PORTED | SdJwt Key Binding / SdJwtTest |  |
| JO-162 | PORTED | Jose.quote / JoseJsonTest |  |
