# Interop with go-credential-sdk v1.14.1

Each SDK produces every artifact from the same keys, DID documents and claims, and verifies what the other
produced with an offline DID resolver. Claims include non-integer, exponent and 53-bit numbers, emoji and other
non-BMP text, control characters, nested objects, arrays and two `@json` values.

## Matrix

"Pass" means the valid artifact is accepted and the tampered one is refused.

| Artifact | Go → Java | Java → Go | Also checked |
|---|---|---|---|
| JSON-LD VC, ecdsa-rdfc-2019 (P-256) | pass | pass | same `Hash()` |
| JSON-LD VC, EcdsaSecp256k1Signature2019 | pass | pass | same `Hash()` (fixed, 2) |
| ecdsa-sd-2023 base proof (verifier derives) | pass (fixed, 1) | pass | derived documents equal |
| ecdsa-sd-2023 derived proof | pass (fixed, 1) | pass | |
| VC 1.1 JWT, ES256 and ES256K | pass | pass | same hash |
| `vc+jwt`, ES256 and ES256K | pass | pass | same hash |
| `vc+sd-jwt`, issued and holder presentation | pass | pass | verifier re-presents |
| JSON-LD VP embedding a JSON-LD VC, challenge and domain (P-256, secp256k1) | pass | pass | wrong challenge/domain refused |
| JWT VP, ES256 and ES256K | pass | pass | wrong nonce/audience refused |
| `vp+jwt`, ES256 and ES256K | pass | pass | wrong nonce/audience refused, same hash |
| SD-JWT VC (digitalcredential) with Key Binding | pass | pass | wrong nonce, dropped disclosure refused |
| Status list token check (valid and revoked index) | pass | pass | revoked refused |
| DIDComm encrypt / decrypt | pass | pass | |
| DID v2 document hash | pass | pass | |
| vcanchor batch root, leaves digest, receipts | pass | pass | |

Java also builds the same document or token content as Go for the JSON-LD, JWT, status list and DID document
artifacts (signatures, salts and signing times aside).

## What was fixed in Java

1. **ecdsa-sd-2023 with DEL or other control characters, or mixed astral and U+E000-U+FFFF text.** Java could not
   verify Go's derived proof (nor its own): the N-Quads came from Titanium's writer, which escapes characters
   the canonical form writes raw, and were sorted by UTF-16 unit instead of by byte. `JsonLdSdProcessor`, `GoCanon`.
2. **`Hash()` of a secp256k1 (JWS proof) credential with an `@json` value** differed from Go's: the legacy
   canonicalizer let Titanium re-serialise the JSON literal. `Processor.canonicalizeDocument`.
3. **Published DID documents** carried `"publicKeyJwk": null` and similar; Go omits empty members.
   `VerificationMethodEntry`.

## What still differs

Intended (Go bugs that are not copied):

- A credential whose `issuer` is not the signing DID: Go accepts, Java refuses (`vc-wrong-signer.json`). The same
  rule covers the VP `holder`; `JwtProof2020` binding was not part of this matrix.

Go limitations in ecdsa-sd-2023, where copying Go would make Java emit proofs that do not verify
(`sd-derived-edge.json`):

- Deriving drops genuine `null` array elements inside a disclosed `@json` value, so Go's derived proof is invalid.
  Java keeps them.
- A string holding a literal backslash followed by `n` (for example `C:\new`), disclosed selectively, gives a
  derived proof Go itself refuses (json-gold's N-Quads unescaping). The same happens for an `@json` value with
  escapes such as CR or LF.
- Checked on the `@json` case: Go accepts the proof Java derives from a Java base proof, while a Go holder
  deriving from that same base proof still produces an invalid one.

Minor, not fixed:

- The JSON text `-0` is read by Java as `0`. Go writes it for a negative zero float; it changes only the legacy
  `Hash()` of a secp256k1 JWS credential.
- Byte-level only, no effect on verification or hashes: Java writes the double `100.0` where Go writes `100`, and
  the status list's zlib stream is compressed differently.

## Running it

`mvn test` runs `GoInteropMatrixTest`: it verifies the Go-produced fixtures in
`src/test/resources/go-interop/v1141/go` without Go, then does the same with Java-produced ones.

To check the other direction, or regenerate the fixtures, put `gen/*.go` in a module of its own inside a Go
workspace with the v1.14.1 checkout:

```
# go.work: use ( ./gen ./sdk ./sdk/digitalcredential ./sdk/jose ./sdk/didv2 )
# gen/go.mod: module interopgen
R=<repo>/src/test/resources/go-interop/v1141
mvn test -Dtest=GoInteropMatrixTest -Dinterop.out=/tmp/java-artifacts
go run ./gen verify  $R/input /tmp/java-artifacts
go run ./gen produce $R/input $R/go
```
