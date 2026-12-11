# Migrating from `dev` to this branch (both are `1.3-SNAPSHOT`)

Behaviour that changes for existing callers. The library follows `go-credential-sdk`; where the two differed, Java now does what Go does.

| Area | Before (`dev`) | Now | What to do |
|---|---|---|---|
| `JSONCredential.addProof(hex)` / `JSONPresentation.addProof(hex)` | signed with a secp256k1 key | signs with a **P-256** key (Go `AddProof`) | A secp256k1 hex key now fails at run time. For secp256k1 use `addProofByProvider(new DefaultSignerProvider(hex))`. |
| Signing methods | on `Credential` | on `SignableCredential`; JWT/JOSE no longer throw `UnsupportedOperationException` from `createProofSigning` | Declare variables as `SignableCredential` where you sign. |
| `vp.VerifiablePresentation` | present | **removed**; use `JSONPresentation` / `JWTPresentation` (shared `Presentation` type) | Replace the type and its factory calls. |
| Default `kid` / verification method | pinned `key-1` | the only VM, else the latest active VM of the purpose; pin with `withVerificationMethodKey` | Pass the key explicitly if you relied on `key-1`. |
| `createProofSigning` (JSON VC) | returned the 64-byte hash data | returns the 32-byte SHA-256 of it | Sign the 32 bytes. |
| New proofs | legacy canonicalizer | library canonicalizer (SafeMode, relative IRIs refused); legacy proofs still verify | None for verification. |
| JWT / JOSE `alg` | hard-coded `ES256K` | chosen by the key kind (`ES256` for P-256) | None. |
| `credentialStatus`, schema, validity | not checked | checked under the matching options (`withCheckRevocation`, `withSchemaValidation`, `withCheckExpiration`) | Opt in where you need them. |
| Value types `Proof`, `DIDDocument`, `JWK`, `VerificationMethodEntry`, `CredentialContents`, `Schema`, `Status`, `Subject` | `@Data` | `@Getter @Setter`: **no `equals`, `hashCode` or `toString`** (identity equality, `Object.toString`) | **Silent, no compile error.** Where you compare these objects, key a map or set on them, or log them, compare the fields (or serialize) instead. |
| `Crypto.verifyJwtProof(Map, String)` | took the public key as a `String` | `verifyJwtProof(Map, PublicKey)` | Pass a `PublicKey` (see `VerificationMethodMaterial.ecPublicKeyFromEntry`). |
| `JSONMap.addECDSAProof(...)` (both overloads) | signed with a key given as a `String` | removed | Use `addECDSAProofByProvider(new DefaultSignerProvider(hex), ...)`. |
| `JSONCredential.getProof()`, `getVerificationMethod()`, `setVerificationMethod(String)` | present | removed | Read the proof from the credential's JSON; pin the key with `withVerificationMethodKey`. |
| `JWTCredential.getVerificationMethodKey()`, `setVerificationMethodKey(String)` | present | removed | Pin the key with `withVerificationMethodKey`. |
| `CredentialHelper.validateCredential(CredentialData)` | one argument | `validateCredential(CredentialData, CredentialOptions)` | Pass the options (use `new CredentialOptions()` for the defaults). |
| `BoundedHttp.jdk(HttpClient)`, `HttpTransport(String, HttpClient)`, `VerificationMethodResolver.withHttpClient`, `RemoteContextLoader.setHttpClient` | any client | the client must use `Redirect.NEVER` (the JDK default); `IllegalArgumentException` otherwise | Redirects are followed by the SDK under each caller's rules (`HttpTransport`: same origin, https, max 3; `VerificationMethodResolver` and `RemoteContextLoader`: http/https, max 9; `BoundedHttp.jdk`: per caller's `BoundedHttp.get` guard and count). |
| JSON-RPC URLs (`didv2` and `vccontract` `JsonRpcClient`) | `ws://`, IPC paths accepted until the first call | `IllegalArgumentException` at construction: only `http` and `https`; `user:pass@` is sent as Basic auth | Use an http(s) endpoint. |
| JSON-RPC quantities | `0x05`, `0x-1`, `0x01` accepted | refused like go-ethereum `hexutil` (no leading zero, no sign, 64 or 256 bits) | None for a conforming node. |
| `LegacyTx.sign` | a negative nonce or gas price signed as two's complement | refused with an `Exception` | None. |
| Errors | plain `Exception` | typed exceptions in places (`CredentialException`, `AlreadyRevokedException`, `IssuerNotSupportedException`, `BoundedHttp.Failure`, ...) | Catch the specific type if you matched on message text. |

Both `dev` and this branch are `1.3-SNAPSHOT`; tag a major/minor release when this lands, since the table above is not source-compatible and part of it changes behaviour without a compile error.
