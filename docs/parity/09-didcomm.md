# 09 DIDComm parity (Go v1.14.1)

Package `com.pila.didcomm`. Tests: `DidcommTest` (values from running Go).

| ID | Status | Java class / test | Note |
|---|---|---|---|
| DM-A01 | SAME | ecdh.Secp256k1.deriveSharedSecret / keyAgreement | |
| DM-A02 | SAME | Encryptor.encrypt / envelopeIsByteCompatibleWithGo | |
| DM-A03 | SAME | Decryptor.decrypt / envelopeIsByteCompatibleWithGo | |
| DM-A04 | SAME | crypto.AesGcm / envelopeIsByteCompatibleWithGo | |
| DM-A05 | FIXED | jwe.JweBuilder / envelopeIsByteCompatibleWithGo | header member order and indentation now Go's bytes |
| DM-001 | SAME | keyAgreement | |
| DM-002 | SAME | keyAgreement | |
| DM-003 | SAME | keyAgreement | |
| DM-004 | FIXED | keyInputs | bad hex used to decode to garbage |
| DM-005 | FIXED | keyInputs | pad/cut/mod n as Go. A key that is 0 mod n is refused (Go returns an all-zero AES key) |
| DM-006 | FIXED | envelopeIsByteCompatibleWithGo | |
| DM-007 | SAME | envelopeIsByteCompatibleWithGo | |
| DM-008 | FIXED | envelopeIsByteCompatibleWithGo | header bytes |
| DM-009 | FIXED | envelopeIsByteCompatibleWithGo | UTF-8 no longer depends on the platform charset |
| DM-010 | FIXED | decryptRejections | |
| DM-011 | FIXED | decryptRejections | message "decryption failed" |
| DM-012 | SAME | decryptRejections | |
| DM-013 | SAME | decryptRejections | |
| DM-014 | FIXED | decryptRejections | padding was accepted |
| DM-015 | FIXED | decryptRejections | other IV lengths were passed to the cipher |
| DM-016 | SAME | decryptRejections | 16/24 byte keys accepted as in Go |
| DM-017 | SAME | decryptRejections | fails as in Go; the no-op retry was removed |

A tag that is not 16 bytes is refused (Go porting note); Go would accept a different split of ciphertext and tag.
