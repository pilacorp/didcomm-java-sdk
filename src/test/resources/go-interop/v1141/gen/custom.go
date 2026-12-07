package main

import (
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/mr-tron/base58"
)

type dtoProof = dto.Proof

func signCustom(c *vc.JSONCredential, vmURL string, p signer.SignerProvider) *dto.Proof {
	proof := &dto.Proof{
		Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofPurpose: "assertionMethod",
		VerificationMethod: vmURL, Created: time.Now().UTC().Format(time.RFC3339),
	}
	digest := must(c.CreateProofSigning(must(c.GetSigningInput()), proof))
	proof.ProofValue = "z" + base58.Encode(must(p.Sign(digest)))
	return proof
}
